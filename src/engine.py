"""
ThreatLens Engine — main orchestrator.
Ties together: IOC collection → lookup → decisions → display → reporting.
"""

from __future__ import annotations

import argparse
import json
import logging
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from typing import List

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from src.models import SOURCE_NAMES, IOC, EnrichmentResult, IOCType
from src.collection import IOCCollector
from src.enrichers.registry import build_enrichers
from src.history_commands import HistoryCommands
from src.lookup import LookupRunner
from src.reporters.terminal_display import display_results
from src.reporters.excel_reporter import ExcelReporter
from src.reporters.other_reporters import JSONReporter, CSVReporter
from src.utils.config import Config
from src.storage import InvestigationStore
from src.utils.quota import RequestBudget
from src.utils.security import (
    IOCValidationError,
    redact_secrets,
    sanitize_ioc_for_external,
    sanitize_result_for_output,
    validate_ioc,
)

console = Console()


class ThreatLensEngine:

    def __init__(self, config: Config, logger: logging.Logger, args: argparse.Namespace):
        self.config = config
        self.logger = logger
        self.args = args
        self.store = InvestigationStore(args.cache_path)
        self.request_budget = RequestBudget(config.max_requests)
        self._local_only = getattr(args, "privacy_mode", "standard") == "local-only"

    def run(self) -> bool:
        """Do what the command line asks for; return whether all of it was done."""
        try:
            return self._run()
        except KeyboardInterrupt:
            console.print("\n[yellow]⚠  Interrupted by user.[/]")
        except Exception as exc:  # noqa: BLE001 - shown without a traceback, which -v adds
            console.print(Text(f"✗ Investigation failed: {self._redacted(exc)}", style="red"))
            self.logger.debug("Engine error", exc_info=True)
        return False

    def _run(self) -> bool:
        standalone = self._run_standalone_command()
        if standalone is not None:
            return standalone

        collector = IOCCollector(self.config, self.args, self.store, console)
        iocs = collector.collect()
        if not iocs:
            if getattr(self.args, "watchlist_scan", False) and not collector.all_blocked:
                console.print("[yellow]The local watchlist has nothing to scan.[/]")
                return True
            if not collector.all_blocked:
                console.print("[yellow]⚠  No valid IOCs found to investigate.[/]")
            return False
        self._announce(iocs)

        enrichers = self._active_enrichers(iocs)
        if enrichers is None:
            return False

        lookup = LookupRunner(self.store, self.args, self.request_budget, self.logger, console)
        results = lookup.run(iocs, enrichers)
        if lookup.interrupted:
            console.print(f"[yellow]⚠ Interrupted: {len(results)} of {len(iocs)} IOCs were looked up.[/]")
            if not results:
                return False

        succeeded = self._save_and_display(results) and not lookup.interrupted
        nothing_answered = not any(result.sources for result in results)
        if not self._local_only and nothing_answered and any(result.failed_sources for result in results):
            console.print("[red]✗ No source answered, so nothing could be assessed.[/]")
            return False
        return succeeded

    def _run_standalone_command(self) -> bool | None:
        """Run an action that looks nothing up. None means that there is something to look up."""
        history = HistoryCommands(self.config, self.logger, self.args, self.store, console)
        history_result = history.run()
        if history_result is not None:
            return history_result
        history.warn_index_limit()
        if getattr(self.args, "watchlist_list", False):
            self._display_watchlist()
            return True
        if getattr(self.args, "watchlist_remove", None):
            return self._remove_from_watchlist(self.args.watchlist_remove)
        if getattr(self.args, "import_assets", None):
            # Deciding from an older inventory would look like an answer
            # about the new one.
            if not self._import_assets():
                return False
            if not self._has_ioc_input():
                return True
        return None

    def _announce(self, iocs: list[IOC]) -> None:
        if getattr(self.args, "watchlist_add", False):
            expires_at = int(time.time()) + self.args.watchlist_ttl_days * 24 * 60 * 60
            count = self.store.add_watchlist_iocs(iocs, expires_at=expires_at)
            console.print(f"[green]✓ Added/updated {count} IOC(s) in the local watchlist.[/]")
        console.print(Panel(
            f"[bold]Found [cyan]{len(iocs)}[/] IOCs to investigate[/]\n" + self._ioc_type_summary(iocs),
            title="[bold blue]IOC Collection[/]", border_style="blue",
        ))

    def _active_enrichers(self, iocs: list[IOC]) -> list | None:
        """The sources allowed for this run, after telling what they will receive."""
        privacy_mode = getattr(self.args, "privacy_mode", "standard")
        selected_apis = self.args.apis
        if privacy_mode == "approved-only":
            approved = set(self.args.approved_apis or [])
            selected_apis = sorted(approved if selected_apis is None else approved.intersection(selected_apis))
        enrichers = [] if self._local_only else build_enrichers(
            self.config,
            selected_apis=selected_apis,
            request_budget=self.request_budget,
            # --no-cache bypasses both per-IOC results and provider feed
            # caches, while leaving investigation history independent.
            store=None if self.args.no_cache else self.store,
        )
        if self._local_only:
            console.print("[yellow]Local-only mode: external provider requests are disabled.[/]")
        elif not enrichers:
            console.print(
                "[red]✗ No enrichers available for this provider selection.[/] "
                "Check the approved API list and configured keys in [cyan]config/keys.env[/]."
            )
            return None
        else:
            console.print(f"[green]✓[/] Active APIs: [cyan]{', '.join(e.name for e in enrichers)}[/]\n")
            supported = {ioc_type for enricher in enrichers for ioc_type in enricher.supports}
            for name in sorted({ioc.ioc_type.value for ioc in iocs if ioc.ioc_type not in supported}):
                console.print(
                    f"[yellow]⚠ No active source can look up {name} indicators.[/] "
                    "Add a key in config/keys.env, or check --apis."
                )

        if getattr(self.args, "privacy_preview", False):
            self._display_privacy_preview(iocs, enrichers, privacy_mode)
        elif any(sanitize_ioc_for_external(ioc).value != ioc.value for ioc in iocs):
            console.print(
                "[dim]Sensitive URL query parameters are omitted from external lookups; "
                "the original IOC remains local.[/]"
            )
        return enrichers

    def _save_and_display(self, results: list[EnrichmentResult]) -> bool:
        """Save first: nothing that goes wrong while displaying may cost results already looked up."""
        succeeded = True
        keep_history = not getattr(self.args, "no_history", False)
        investigation_id, watchlist_changes = str(uuid.uuid4()), []
        try:
            self._display_history_comparison(results)
            watchlist_changes = self._record_watchlist_observations(results, persist=keep_history)
            if keep_history:
                investigation_id = self.store.record_investigation(results)
        except (sqlite3.Error, ValueError) as exc:
            succeeded = keep_history = False
            console.print(Text(f"✗ This run could not be saved to the local history: {exc}", style="red"))
        cards = self._build_decision_cards(results) if getattr(self.args, "decision_cards", False) else []
        saved: list[tuple[str, str]] = []
        if not self.args.no_report:
            saved, reports_saved = self._save_reports(results, investigation_id, cards)
            succeeded = succeeded and reports_saved

        display_results(results)
        self._display_watchlist_changes(watchlist_changes)
        if keep_history:
            console.print(f"[dim]Investigation recorded locally: {investigation_id}[/]")
        elif getattr(self.args, "no_history", False):
            console.print("[dim]Investigation history storage disabled for this run.[/]")
        if cards:
            self._display_decision_cards(cards)
        for name, path in saved:
            console.print(Text.assemble((f"✓ {name} report saved: ", "green"), (path, "bold")))

        if getattr(self.args, "export", None):
            succeeded = self._export_results(results, investigation_id) and succeeded
        if getattr(self.args, "evidence_pack", False):
            try:
                self._build_evidence_pack(investigation_id, results, cards)
            except (OSError, ValueError) as exc:
                succeeded = False
                console.print(Text(f"✗ Evidence pack could not be saved: {self._redacted(exc)}", style="red"))
        return succeeded

    def _redacted(self, error: object) -> str:
        return redact_secrets(error, *self.config.secret_values())

    def _has_ioc_input(self) -> bool:
        return bool(
            self.args.ip or self.args.domain or self.args.hash or self.args.cve or self.args.file
            or getattr(self.args, "watchlist_scan", False)
        )

    def _display_history_comparison(self, results: list[EnrichmentResult]) -> None:
        """Show prior verdict and source context before saving the current observations."""
        comparisons: list[tuple[EnrichmentResult, dict]] = []
        for result in results:
            previous = self.store.latest_observation(result.ioc)
            if previous:
                comparisons.append((result, previous))
        if not comparisons:
            return

        table = Table(title="Local Investigation Memory: Previous Findings", show_lines=True)
        table.add_column("IOC", overflow="fold")
        table.add_column("Previous verdict")
        table.add_column("Current verdict")
        table.add_column("Previous sources", overflow="fold")
        table.add_column("Current sources", overflow="fold")
        table.add_column("Previous observation (UTC)", no_wrap=True)
        for current, previous in comparisons:
            table.add_row(
                Text(current.ioc.value),
                Text(str(previous.get("verdict", "Unknown"))),
                Text(current.verdict),
                Text(", ".join(previous.get("sources", [])) or "—"),
                Text(", ".join(sorted(current.sources)) or "—"),
                Text(str(previous.get("created_at", ""))),
            )
        console.print(table)

    def _import_assets(self) -> bool:
        """Import an asset inventory CSV, replacing any previous import."""
        from src.assets.importer import AssetImportError, AssetImporter

        console.print("[blue]📋 Importing asset inventory.[/]")
        importer = AssetImporter(
            max_file_bytes=self.config.max_asset_file_bytes,
            max_rows=self.config.max_asset_rows,
        )
        try:
            result = importer.import_file(self.args.import_assets)
        except AssetImportError as exc:
            reason = self._redacted(exc)
            console.print(Text.assemble(
                ("✗ Asset import failed: ", "red"), reason, ". The previously imported inventory was kept.",
            ))
            return False

        for line, reason in result.skipped_rows[:10]:
            console.print(Text(f"  Line {line} was not imported: {reason}", style="yellow"))
        if len(result.skipped_rows) > 10:
            console.print(f"  [yellow]… and {len(result.skipped_rows) - 10} more line(s)[/]")
        for note in result.notes:
            console.print(Text(f"  {note}", style="dim"))
        if not result.assets:
            console.print(
                f"[red]✗ No valid asset rows found ({len(result.skipped_rows)} skipped); "
                "the previously imported inventory was kept.[/]"
            )
            return False

        unread = len(result.skipped_rows) + result.rows_over_limit
        count = self.store.replace_assets(result.assets, source_file=self.args.import_assets, unread_rows=unread)
        note = f" ([yellow]{len(result.skipped_rows)} row(s) skipped[/])" if result.skipped_rows else ""
        console.print(f"[green]✓[/] Imported [cyan]{count}[/] asset(s){note}")
        if result.truncated:
            console.print(
                f"[yellow]⚠ Asset row limit ({self.config.max_asset_rows}) reached; "
                f"remaining rows were skipped.[/]"
            )
        if unread:
            console.print(
                "[yellow]⚠ Assets that were not imported are unknown to ThreatLens, so no CVE will be "
                "called \"Not affected\" until they are fixed and imported again.[/]"
            )
        return True

    def _display_watchlist(self) -> None:
        entries = self.store.list_watchlist()
        if not entries:
            console.print("[yellow]The local watchlist is empty.[/]")
            return
        table = Table(title="Local IOC Watchlist", show_lines=True)
        table.add_column("Type", style="cyan")
        table.add_column("Value", overflow="fold")
        table.add_column("Added at")
        table.add_column("Expires at")
        for entry in entries:
            expires = (
                datetime.fromtimestamp(entry["expires_at"], timezone.utc).isoformat()
                if entry["expires_at"] else "Never"
            )
            table.add_row(entry["ioc_type"], Text(entry["ioc_value"]), entry["added_at"], expires)
        console.print(table)

    def _remove_from_watchlist(self, raw_entries: list[str]) -> bool:
        type_map = {ioc_type.value.lower(): ioc_type for ioc_type in IOCType}
        iocs = []
        try:
            for raw in raw_entries:
                kind, separator, value = raw.partition(":")
                ioc_type = type_map.get(kind.strip().lower())
                if not separator or ioc_type is None:
                    raise IOCValidationError(f"watchlist entry must be TYPE:VALUE: {raw}")
                iocs.append(
                    IOC(
                        value=validate_ioc(value, ioc_type, allow_private=True),
                        ioc_type=ioc_type,
                    )
                )
        except IOCValidationError as exc:
            self.logger.warning("Watchlist removal rejected: %s", self._redacted(exc))
            console.print("[red]✗ Watchlist removal rejected; check IOC type and value.[/]")
            return False
        removed = self.store.remove_watchlist_iocs(iocs)
        console.print(f"[green]✓ Removed {removed} watchlist entr(y/ies).[/]")
        return True

    def _display_privacy_preview(self, iocs: list[IOC], enrichers: list, privacy_mode: str) -> None:
        table = Table(title=f"Privacy Preview ({privacy_mode})", show_lines=True)
        table.add_column("Original IOC", overflow="fold")
        table.add_column("Value sent", overflow="fold")
        table.add_column("Provider")
        table.add_column("Destination", overflow="fold")
        for ioc in iocs:
            safe_ioc = sanitize_ioc_for_external(ioc)
            compatible = [e for e in enrichers if ioc.ioc_type in e.supports]
            if privacy_mode == "local-only" or not compatible:
                destination = "Local cache only" if privacy_mode == "local-only" else "No compatible provider"
                table.add_row(Text(ioc.value), Text("Not sent"), Text("—"), Text(destination))
                continue
            for enricher in compatible:
                hosts = ", ".join(f"https://{host}" for host in sorted(enricher.allowed_hosts))
                table.add_row(Text(ioc.value), Text(safe_ioc.value), Text(enricher.name), Text(hosts))
        console.print(table)

    def _record_watchlist_observations(
        self, results: list[EnrichmentResult], *, persist: bool
    ) -> list[dict]:
        changes = []
        for result in results:
            observation = self.store.record_watchlist_observation(result, persist=persist)
            if observation is not None:
                changes.append(observation)
        return changes

    @staticmethod
    def _display_watchlist_changes(changes: list[dict]) -> None:
        for item in changes:
            if item["unanswered"]:
                names = ", ".join(SOURCE_NAMES.get(name, name) for name in item["unanswered"])
                console.print(Text(
                    f"⚠ Watchlist: {item['ioc']} was not compared, because {names} did not answer.", style="yellow"
                ))
        changed = [item for item in changes if item["is_baseline"] or item["changes"]]
        if not changed:
            if any(not item["unanswered"] for item in changes):
                console.print("[dim]Watchlist checked; no monitored fields changed.[/]")
            return
        table = Table(title="Watchlist Changes", show_lines=True)
        table.add_column("IOC", overflow="fold")
        table.add_column("Change", overflow="fold")
        for item in changed:
            details = "Baseline established" if item["is_baseline"] else "\n".join(
                f"{field}: {'—' if old is None else old} → {'—' if new is None else new}"
                for field, old, new in item["changes"]
            )
            table.add_row(Text(str(item["ioc"])), Text(details))
        console.print(table)

    def _build_decision_cards(self, results: List[EnrichmentResult]) -> list:
        """Produce a card for every CVE result, the most urgent first."""
        from src.decision.asset_correlation import correlate
        from src.decision.cve_decision import decide
        from src.models import IOCType

        assets = self.store.list_assets()
        unread = self.store.unread_asset_rows()
        cards = []
        for result in results:
            if result.ioc.ioc_type != IOCType.CVE:
                continue
            context = correlate(result, assets, unread_rows=unread)
            cards.append(decide(result, context))

        return sorted(cards, key=lambda card: card.priority.rank)

    @staticmethod
    def _display_decision_cards(cards: list) -> None:
        body = Text()
        for index, card in enumerate(cards):
            body.append("\n\n" if index else "")
            body.append(card.cve_id, style="bold")
            body.append(": ")
            body.append(card.decision.value, style="bold cyan")
            if card.priority.value not in {"None", "Unknown"}:
                urgent = card.priority.value == "Critical"
                body.append(f" ({card.priority.value} priority)", style="bold red" if urgent else "bold")
            for number, step in enumerate(card.next_steps, 1):
                body.append(f"\n  {number}. {step}", style="bold")
            for reason in card.reasons:
                body.append(f"\n  • {reason}", style="yellow" if reason == card.exposure_note else "")
        console.print(Panel(body, title="[bold blue]CVE Decision Cards[/]", border_style="blue"))

    def _export_results(self, results: List[EnrichmentResult], investigation_id: str) -> bool:
        """Send results to opted-in, configured SIEM destinations."""
        from src.exporters.dispatcher import build_exporters, export_results

        exporters = build_exporters(
            self.config, selected=self.args.export, verify_tls=not getattr(self.args, "export_insecure_tls", False)
        )
        ready = {exporter.name for exporter in exporters}
        skipped = [name for name in dict.fromkeys(self.args.export) if name not in ready]
        if skipped:
            console.print(
                f"[red]✗ Not exported to {', '.join(skipped)}: its settings in config/keys.env "
                "are missing or invalid.[/]"
            )

        succeeded = not skipped
        safe_results = [sanitize_result_for_output(result, self.config.secret_values()) for result in results]
        for outcome in export_results(exporters, safe_results, investigation_id) if exporters else []:
            if outcome.success:
                console.print(f"[green]✓ Exported {outcome.sent} event(s) to {outcome.exporter}[/]")
            else:
                succeeded = False
                console.print(Text.assemble((f"✗ Export to {outcome.exporter} failed: ", "red"), str(outcome.error)))
        return succeeded

    def _build_evidence_pack(self, investigation_id: str, results: List[EnrichmentResult], decision_cards: list) -> None:
        from src.evidence.pack import EvidencePackBuilder

        # Each asset once, with every CVE that concerns it.
        assets: dict[str, dict] = {}
        for card in decision_cards:
            for asset in card.assets:
                about_cve = {"match", "version", "affected_versions"}
                details = {key: value for key, value in asset.items() if key not in about_cve}
                entry = assets.setdefault(json.dumps(details, sort_keys=True), {**details, "cves": {}})
                entry["cves"][card.cve_id] = asset["match"]
        path = EvidencePackBuilder(output_dir=self.args.output).build(
            investigation_id,
            results,
            decision_cards=decision_cards or None,
            matched_assets=list(assets.values()) or None,
            secrets=self.config.secret_values(),
        )
        console.print(Text.assemble(("✓ Evidence pack saved: ", "green"), (str(path), "bold")))

    def _save_reports(
        self, results: List[EnrichmentResult], investigation_id: str, decision_cards: list
    ) -> tuple[list[tuple[str, str]], bool]:
        """Write each requested format on its own; return the saved files and whether all worked."""
        reporters = {"excel": ("Excel", ExcelReporter), "json": ("JSON", JSONReporter), "csv": ("CSV", CSVReporter)}
        wanted = reporters if self.args.format == "all" else {self.args.format: reporters[self.args.format]}
        saved, succeeded = [], True
        for name, reporter in wanted.values():
            try:
                saved.append((name, reporter().generate(
                    results, output_dir=self.args.output, secrets=self.config.secret_values(),
                    investigation_id=investigation_id, decision_cards=decision_cards,
                )))
            except Exception as exc:  # noqa: BLE001 - one format failing must not stop the others
                succeeded = False
                reason = self._redacted(exc)
                console.print(Text(f"✗ {name} report could not be saved: {reason}", style="red"))
        return saved, succeeded

    @staticmethod
    def _ioc_type_summary(iocs: List[IOC]) -> str:
        from collections import Counter
        counts = Counter(i.ioc_type.value for i in iocs)
        return "  " + "  ".join(f"[cyan]{t}[/]: {c}" for t, c in sorted(counts.items()))
