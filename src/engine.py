"""
ThreatLens Engine — main orchestrator.
Ties together: IOC parsing → enrichment → display → reporting.
""" 

from __future__ import annotations
 
import argparse
import json
import logging
import sqlite3
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List

from rich.console import Console
from rich.markup import escape
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from src.models import SOURCE_NAMES, IOC, EnrichmentResult, IOCType
from src.parsers.ioc_parser import IOCParser
from src.enrichers.registry import build_enrichers, enrich_ioc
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
    sanitize_sensitive_data,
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
        self._watchlist_scan_invalid = False
        self._interrupted = False

    def run(self) -> bool:
        try:
            history_result = self._run_history_command()
            if history_result is not None:
                return history_result
            self._warn_history_index_limit()
            if getattr(self.args, "watchlist_list", False):
                self._display_watchlist()
                return True
            if getattr(self.args, "watchlist_remove", None):
                return self._remove_from_watchlist(self.args.watchlist_remove)

            if getattr(self.args, 'import_assets', None):
                # Deciding from an older inventory would look like an answer
                # about the new one.
                if not self._import_assets():
                    return False
                if not self._has_ioc_input():
                    return True

            # 1. Collect IOCs
            iocs = self._collect_iocs()
            if not iocs:
                if getattr(self.args, "watchlist_scan", False):
                    if self._watchlist_scan_invalid:
                        return False
                    console.print("[yellow]The local watchlist has nothing to scan.[/]")
                    return True
                console.print("[yellow]⚠  No valid IOCs found to investigate.[/]")
                return False

            if getattr(self.args, "watchlist_add", False):
                expires_at = int(time.time()) + self.args.watchlist_ttl_days * 24 * 60 * 60
                count = self.store.add_watchlist_iocs(iocs, expires_at=expires_at)
                console.print(f"[green]✓ Added/updated {count} IOC(s) in the local watchlist.[/]")

            console.print(
                Panel(
                    f"[bold]Found [cyan]{len(iocs)}[/] IOCs to investigate[/]\n"
                    + self._ioc_type_summary(iocs),
                    title="[bold blue]IOC Collection[/]",
                    border_style="blue",
                )
            )

            # 2. Build enrichers
            privacy_mode = getattr(self.args, "privacy_mode", "standard")
            selected_apis = self.args.apis
            if privacy_mode == "approved-only":
                approved = set(self.args.approved_apis or [])
                selected_apis = sorted(approved if selected_apis is None else approved.intersection(selected_apis))
            enrichers = [] if privacy_mode == "local-only" else build_enrichers(
                self.config,
                selected_apis=selected_apis,
                request_budget=self.request_budget,
                # --no-cache bypasses both per-IOC results and provider feed
                # caches, while leaving investigation history independent.
                store=None if self.args.no_cache else self.store,
            )
            if not enrichers and privacy_mode != "local-only":
                console.print(
                    "[red]✗ No enrichers available for this provider selection.[/] "
                    "Check the approved API list and configured keys in [cyan]config/keys.env[/]."
                )
                return False

            if privacy_mode == "local-only":
                console.print("[yellow]Local-only mode: external provider requests are disabled.[/]")
            else:
                api_names = ", ".join(e.name for e in enrichers)
                console.print(f"[green]✓[/] Active APIs: [cyan]{api_names}[/]\n")
                for ioc_type in sorted({ioc.ioc_type.value for ioc in iocs}):
                    if not any(ioc_type in {kind.value for kind in e.supports} for e in enrichers):
                        console.print(
                            f"[yellow]⚠ No active source can look up {ioc_type} indicators.[/] "
                            "Add a key in config/keys.env, or check --apis."
                        )

            if getattr(self.args, "privacy_preview", False):
                self._display_privacy_preview(iocs, enrichers, privacy_mode)
            elif any(sanitize_ioc_for_external(ioc).value != ioc.value for ioc in iocs):
                console.print(
                    "[dim]Sensitive URL query parameters are omitted from external lookups; "
                    "the original IOC remains local.[/]"
                )

            # 3. Enrich with progress bar
            results = self._run_enrichment(iocs, enrichers)
            succeeded = not self._interrupted
            if self._interrupted:
                console.print(f"[yellow]⚠ Interrupted: {len(results)} of {len(iocs)} IOCs were looked up.[/]")
                if not results:
                    return False

            # 4. Save first: nothing that goes wrong while displaying may
            # cost results that were already looked up.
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
            decision_cards = self._build_decision_cards(results) if getattr(self.args, 'decision_cards', False) else []
            saved: list[tuple[str, str]] = []
            if not self.args.no_report:
                saved, reports_saved = self._save_reports(results, investigation_id, decision_cards)
                succeeded = succeeded and reports_saved

            # 5. Terminal display
            if results:
                display_results(results)
            self._display_watchlist_changes(watchlist_changes)
            if keep_history:
                console.print(f"[dim]Investigation recorded locally: {investigation_id}[/]")
            elif getattr(self.args, "no_history", False):
                console.print("[dim]Investigation history storage disabled for this run.[/]")
            if decision_cards:
                self._display_decision_cards(decision_cards)
            for name, path in saved:
                console.print(Text.assemble((f"✓ {name} report saved: ", "green"), (path, "bold")))

            # 6. SIEM export (optional, opt-in)
            if getattr(self.args, 'export', None):
                succeeded = self._export_results(results, investigation_id) and succeeded

            # 7. Evidence pack (optional)
            if getattr(self.args, 'evidence_pack', False):
                try:
                    self._build_evidence_pack(investigation_id, results, decision_cards)
                except (OSError, ValueError) as exc:
                    succeeded = False
                    reason = redact_secrets(exc, *self.config.secret_values())
                    console.print(Text(f"✗ Evidence pack could not be saved: {reason}", style="red"))

            if privacy_mode != "local-only" and results and not any(result.sources for result in results):
                if any(result.failed_sources for result in results):
                    console.print("[red]✗ No source answered, so nothing could be assessed.[/]")
                    return False
            return succeeded

        except KeyboardInterrupt:
            console.print("\n[yellow]⚠  Interrupted by user.[/]")
            return False
        except Exception as e:
            reason = redact_secrets(e, *self.config.secret_values())
            console.print(Text(f"✗ Investigation failed: {reason}", style="red"))
            self.logger.debug("Engine error", exc_info=True)
            return False

    def _has_ioc_input(self) -> bool:
        return bool(
            self.args.ip or self.args.domain or self.args.hash or self.args.cve or self.args.file
            or getattr(self.args, "watchlist_scan", False)
        )

    def _run_history_command(self) -> bool | None:
        """Handle standalone search, timeline, retention, delete, and export actions."""
        if getattr(self.args, "history_delete", None):
            removed = self.store.delete_investigation(self.args.history_delete)
            if removed:
                console.print("[green]Deleted the selected local investigation.[/]")
            else:
                console.print("[yellow]No investigation matched that ID.[/]")
            return removed

        prune_days = getattr(self.args, "history_prune_days", None)
        if prune_days is not None:
            if not 1 <= prune_days <= 36_500:
                console.print("[red]--history-prune-days must be between 1 and 36500.[/]")
                return False
            cutoff = datetime.now(timezone.utc) - timedelta(days=prune_days)
            removed = self.store.prune_investigations(cutoff.isoformat())
            console.print(f"[green]Pruned {removed} investigation(s) older than {prune_days} day(s).[/]")
            return True

        raw_ioc = getattr(self.args, "history_ioc", None)
        if raw_ioc:
            self._warn_history_index_limit()
            type_name, separator, value = raw_ioc.partition(":")
            try:
                ioc_type = {item.value.lower(): item for item in IOCType}[type_name.strip().lower()]
                if not separator or not value:
                    raise ValueError("IOC must use TYPE:VALUE format")
                ioc = IOC(value=value, ioc_type=ioc_type)
                timeline = self.store.ioc_history(ioc, limit=getattr(self.args, "history_limit", 50))
                from src.reporters.history import display_history, display_related_iocs
                display_history(timeline, title=f"Saved timeline: {ioc.ioc_type.value} {ioc.value}")
                if self.store.history_truncated:
                    console.print("[yellow]⚠ Older observations exist; raise --history-limit to see them.[/]")
                display_related_iocs(self.store.related_iocs(ioc))
            except (KeyError, ValueError):
                console.print("[red]Invalid IOC. Use a supported TYPE:VALUE and a valid IOC value.[/]")
                return False
            return True

        list_requested = getattr(self.args, "history_list", False)
        query = getattr(self.args, "history_search", None)
        export_path = getattr(self.args, "history_export", None)
        filters_requested = any(
            getattr(self.args, name, None) is not None
            for name in ("history_type", "history_verdict", "history_severity", "history_after", "history_before")
        )
        if not (list_requested or query or export_path or filters_requested):
            return None

        self._warn_history_index_limit()

        try:
            rows = self.store.search_history(
                query,
                ioc_type=getattr(self.args, "history_type", None),
                verdict=getattr(self.args, "history_verdict", None),
                severity=getattr(self.args, "history_severity", None),
                since=getattr(self.args, "history_after", None),
                until=getattr(self.args, "history_before", None),
                limit=getattr(self.args, "history_limit", 50),
            )
        except ValueError as exc:
            self.logger.warning("History query rejected: %s", redact_secrets(exc, *self.config.secret_values()))
            console.print("[red]History query rejected. Check the query, filters, date range, and limit.[/]")
            return False

        if self.store.history_truncated:
            console.print(
                f"[yellow]⚠ Only the newest {len(rows)} matching observations are included; "
                "raise --history-limit (up to 500) or narrow the filters.[/]"
            )

        if export_path:
            try:
                destination = Path(export_path).expanduser()
                if not destination.parent.is_dir():
                    raise ValueError("export directory does not exist")
                export_rows = [
                    {
                        "investigation_id": row["investigation_id"],
                        "created_at": row["created_at"],
                        "result": sanitize_sensitive_data(row["result"], self.config.secret_values()),
                    }
                    for row in rows
                ]
                document = {
                    "tool": "ThreatLens",
                    "exported_at": datetime.now(timezone.utc).isoformat(),
                    "count": len(export_rows),
                    "results": export_rows,
                }
                with destination.open("x", encoding="utf-8", newline="\n") as handle:
                    json.dump(document, handle, indent=2, ensure_ascii=False)
                    handle.write("\n")
                console.print(f"[green]Exported {len(rows)} redacted history observation(s) to {escape(str(destination))}.[/]")
            except (OSError, ValueError) as exc:
                self.logger.warning("History export rejected: %s", redact_secrets(exc, *self.config.secret_values()))
                console.print("[red]History export failed. Choose a new filename in an existing directory.[/]")
                return False

        if list_requested or query:
            from src.reporters.history import display_history
            display_history(rows, title="Local Investigation History")
        return True

    def _warn_history_index_limit(self) -> None:
        """Tell the operator if legacy history exceeded the one-time index cap."""
        if self.store.history_index_limited():
            console.print(
                "[yellow]⚠ Legacy history indexing reached its safety cap; some oldest records may not be searchable.[/]"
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
            reason = redact_secrets(exc, *self.config.secret_values())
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
            self.logger.warning("Watchlist removal rejected: %s", redact_secrets(exc, *self.config.secret_values()))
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
        """Produce a Patch/Isolate/Monitor/Not-affected card for every CVE result."""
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

        return cards

    @staticmethod
    def _display_decision_cards(cards: list) -> None:
        body = Text()
        for index, card in enumerate(cards):
            body.append("\n\n" if index else "")
            body.append(card.cve_id, style="bold")
            body.append(": ")
            body.append(card.decision.value, style="bold cyan")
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
                details = {key: value for key, value in asset.items() if key != "match"}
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

    def _collect_iocs(self) -> List[IOC]:
        """Gather IOCs from CLI arguments and/or log file."""
        if getattr(self.args, "watchlist_scan", False):
            allow_private = (
                getattr(self.args, "privacy_mode", "standard") == "local-only"
                or getattr(self.args, "allow_private_iocs", False)
            )
            iocs = []
            blocked = []
            entries = self.store.list_watchlist()
            if len(entries) > self.config.max_iocs:
                console.print(
                    f"[yellow]⚠ Watchlist scan limited to {self.config.max_iocs} IOCs; "
                    f"{len(entries) - self.config.max_iocs} entries were skipped.[/]"
                )
            for entry in entries[:self.config.max_iocs]:
                try:
                    ioc_type = IOCType(entry["ioc_type"])
                    iocs.append(IOC(
                        validate_ioc(entry["ioc_value"], ioc_type, allow_private=allow_private), ioc_type,
                    ))
                except (IOCValidationError, ValueError):
                    blocked.append(entry["ioc_value"])
            if blocked:
                console.print(Text(
                    f"⚠ Not scanned, because these are private or reserved: {', '.join(blocked[:10])}"
                    + (f" and {len(blocked) - 10} more" if len(blocked) > 10 else "")
                    + ". --allow-private-iocs would send them to the providers.", style="yellow",
                ))
                self._watchlist_scan_invalid = not iocs
            return iocs
        iocs: List[IOC] = []
        parser = IOCParser(self.config.max_file_bytes, self.config.max_iocs, self.args.allow_private_iocs)

        # Explicit CLI inputs
        rejected: list[tuple[str, str]] = []
        explicit = IOCParser.from_args(
            ips=self.args.ip,
            domains=self.args.domain,
            hashes=self.args.hash,
            cves=self.args.cve,
            allow_private=self.args.allow_private_iocs,
            max_iocs=self.config.max_iocs,
            rejected=rejected,
        )
        for value, reason in rejected:
            console.print(Text(f"⚠ Skipped {value[:100]!r}: {reason}", style="yellow"))
        provided_count = sum(len(values or []) for values in (self.args.ip, self.args.domain, self.args.hash, self.args.cve))
        if provided_count > self.config.max_iocs:
            console.print(f"[yellow]⚠ Explicit IOC inputs limited to {self.config.max_iocs} values.[/]")
        iocs.extend(explicit)

        # Log file
        if self.args.file:
            log_format = getattr(self.args, "log_format", "auto") or "auto"
            if log_format == "auto":
                log_format = self._detect_log_format(self.args.file)

            if log_format == "text":
                console.print("[blue]📂 Parsing log file (text).[/]")
                parse_result = parser.parse_file(self.args.file)
                s = parse_result.stats
                console.print(
                    f"  Extracted → "
                    f"IPs: [cyan]{s['ip']}[/]  "
                    f"Domains: [cyan]{s['domain']}[/]  "
                    f"URLs: [cyan]{s['url']}[/]  "
                    f"Hashes: [cyan]{s['hash']}[/]  "
                    f"CVEs: [cyan]{s['cve']}[/]  "
                    f"[dim](skipped {s['ignored_private_ips']} private IPs)[/]"
                )
                iocs.extend(parse_result.iocs)
                if parse_result.file_names:
                    names = ", ".join(parse_result.file_names[:5])
                    console.print(Text(
                        f"  Skipped {len(parse_result.file_names)} name(s) that look like files ({names}); "
                        "use -d if one is a domain.", style="dim",
                    ))
                if parse_result.truncated:
                    console.print(f"[yellow]⚠ IOC limit ({self.config.max_iocs}) reached; remaining entries were skipped (see --max-iocs).[/]")
            else:
                console.print(f"[blue]📂 Parsing log file ({log_format}).[/]")
                log_result = self._parse_structured_log(log_format, self.args.file)
                console.print(
                    "  Extracted → " + "  ".join(f"[cyan]{k}[/]: {v}" for k, v in log_result.stats.items() if v)
                    + (f"  [dim](skipped {log_result.malformed_lines} malformed lines)[/]" if log_result.malformed_lines else "")
                )
                iocs.extend(log_result.iocs)
                if log_result.unrecognised:
                    console.print(
                        f"[yellow]⚠ No {log_format} event was recognised in this file; "
                        "check --log-format, or try --log-format jsonl.[/]"
                    )
                if log_result.truncated:
                    console.print("[yellow]⚠ Log parsing limit reached; remaining entries were skipped.[/]")

        # Deduplicate by value+type
        seen: set[str] = set()
        unique: List[IOC] = []
        for ioc in iocs:
            key = f"{ioc.ioc_type}:{ioc.value}"
            if key not in seen:
                seen.add(key)
                unique.append(ioc)

        if len(unique) > self.config.max_iocs:
            console.print(f"[yellow]⚠ IOC limit ({self.config.max_iocs}) reached; remaining entries were skipped.[/]")
        return unique[:self.config.max_iocs]

    def _detect_log_format(self, path: str) -> str:
        """Recognise a log by its first lines, for --log-format auto."""
        from src.parsers.common import check_file_size
        from src.parsers.ioc_parser import text_encoding

        try:
            check_file_size(path, self.config.max_file_bytes)
            with open(path, "rb") as handle:
                start = handle.read(64 * 1024)
        except OSError:
            return "text"
        head = start.decode(text_encoding(start), errors="replace").lstrip()
        if head.startswith(("#separator", "#fields")):
            return "zeek"
        if not head.startswith(("{", "[{", "[\n", "[\r", "[ ")):
            return "text"
        if '"event_type"' in head:
            return "suricata"
        if any(name in head for name in ('"EventData"', '"event_data"', '"EventID"')):
            return "sysmon"
        return "jsonl"

    def _parse_structured_log(self, log_format: str, path: str):
        limits = {
            "max_file_bytes": self.config.max_file_bytes, "max_lines": self.config.max_log_lines,
            "max_iocs": self.config.max_iocs, "allow_private": self.args.allow_private_iocs,
        }

        if log_format == "zeek":
            from src.parsers.zeek import ZeekParser
            return ZeekParser(**limits).parse_file(path)
        if log_format == "suricata":
            from src.parsers.suricata import SuricataParser
            return SuricataParser(**limits).parse_file(path)
        if log_format == "sysmon":
            from src.parsers.sysmon import SysmonParser
            return SysmonParser(**limits).parse_file(path)
        if log_format == "jsonl":
            from src.parsers.jsonl import JSONLParser
            return JSONLParser(**limits).parse_file(path)
        raise ValueError(f"Unsupported log format: {log_format}")

    def _run_enrichment(
        self, iocs: List[IOC], enrichers: list
    ) -> List[EnrichmentResult]:
        results: List[EnrichmentResult] = []

        # EPSS supports batch lookups; prefetch scores for every CVE in this
        # run up front so bulk CVE scans cost a handful of requests instead
        # of one request per CVE.
        for enricher in enrichers:
            if hasattr(enricher, "prefetch"):
                cve_values = [i.value for i in iocs if i.ioc_type == IOCType.CVE and not self._cached(i, enrichers)]
                try:
                    if cve_values:
                        enricher.prefetch(cve_values)
                except Exception as exc:  # noqa: BLE001 - each CVE is still looked up on its own
                    self.logger.warning("[%s] batch lookup failed: %s", enricher.name, type(exc).__name__)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TextColumn("({task.completed}/{task.total})"),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        ) as progress:
            task = progress.add_task("[cyan]Enriching IOCs...", total=len(iocs))

            for ioc in iocs:
                progress.update(
                    task,
                    description=f"[cyan]Enriching [bold]{ioc.ioc_type.value}[/]: {escape(ioc.value[:40])}",
                )
                local_only = getattr(self.args, "privacy_mode", "standard") == "local-only"
                if local_only:
                    result = (
                        self.store.get_cached_any_scope(ioc, int(time.time()))
                        if not self.args.no_cache
                        else None
                    )
                else:
                    result = self._cached(ioc, enrichers)
                if result:
                    result.cached = True
                    result.refresh(self.args.stale_after)
                    result.explanation.append("Returned from the local cache.")
                else:
                    if local_only:
                        result = EnrichmentResult(ioc=ioc)
                        result.errors["privacy"] = "No unexpired local result; external lookups are disabled"
                        result.set_verdict()
                    else:
                        try:
                            result = enrich_ioc(
                                ioc,
                                enrichers,
                                external_ioc=sanitize_ioc_for_external(ioc),
                                allow_private=self.args.allow_private_iocs,
                                stale_after_days=self.args.stale_after,
                            )
                        except KeyboardInterrupt:
                            self._interrupted = True  # keep what was already looked up
                            break
                    # An answer with a source missing is not reused, so the
                    # next run asks again instead of repeating the gap.
                    if not local_only and self.args.cache_ttl and not result.failed_sources:
                        self.store.cache_result(
                            result,
                            int(time.time()) + self.args.cache_ttl,
                            self._provider_scope(ioc, enrichers),
                        )
                results.append(result)
                progress.advance(task)

        return results

    @staticmethod
    def _provider_scope(ioc: IOC, enrichers: list) -> str:
        # The prefix changes with the verdict rules, so results cached under
        # older rules are looked up again instead of repeating a wrong verdict.
        return "v3:" + ",".join(sorted(e.name for e in enrichers if ioc.ioc_type in e.supports))

    def _cached(self, ioc: IOC, enrichers: list) -> EnrichmentResult | None:
        if self.args.no_cache or getattr(self.args, "watchlist_scan", False):
            return None
        return self.store.get_cached(ioc, int(time.time()), self._provider_scope(ioc, enrichers))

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
                reason = redact_secrets(exc, *self.config.secret_values())
                console.print(Text(f"✗ {name} report could not be saved: {reason}", style="red"))
        return saved, succeeded

    @staticmethod
    def _ioc_type_summary(iocs: List[IOC]) -> str:
        from collections import Counter
        counts = Counter(i.ioc_type.value for i in iocs)
        return "  " + "  ".join(f"[cyan]{t}[/]: {c}" for t, c in sorted(counts.items()))
