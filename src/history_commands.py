"""
History commands — search, timeline, retention, deletion and export of saved
investigations. They run on their own and never contact a provider.
"""

from __future__ import annotations

import argparse
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

from rich.console import Console
from rich.markup import escape

from src.models import IOC, IOCType
from src.reporters.history import display_history, display_related_iocs
from src.storage import InvestigationStore
from src.utils.config import Config
from src.utils.security import redact_secrets, sanitize_sensitive_data


class HistoryCommands:
    def __init__(
        self, config: Config, logger: logging.Logger, args: argparse.Namespace, store: InvestigationStore,
        console: Console,
    ):
        self.config = config
        self.logger = logger
        self.args = args
        self.store = store
        self.console = console

    def run(self) -> bool | None:
        """Run the requested history command. None means that there is none."""
        if self._option("history_delete"):
            return self._delete(self.args.history_delete)
        if self._option("history_prune_days") is not None:
            return self._prune(self.args.history_prune_days)
        if self._option("history_ioc"):
            return self._show_timeline(self.args.history_ioc)
        filters = ("history_type", "history_verdict", "history_severity", "history_after", "history_before")
        if any(map(self._option, ("history_list", "history_search", "history_export"))) or any(
            self._option(name) is not None for name in filters
        ):
            return self._search()
        return None

    def _option(self, name: str):
        return getattr(self.args, name, None)

    def _delete(self, investigation_id: str) -> bool:
        removed = self.store.delete_investigation(investigation_id)
        self.console.print(
            "[green]Deleted the selected local investigation.[/]" if removed
            else "[yellow]No investigation matched that ID.[/]"
        )
        return removed

    def _prune(self, days: int) -> bool:
        if not 1 <= days <= 36_500:
            self.console.print("[red]--history-prune-days must be between 1 and 36500.[/]")
            return False
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        removed = self.store.prune_investigations(cutoff.isoformat())
        self.console.print(f"[green]Pruned {removed} investigation(s) older than {days} day(s).[/]")
        return True

    def _show_timeline(self, raw_ioc: str) -> bool:
        self.warn_index_limit()
        type_name, separator, value = raw_ioc.partition(":")
        try:
            ioc_type = {item.value.lower(): item for item in IOCType}[type_name.strip().lower()]
            if not separator or not value:
                raise ValueError("IOC must use TYPE:VALUE format")
            ioc = IOC(value=value, ioc_type=ioc_type)
            timeline = self.store.ioc_history(ioc, limit=getattr(self.args, "history_limit", 50))
            display_history(timeline, title=f"Saved timeline: {ioc.ioc_type.value} {ioc.value}")
            if self.store.history_truncated:
                self.console.print("[yellow]⚠ Older observations exist; raise --history-limit to see them.[/]")
            display_related_iocs(self.store.related_iocs(ioc))
        except (KeyError, ValueError):
            self.console.print("[red]Invalid IOC. Use a supported TYPE:VALUE and a valid IOC value.[/]")
            return False
        return True

    def _search(self) -> bool:
        self.warn_index_limit()
        try:
            rows = self.store.search_history(
                self._option("history_search"),
                ioc_type=self._option("history_type"),
                verdict=self._option("history_verdict"),
                severity=self._option("history_severity"),
                since=self._option("history_after"),
                until=self._option("history_before"),
                limit=getattr(self.args, "history_limit", 50),
            )
        except ValueError as exc:
            self.logger.warning("History query rejected: %s", redact_secrets(exc, *self.config.secret_values()))
            self.console.print("[red]History query rejected. Check the query, filters, date range, and limit.[/]")
            return False

        if self.store.history_truncated:
            self.console.print(
                f"[yellow]⚠ Only the newest {len(rows)} matching observations are included; "
                "raise --history-limit (up to 500) or narrow the filters.[/]"
            )
        if self._option("history_export") and not self._export(rows, self.args.history_export):
            return False
        if self._option("history_list") or self._option("history_search"):
            display_history(rows, title="Local Investigation History")
        return True

    def _export(self, rows: list[dict], path: str) -> bool:
        """Write the rows, without secrets, to a new file."""
        document = {
            "tool": "ThreatLens",
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "count": len(rows),
            "results": [
                {
                    "investigation_id": row["investigation_id"],
                    "created_at": row["created_at"],
                    "result": sanitize_sensitive_data(row["result"], self.config.secret_values()),
                }
                for row in rows
            ],
        }
        try:
            destination = Path(path).expanduser()
            if not destination.parent.is_dir():
                raise ValueError("export directory does not exist")
            with destination.open("x", encoding="utf-8", newline="\n") as handle:
                json.dump(document, handle, indent=2, ensure_ascii=False)
                handle.write("\n")
        except (OSError, ValueError) as exc:
            self.logger.warning("History export rejected: %s", redact_secrets(exc, *self.config.secret_values()))
            self.console.print("[red]History export failed. Choose a new filename in an existing directory.[/]")
            return False
        self.console.print(
            f"[green]Exported {len(rows)} redacted history observation(s) to {escape(str(destination))}.[/]"
        )
        return True

    def warn_index_limit(self) -> None:
        """Tell the operator if legacy history exceeded the one-time index cap."""
        if self.store.history_index_limited():
            self.console.print(
                "[yellow]⚠ Legacy history indexing reached its safety cap; some oldest records may not be searchable.[/]"
            )
