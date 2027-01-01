"""
IOC collection — from the command line, a log file or the local watchlist.
"""

from __future__ import annotations

import argparse

from rich.console import Console
from rich.text import Text

from src.models import IOC, IOCType
from src.parsers.common import check_file_size
from src.parsers.ioc_parser import IOCParser, text_encoding
from src.parsers.jsonl import JSONLParser
from src.parsers.suricata import SuricataParser
from src.parsers.sysmon import SysmonParser
from src.parsers.zeek import ZeekParser
from src.storage import InvestigationStore
from src.utils.config import Config
from src.utils.security import IOCValidationError, validate_ioc

_LOG_PARSERS = {"zeek": ZeekParser, "suricata": SuricataParser, "sysmon": SysmonParser, "jsonl": JSONLParser}


class IOCCollector:
    def __init__(self, config: Config, args: argparse.Namespace, store: InvestigationStore, console: Console):
        self.config = config
        self.args = args
        self.store = store
        self.console = console
        self.all_blocked = False  # a watchlist that holds only private addresses

    def collect(self) -> list[IOC]:
        """Gather IOCs from CLI arguments and/or log file."""
        if getattr(self.args, "watchlist_scan", False):
            return self._from_watchlist()
        iocs = self._from_arguments()
        if self.args.file:
            iocs.extend(self._from_file(self.args.file))

        unique = list({(ioc.ioc_type, ioc.value): ioc for ioc in iocs}.values())

        if len(unique) > self.config.max_iocs:
            self.console.print(f"[yellow]⚠ IOC limit ({self.config.max_iocs}) reached; remaining entries were skipped.[/]")
        return unique[:self.config.max_iocs]

    def _from_watchlist(self) -> list[IOC]:
        allow_private = (
            getattr(self.args, "privacy_mode", "standard") == "local-only"
            or getattr(self.args, "allow_private_iocs", False)
        )
        iocs = []
        blocked = []
        entries = self.store.list_watchlist()
        if len(entries) > self.config.max_iocs:
            self.console.print(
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
            self.console.print(Text(
                f"⚠ Not scanned, because these are private or reserved: {', '.join(blocked[:10])}"
                + (f" and {len(blocked) - 10} more" if len(blocked) > 10 else "")
                + ". --allow-private-iocs would send them to the providers.", style="yellow",
            ))
            self.all_blocked = not iocs
        return iocs

    def _from_arguments(self) -> list[IOC]:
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
            self.console.print(Text(f"⚠ Skipped {value[:100]!r}: {reason}", style="yellow"))
        provided_count = sum(len(values or []) for values in (self.args.ip, self.args.domain, self.args.hash, self.args.cve))
        if provided_count > self.config.max_iocs:
            self.console.print(f"[yellow]⚠ Explicit IOC inputs limited to {self.config.max_iocs} values.[/]")
        return explicit

    def _from_file(self, path: str) -> list[IOC]:
        log_format = getattr(self.args, "log_format", "auto") or "auto"
        if log_format == "auto":
            log_format = self._detect_log_format(path)
        self.console.print(f"[blue]📂 Parsing log file ({log_format}).[/]")
        return self._from_text(path) if log_format == "text" else self._from_structured_log(log_format, path)

    def _from_text(self, path: str) -> list[IOC]:
        parser = IOCParser(self.config.max_file_bytes, self.config.max_iocs, self.args.allow_private_iocs)
        result = parser.parse_file(path)
        labels = (("IPs", "ip"), ("Domains", "domain"), ("URLs", "url"), ("Hashes", "hash"), ("CVEs", "cve"))
        self.console.print(
            "  Extracted → " + "  ".join(f"{label}: [cyan]{result.stats[name]}[/]" for label, name in labels)
            + f"  [dim](skipped {result.stats['ignored_private_ips']} private IPs)[/]"
        )
        if result.file_names:
            self.console.print(Text(
                f"  Skipped {len(result.file_names)} name(s) that look like files "
                f"({', '.join(result.file_names[:5])}); use -d if one is a domain.", style="dim",
            ))
        if result.truncated:
            self.console.print(
                f"[yellow]⚠ IOC limit ({self.config.max_iocs}) reached; remaining entries were skipped "
                "(see --max-iocs).[/]"
            )
        return result.iocs

    def _from_structured_log(self, log_format: str, path: str) -> list[IOC]:
        result = _LOG_PARSERS[log_format](
            max_file_bytes=self.config.max_file_bytes, max_lines=self.config.max_log_lines,
            max_iocs=self.config.max_iocs, allow_private=self.args.allow_private_iocs,
        ).parse_file(path)
        self.console.print(
            "  Extracted → " + "  ".join(f"[cyan]{name}[/]: {count}" for name, count in result.stats.items() if count)
            + (f"  [dim](skipped {result.malformed_lines} malformed lines)[/]" if result.malformed_lines else "")
        )
        if result.unrecognised:
            self.console.print(
                f"[yellow]⚠ No {log_format} event was recognised in this file; "
                "check --log-format, or try --log-format jsonl.[/]"
            )
        if result.truncated:
            self.console.print("[yellow]⚠ Log parsing limit reached; remaining entries were skipped.[/]")
        return result.iocs

    def _detect_log_format(self, path: str) -> str:
        """Recognise a log by its first lines, for --log-format auto."""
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
