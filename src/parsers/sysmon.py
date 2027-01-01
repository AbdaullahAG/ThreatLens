"""
Sysmon Parser — extracts IOCs from Sysmon Windows Event Log exports
converted to JSON Lines (e.g. via ``evtx_dump`` / ``python-evtx`` /
Windows Event Forwarding pipelines that emit JSON).

Only JSON input is accepted. Raw XML .evtx-derived XML is intentionally
not parsed directly by this module: Python's standard-library XML parsers
are vulnerable to entity-expansion and external-entity attacks on
untrusted input, and no safe (defused) XML library ships in this
project's dependencies. Convert XML exports to JSON first (most Sysmon
export tooling supports this natively) before handing the file to
ThreatLens.

Covers the two event types that carry the most IOC value:
  * Event ID 1  — Process Create (Hashes, Image, CommandLine)
  * Event ID 3  — Network Connect (DestinationIp, DestinationHostname)
"""

from __future__ import annotations

from src.models import IOCType
from src.parsers.common import IOCCollector, LogParseResult, iter_jsonl_events

_PROCESS_CREATE = "1"
_NETWORK_CONNECT = "3"
_ALLOWED_EVENT_FIELDS = {"Hashes", "DestinationIp", "SourceIp", "DestinationHostname"}


def _named_values(event_data: object) -> dict:
    """Fields of an EventData block, written as an object or as a list of name/value pairs."""
    if not isinstance(event_data, dict):
        return {}
    data = event_data.get("Data")
    if isinstance(data, dict):
        return data
    if not isinstance(data, list):
        return event_data
    named = {}
    for item in data[:128]:
        if isinstance(item, dict):
            name = item.get("@Name") or item.get("Name")
            if isinstance(name, str):
                named[name] = next((item[key] for key in ("#text", "Value", "text") if key in item), None)
    return named


def _event_data(event: dict) -> dict:
    """
    Normalise the shapes in which JSON-exported Sysmon events show up: a flat
    object, an ``EventData`` block, the Windows Event Log shape
    ``{"Event": {"System": ..., "EventData": ...}}`` (evtx_dump, python-evtx),
    and Winlogbeat's ``{"winlog": {"event_data": ...}}``.
    """
    nested, winlog = event.get("Event"), event.get("winlog")
    if isinstance(winlog, dict):
        fields = _named_values(winlog.get("event_data"))
    elif isinstance(nested, dict):
        fields = _named_values(nested.get("EventData"))
    elif isinstance(event.get("EventData"), dict):
        fields = _named_values(event["EventData"])
    else:
        fields = event
    return {
        key: value for key, value in fields.items()
        if key in _ALLOWED_EVENT_FIELDS and isinstance(value, str) and len(value) <= 4096
    }


def _event_id(event: dict) -> str | None:
    """The event's ID as text, or None if this is not a Windows event."""
    nested, winlog = event.get("Event"), event.get("winlog")
    system = nested.get("System") if isinstance(nested, dict) else event.get("System")
    candidates = (
        event.get("EventID"),
        system.get("EventID") if isinstance(system, dict) else None,
        winlog.get("event_id") if isinstance(winlog, dict) else None,
    )
    for value in candidates:
        if isinstance(value, dict):
            value = value.get("#text", value.get("Value"))
        if isinstance(value, (int, str)) and not isinstance(value, bool):
            return str(value).strip()
    return None


class SysmonParser:
    def __init__(
        self, max_file_bytes: int = 50 * 1024 * 1024, max_lines: int = 500_000, max_iocs: int = 5_000,
        allow_private: bool = False,
    ):
        self.max_file_bytes = max_file_bytes
        self.max_lines = max_lines
        self.max_iocs = max_iocs
        self.allow_private = allow_private

    def parse_file(self, path: str) -> LogParseResult:
        collector = IOCCollector(self.max_iocs, allow_private=self.allow_private)
        malformed = recognised = readable = 0

        for _line_number, event in iter_jsonl_events(
            path, self.max_file_bytes, self.max_lines, collector.mark_truncated
        ):
            if event is None:
                malformed += 1
                continue
            readable += 1
            event_id = _event_id(event)
            recognised += event_id is not None
            data = _event_data(event)
            if event_id == _PROCESS_CREATE:
                self._extract_process_create(data, collector)
            elif event_id == _NETWORK_CONNECT:
                self._extract_network_connect(data, collector)
            if collector.truncated:
                break

        return LogParseResult(
            iocs=collector.iocs,
            stats=collector.stats(),
            truncated=collector.truncated,
            malformed_lines=malformed,
            unrecognised=bool(readable and not recognised),
        )

    @staticmethod
    def _extract_process_create(data: dict, collector: IOCCollector) -> None:
        hashes_field = data.get("Hashes")
        if isinstance(hashes_field, str):
            # Format: "MD5=...,SHA256=...,IMPHASH=..."
            for pair in hashes_field.split(","):
                if "=" not in pair:
                    continue
                algo, _, value = pair.partition("=")
                if algo.strip().upper() in ("MD5", "SHA1", "SHA256"):
                    collector.add(value.strip(), IOCType.HASH)

    @staticmethod
    def _extract_network_connect(data: dict, collector: IOCCollector) -> None:
        collector.add(data.get("DestinationIp"), IOCType.IP)
        collector.add(data.get("SourceIp"), IOCType.IP)
        collector.add_host(data.get("DestinationHostname"))
