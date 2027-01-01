"""
Suricata Parser — extracts IOCs from Suricata's ``eve.json`` output
(one JSON event per line: alert, dns, http, tls, fileinfo, flow, ...).

Streams the file line-by-line via the shared JSONL reader; a malformed
line is skipped and counted, never fatal to the rest of the parse. Every
extracted value is validated through ``validate_ioc`` before acceptance.
"""

from __future__ import annotations

from src.models import IOCType
from src.parsers.common import IOCCollector, LogParseResult, iter_jsonl_events

_RELEVANT_EVENT_TYPES = {"alert", "dns", "http", "tls", "fileinfo", "flow", "ssh", "smtp"}


def _dicts(value: object) -> list[dict]:
    """The objects in a list, whatever else a log put there."""
    return [item for item in value[:1000] if isinstance(item, dict)] if isinstance(value, list) else []


class SuricataParser:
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
            event_type = event.get("event_type")
            recognised += isinstance(event_type, str)
            if not isinstance(event_type, str) or event_type not in _RELEVANT_EVENT_TYPES:
                continue
            self._extract_event(event, collector)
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
    def _extract_event(event: dict, collector: IOCCollector) -> None:
        collector.add(event.get("src_ip"), IOCType.IP)
        collector.add(event.get("dest_ip"), IOCType.IP)

        dns = event.get("dns")
        if isinstance(dns, dict):
            for query in (dns, *_dicts(dns.get("queries")), *_dicts(dns.get("query"))):
                collector.add(query.get("rrname"), IOCType.DOMAIN)
            for answer in _dicts(dns.get("answers")):
                if answer.get("rrtype") in ("A", "AAAA"):
                    collector.add(answer.get("rdata"), IOCType.IP)
                elif answer.get("rrtype") == "CNAME":
                    collector.add(answer.get("rdata"), IOCType.DOMAIN)
            grouped = dns.get("grouped")
            for record_type in ("A", "AAAA"):
                addresses = grouped.get(record_type) if isinstance(grouped, dict) else None
                for address in addresses[:1000] if isinstance(addresses, list) else []:
                    collector.add(address, IOCType.IP)

        http = event.get("http")
        if isinstance(http, dict):
            hostname = http.get("hostname")
            collector.add_host(hostname)
            scheme = "https" if event.get("app_proto") == "tls" else "http"
            collector.add_request(hostname, http.get("url"), scheme, http.get("http_port"))

        tls = event.get("tls")
        if isinstance(tls, dict):
            collector.add_host(tls.get("sni"))

        for fileinfo in (*_dicts([event.get("fileinfo")]), *_dicts(event.get("files"))):
            for hash_field in ("md5", "sha1", "sha256"):
                collector.add(fileinfo.get(hash_field), IOCType.HASH)
