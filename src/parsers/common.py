"""
Shared streaming/validation helpers for log-format IOC parsers
(Zeek, Suricata, Sysmon, generic JSONL).

Centralises the two things every one of these parsers must do consistently:

1. Stream the file line-by-line rather than loading it fully into memory —
   these logs (conn.log, eve.json, Sysmon exports) can be very large.
2. Never trust extracted values as-is: every candidate IOC is passed
   through ``validate_ioc`` before being accepted, and per-line/per-event
   errors never abort the whole parse — one malformed line is skipped, not
   fatal.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
import os
import stat
from typing import Callable, Iterator

from src.models import IOC, IOCType
from src.parsers.ioc_parser import text_encoding
from src.utils.security import IOCValidationError, validate_ioc


@dataclass
class LogParseResult:
    iocs: list[IOC]
    stats: dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    malformed_lines: int = 0
    unrecognised: bool = False  # readable, but not in the expected format


class LogFileTooLargeError(ValueError):
    """Raised when a log file exceeds the configured size limit."""


MAX_LOG_LINE_CHARS = 1 * 1024 * 1024


def check_file_size(path: str, max_file_bytes: int) -> Path:
    if not isinstance(path, str) or not path or len(path) > 4096 or any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        raise ValueError("Log file path is invalid")
    file_path = Path(path)
    try:
        with file_path.open("rb") as handle:
            file_stat = os.fstat(handle.fileno())
    except FileNotFoundError:
        raise FileNotFoundError("Log file not found") from None
    if not stat.S_ISREG(file_stat.st_mode):
        raise ValueError("Log input must be a regular file")
    if file_stat.st_size > max_file_bytes:
        raise LogFileTooLargeError("Log file exceeds the configured size limit")
    return file_path


def iter_text_lines(path: str, max_file_bytes: int, max_lines: int) -> Iterator[tuple[int, str, bool]]:
    """
    Stream a text file line-by-line.
    Yields (line_number, line, truncated_flag). Once max_lines is reached,
    yields a final (line_number, "", True) sentinel and stops.
    """
    file_path = check_file_size(path, max_file_bytes)
    with file_path.open("rb") as probe:
        start = probe.read(4)
    if start.startswith(b"\x1f\x8b"):
        raise ValueError("Log file is compressed; unpack it first")
    with file_path.open("r", encoding=text_encoding(start), errors="replace") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("Log input must be a regular file")
        if os.fstat(handle.fileno()).st_size > max_file_bytes:
            raise LogFileTooLargeError("Log file exceeds the configured size limit")
        line_number = 0
        while True:
            line = handle.readline(MAX_LOG_LINE_CHARS + 1)
            if not line:
                return
            line_number += 1
            if line_number > max_lines:
                yield line_number, "", True
                return
            if len(line.rstrip("\r\n")) > MAX_LOG_LINE_CHARS:
                raise LogFileTooLargeError("Log line exceeds the configured per-line limit")
            yield line_number, line.rstrip("\n").rstrip("\r"), False


def _read_json_document(path: str, max_file_bytes: int) -> list | None:
    """Events of a file that is one JSON array or one indented object."""
    data = check_file_size(path, max_file_bytes).read_bytes()
    try:
        document = json.loads(data.decode(text_encoding(data), errors="replace"))
    except (ValueError, RecursionError):
        return None
    return document if isinstance(document, list) else [document]


def iter_jsonl_events(
    path: str, max_file_bytes: int, max_lines: int, on_truncated: Callable[[], None] | None = None
) -> Iterator[tuple[int, dict | None]]:
    """
    Stream a JSON-Lines file (one JSON object per line), tolerating
    malformed lines. Yields (line_number, parsed_dict_or_None).
    A None event means the line was malformed and should be skipped by
    the caller (and counted) rather than aborting the whole parse.
    """
    first = True
    for line_number, raw_line, truncated in iter_text_lines(path, max_file_bytes, max_lines):
        if truncated:
            if on_truncated:
                on_truncated()
            return
        line = raw_line.strip()
        if not line:
            continue
        if first:
            first = False
            events = _read_json_document(path, max_file_bytes) if line[0] == "[" or line == "{" else None
            if events is not None:
                for index, event in enumerate(events[:max_lines], 1):
                    yield index, event if isinstance(event, dict) else None
                if len(events) > max_lines and on_truncated:
                    on_truncated()
                return
        try:
            event = json.loads(line)
        except (ValueError, TypeError, RecursionError):
            yield line_number, None
            continue
        yield line_number, event if isinstance(event, dict) else None


class IOCCollector:
    """De-duplicating, validating, size-bounded IOC accumulator."""

    def __init__(self, max_iocs: int, *, allow_private: bool = False):
        self.max_iocs = max_iocs
        self.allow_private = allow_private
        self.iocs: list[IOC] = []
        self.truncated = False
        self._seen: set[str] = set()

    def mark_truncated(self) -> None:
        self.truncated = True

    def add_host(self, value: object) -> None:
        """Add a host name, or the IP a log recorded in its place, without its port."""
        if not isinstance(value, str):
            return
        host = value.strip()
        if host.startswith("["):
            host = host[1:].partition("]")[0]
        elif host.count(":") == 1:
            host = host.partition(":")[0]
        try:
            ipaddress.ip_address(host)
        except ValueError:
            self.add(host, IOCType.DOMAIN)
        else:
            self.add(host, IOCType.IP)

    def add_request(self, host: object, target: object, scheme: str = "http", port: object = None) -> None:
        """Add the URL of an HTTP request. Proxies log the whole URL as its target."""
        if not isinstance(target, str) or not target:
            return
        if target.lower().startswith(("http://", "https://")):
            self.add(target, IOCType.URL)
        elif isinstance(host, str) and host and target.startswith("/"):
            standard = 443 if scheme == "https" else 80
            if isinstance(port, int) and not isinstance(port, bool) and port != standard and ":" not in host:
                host = f"{host}:{port}"
            self.add(f"{scheme}://{host}{target}", IOCType.URL)

    def add(self, value: object, ioc_type: IOCType) -> None:
        if not value or not isinstance(value, str) or self.truncated:
            return
        if len(self.iocs) >= self.max_iocs:
            self.truncated = True
            return
        try:
            canonical = validate_ioc(value, ioc_type, allow_private=self.allow_private)
        except IOCValidationError:
            return
        key = f"{ioc_type}:{canonical}"  # the path of a URL is case-sensitive
        if key in self._seen:
            return
        self._seen.add(key)
        self.iocs.append(IOC(value=canonical, ioc_type=ioc_type))

    def stats(self) -> dict[str, int]:
        counts: dict[str, int] = {t.value.lower(): 0 for t in IOCType}
        for ioc in self.iocs:
            counts[ioc.ioc_type.value.lower()] += 1
        return counts
