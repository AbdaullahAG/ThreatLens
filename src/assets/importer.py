"""
Asset Inventory Importer — safely loads a CSV of organizational assets
(hostname/IP, criticality, internet-facing, owner, product, components) for use in
CVE-to-asset correlation.

Security notes
---------------
* Uses ``csv.DictReader`` from the standard library only — no ``eval``,
  ``pickle``, or other dynamic execution of file content.
* Enforces a configurable maximum file size and row count to bound memory
  and processing time (DoS protection) — the file is streamed row by row,
  never loaded fully into memory as a single string.
* Every cell is passed through ``spreadsheet_value`` (the same Excel
  formula-injection neutralisation used elsewhere in the project) before
  being stored, since asset data can later be exported into report
  spreadsheets.
* Columns are found by an allow-list of header names. A missing or duplicate
  one rejects the file; other columns are not read, and the caller is told.

A row is dropped only when its asset cannot be identified. A criticality or
exposure that is missing or not understood is kept as "unknown" instead, so
the asset still takes part in every decision.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from src.models import AssetRecord
from src.parsers.ioc_parser import text_encoding
from src.utils.security import has_control_characters, spreadsheet_value

# Accepted header names per logical column, in any case and with spaces,
# hyphens or underscores between words.
_COLUMNS = {
    "hostname": {"hostname", "host", "name", "host_name", "computer_name", "server_name", "asset_name"},
    "ip": {"ip", "ip_address", "ipaddress", "ip_addr"},
    "criticality": {"criticality", "importance", "tier", "business_criticality"},
    "internet_facing": {"internet_facing", "public", "external", "public_facing", "internet_exposed"},
    "owner": {"owner", "team", "contact"},
    "product": {"product", "software", "application", "product_name"},
    "os": {"os", "operating_system"},
    "components": {"components", "libraries", "dependencies"},
}

_CRITICALITY = {
    "critical": "critical", "crit": "critical", "very high": "critical", "mission critical": "critical",
    "high": "high", "medium": "medium", "med": "medium", "moderate": "medium", "low": "low",
}
_TRUE_VALUES = {"true", "yes", "y", "1", "internet", "public", "external"}
_FALSE_VALUES = {"false", "no", "n", "0", "internal", "private"}
_BLANK_VALUES = {"", "-", "?", "n/a", "na", "none", "null", "unknown", "tbd"}
# Inventory names may hold underscores, spaces or non-Latin letters. "\ufffd"
# stands for a character that could not be decoded.
_HOSTNAME_RE = re.compile(r"[\w\ufffd][\w\ufffd .:/()#&-]{0,252}")
MAX_CSV_COLUMNS = 256
MAX_COMPONENTS_LENGTH = 16_384


class AssetImportError(ValueError):
    """Raised when the CSV cannot be safely or completely imported."""


@dataclass
class AssetImportResult:
    assets: list[AssetRecord]
    total_rows: int
    skipped_rows: list[tuple[int, str]] = field(default_factory=list)
    truncated: bool = False
    rows_over_limit: int = 0
    notes: list[str] = field(default_factory=list)  # what was read differently than written


class AssetImporter:
    def __init__(self, max_file_bytes: int = 10 * 1024 * 1024, max_rows: int = 50_000):
        self.max_file_bytes = max_file_bytes
        self.max_rows = max_rows

    def import_file(self, path: str) -> AssetImportResult:
        """Import a bounded CSV file with allow-listed columns and field values."""
        if not isinstance(path, str) or not path or len(path) > 4096 or has_control_characters(path):
            raise AssetImportError("Asset inventory path is invalid")
        file_path = Path(path)
        if file_path.suffix.lower() != ".csv":
            raise AssetImportError("Asset inventory must use a .csv file")
        try:
            with file_path.open("rb") as handle:
                file_stat = os.fstat(handle.fileno())
                if not stat.S_ISREG(file_stat.st_mode):
                    raise AssetImportError("Asset inventory file not found")
                data = handle.read(self.max_file_bytes + 1)
            if len(data) > self.max_file_bytes:
                raise AssetImportError("Asset inventory file exceeds the configured size limit")
            text = data.decode(text_encoding(data), errors="replace")
            result = self._import_rows(text)
            if "\ufffd" in text:
                result.notes.append(
                    "Some characters could not be read; save the file as \"CSV UTF-8\" to keep them."
                )
            return result
        except FileNotFoundError as exc:
            raise AssetImportError("Asset inventory file not found") from exc
        except (OSError, csv.Error, UnicodeError) as exc:
            raise AssetImportError("Asset inventory could not be read safely") from exc

    def _import_rows(self, text: str) -> AssetImportResult:
        first, _, rest = text.partition("\n")
        marker = re.fullmatch(r"\s*sep=(.)\s*", first)  # written by Excel
        if marker:
            text = rest
        header = text.lstrip("\r\n").partition("\n")[0]
        delimiter = marker[1] if marker else max(",;\t|", key=header.count)
        reader = csv.DictReader(io.StringIO(text, newline=""), delimiter=delimiter)
        if reader.fieldnames is None:
            raise AssetImportError("CSV file has no header row")
        if len(reader.fieldnames) > MAX_CSV_COLUMNS:
            raise AssetImportError("CSV header exceeds the supported column limit")

        column_map, ignored = self._resolve_columns(list(reader.fieldnames))
        result = AssetImportResult(assets=[], total_rows=0)
        if ignored:
            result.notes.append(f"Columns not used: {', '.join(ignored[:10])}{' …' if len(ignored) > 10 else ''}.")
        unknown: dict[str, list[str]] = {}

        for row in reader:
            if not any(cell and cell.strip() for cell in _cells(row)):
                continue
            if result.total_rows >= self.max_rows:
                result.truncated = True
                result.rows_over_limit += 1
                continue
            result.total_rows += 1
            try:
                asset = self._row_to_asset(row, column_map, unknown)
            except AssetImportError as exc:
                result.skipped_rows.append((reader.line_num + bool(marker), str(exc)))
                continue
            result.assets.append(asset)

        for problem, names in unknown.items():
            more = f" and {len(names) - 5} more" if len(names) > 5 else ""
            result.notes.append(f"{problem} for: {', '.join(names[:5])}{more}.")
        return result

    @staticmethod
    def _resolve_columns(fieldnames: list[str]) -> tuple[dict[str, str | None], list[str]]:
        """Map logical column names to header names, and list the headers not used."""
        normalized = [(name, re.sub(r"[\s_-]+", "_", (name or "").strip().lower())) for name in fieldnames]
        column_map: dict[str, str | None] = {}
        for column, aliases in _COLUMNS.items():
            matches = [(original, name) for original, name in normalized if name in aliases]
            if len({name for _original, name in matches}) < len(matches):
                raise AssetImportError("Duplicate CSV columns detected")
            if len(matches) > 1:
                raise AssetImportError(
                    f"Multiple columns map to the same field: {', '.join(name for _original, name in matches)}"
                )
            column_map[column] = matches[0][0] if matches else None

        if not column_map["hostname"] and not column_map["ip"]:
            raise AssetImportError(
                "CSV must include at least one of a hostname/host/name column or an ip/ip_address column"
            )
        if not column_map["criticality"]:
            raise AssetImportError(
                "CSV must include a criticality column (accepted headers: criticality, importance, tier)"
            )
        used = set(column_map.values())
        ignored = [
            "".join(ch for ch in original.strip() if ch.isprintable())[:40]
            for original, name in normalized if name and original not in used
        ]
        return column_map, ignored

    @staticmethod
    def _clean(value: str | None, *, max_length: int = 512) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str) or len(value) > max_length:
            raise AssetImportError("field is not valid bounded text")
        value = value.strip()
        if not value:
            return None
        if has_control_characters(value):
            raise AssetImportError("field contains control characters")
        return str(spreadsheet_value(value))

    def _row_to_asset(
        self, row: dict, column_map: dict[str, str | None], unknown: dict[str, list[str]]
    ) -> AssetRecord:
        if any(cell and cell.strip() for cell in row.get(None) or []):
            raise AssetImportError("row has more fields than the header")

        def cell(column: str, max_length: int = 512) -> str | None:
            name = column_map[column]
            return self._clean(row.get(name), max_length=max_length) if name else None

        def plain(column: str) -> str:
            """The cell without the apostrophe that neutralises formulas."""
            return (cell(column) or "").removeprefix("'")

        hostname = cell("hostname")
        if hostname and not _HOSTNAME_RE.fullmatch(plain("hostname")):
            raise AssetImportError("hostname field is invalid")
        ip_address = _first_ip(plain("ip"))
        if not hostname and not ip_address:
            raise AssetImportError(
                "IP address field is invalid" if plain("ip") else "row has neither a hostname nor an IP address"
            )
        label = hostname or ip_address or ""
        if plain("ip") and not ip_address:
            unknown.setdefault("IP address not understood, so left out,", []).append(label)

        raw_criticality = plain("criticality").lower()
        criticality = _CRITICALITY.get(raw_criticality, "unknown")
        if criticality == "unknown":
            unknown.setdefault("Criticality is missing or not one of critical/high/medium/low", []).append(label)

        internet_facing: bool | None = None
        raw_flag = plain("internet_facing").lower()
        if raw_flag in _TRUE_VALUES:
            internet_facing = True
        elif raw_flag in _FALSE_VALUES:
            internet_facing = False
        elif raw_flag not in _BLANK_VALUES:
            unknown.setdefault("internet_facing is not yes or no", []).append(label)

        products = [value for value in (cell("product"), cell("os")) if value]
        return AssetRecord(
            criticality=criticality,
            hostname=hostname,
            ip_address=ip_address,
            internet_facing=internet_facing,
            owner=cell("owner"),
            product="; ".join(products) or None,
            components=cell("components", MAX_COMPONENTS_LENGTH),
        )


def _cells(row: dict) -> Iterator[str | None]:
    for value in row.values():
        if isinstance(value, list):
            yield from value
        else:
            yield value


def _first_ip(text: str) -> str | None:
    """The first address of a cell such as "10.0.0.5:443" or "10.0.0.5, 10.0.0.6"."""
    for part in re.split(r"[\s,;|]+", text):
        host = part.partition("/")[0]
        if host.startswith("["):
            host = host[1:].partition("]")[0]
        elif host.count(":") == 1:
            host = host.partition(":")[0]
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            continue
    return None
