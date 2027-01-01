"""
URLScan.io Enricher — verdicts of existing public scans of a URL or domain.
Supports: URL, Domain
Search results carry no verdict, so a lookup takes two requests: find the
latest scan of the page, then read that scan's result. A domain takes a third
when a page other than its front page was scanned more recently. Reading a result needs
an API key (free). Nothing is submitted for scanning.
https://docs.urlscan.io/
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from src.models import IOC, IOCType, EnrichmentResult
from src.enrichers.base import BaseEnricher
from src.utils.dates import api_timestamp
from src.utils.security import allowlisted_object, api_country, api_integer, api_public_ip, api_text, validate_ioc, IOCValidationError

_SEVERITY = {"Clean": 0, "No verdict": 0, "Suspicious": 1, "Malicious": 2}
_SCAN_ID_RE = re.compile(r"[0-9a-fA-F-]{36}")


def _comparable_url(url: str) -> tuple[str, str, str, str]:
    """URL parts that identify a page: case-insensitive host, no fragment."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "", "", "", ""
    return parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query


def _is_front_page(scan: dict) -> bool:
    page = allowlisted_object(scan.get("page"), {"url"})
    return _comparable_url(str(page.get("url") or ""))[2:] == ("/", "")


def _scanned_at(scan: dict) -> str:
    return api_timestamp(allowlisted_object(scan.get("task"), {"time"}).get("time")) or ""


def _has_loaded(scan: dict) -> bool:
    return bool(allowlisted_object(scan.get("page"), {"status"}).get("status"))


class URLScanEnricher(BaseEnricher):
    name = "urlscan"
    requests_per_lookup = 2
    supports = [IOCType.URL, IOCType.DOMAIN]

    SEARCH_URL = "https://urlscan.io/api/v1/search/"
    RESULT_URL = "https://urlscan.io/api/v1/result"
    allowed_hosts = {"urlscan.io"}

    def is_available(self) -> bool:
        return bool(self.api_key)

    def _headers(self) -> dict[str, str]:
        return {"API-Key": self.api_key or ""}

    def _find_scans(self, ioc: IOC) -> tuple[list[dict], str | None]:
        """Return the scans to read, most telling first, or an error."""
        value = ioc.value.replace("\\", "\\\\").replace('"', '\\"')
        # ".keyword" matches the whole value. The plain fields also match
        # subdomains and longer URLs, which can fill the page of results.
        query = (
            f'page.url.keyword:"{value}" OR task.url.keyword:"{value}"' if ioc.ioc_type == IOCType.URL
            else f'page.domain.keyword:"{value}"'
        )
        data = self.get(self.SEARCH_URL, params={"q": query, "size": "100"}, headers=self._headers())
        scans = data.get("results") if isinstance(data, dict) else None
        if not isinstance(scans, list):
            return [], "No data"
        matches = []
        for raw_scan in scans:
            scan = allowlisted_object(raw_scan, {"page", "task", "_id", "screenshot"})
            if self._is_same_page(ioc, scan) and _SCAN_ID_RE.fullmatch(str(scan.get("_id") or "")):
                matches.append(scan)
        # A scan that failed to load never has a verdict.
        matches = [scan for scan in matches if _has_loaded(scan)] or matches
        matches.sort(key=_scanned_at, reverse=True)
        if ioc.ioc_type == IOCType.URL:
            return matches[:1], None
        # The front page describes a host best, but an old scan of it must not
        # hide a newer one of another page.
        front = next((scan for scan in matches if _is_front_page(scan)), None)
        if front is None or front is matches[0]:
            return matches[:1], None
        return [front, matches[0]], None

    @staticmethod
    def _is_same_page(ioc: IOC, scan: dict) -> bool:
        page = allowlisted_object(scan.get("page"), {"url", "domain"})
        if ioc.ioc_type == IOCType.DOMAIN:
            return str(page.get("domain") or "").lower() == ioc.value.lower()
        task = allowlisted_object(scan.get("task"), {"url"})
        wanted = _comparable_url(ioc.value)
        return wanted in {_comparable_url(str(item.get("url") or "")) for item in (page, task)}

    def _read_verdict(self, scan: dict) -> tuple[str, int] | None:
        """Read the verdict and score of one scan."""
        report = self.get(
            f"{self.RESULT_URL}/{scan['_id']}/", headers=self._headers(),
            only=frozenset({"verdicts"}),
        )
        if not report:
            return None
        verdicts = allowlisted_object(report.get("verdicts"), {"overall", "urlscan"})
        overall = allowlisted_object(
            verdicts.get("overall") or verdicts.get("urlscan"), {"malicious", "score"}
        )
        # -100 is benign, 100 is malicious, 0 means no verdict either way.
        score = api_integer(overall.get("score"), minimum=-100, maximum=100)
        malicious = overall.get("malicious", False)
        if score is None or not isinstance(malicious, bool):
            return None
        return (
            "Malicious" if malicious else
            "Suspicious" if score > 30 else
            "Clean" if score < 0 else "No verdict"
        ), score

    def enrich(self, ioc: IOC, result: EnrichmentResult) -> EnrichmentResult:
        if ioc.ioc_type not in self.supports:
            return result
        scans, error = self._find_scans(ioc)
        if not scans:
            return self.fail(result, error or "No scan results found", answered=error is None)

        readings = []
        for scan in scans:
            reading = self._read_verdict(scan)
            if reading is not None:
                # One bad page on a shared host does not make the whole host malicious.
                subpage_only = ioc.ioc_type == IOCType.DOMAIN and not _is_front_page(scan)
                readings.append((*reading, subpage_only, scan))
        if not readings:
            return self.fail(result, "A scan exists, but its verdict could not be read")
        # The worst verdict counts; between equal ones, the newest scan.
        verdict, score, subpage_only, scan = max(
            readings, key=lambda item: (_SEVERITY[item[0]], _scanned_at(item[3]))
        )
        result.urlscan_verdict = verdict
        screenshot = api_text(scan.get("screenshot"), max_length=2048)
        try:
            result.urlscan_screenshot = validate_ioc(screenshot, IOCType.URL) if screenshot else None
        except IOCValidationError:
            result.urlscan_screenshot = None

        if result.urlscan_verdict == "Malicious" and not subpage_only:
            result.malicious_votes = max(result.malicious_votes, 1)
        elif result.urlscan_verdict in {"Malicious", "Suspicious"}:
            result.suspicious_votes = max(result.suspicious_votes, 1)

        page = allowlisted_object(scan.get("page"), {"ip", "country", "server"})
        scanned_at = _scanned_at(scan) or None
        if scanned_at:
            result.evidence_dates[self.name] = scanned_at
        result.sources[self.name] = {
            "verdict": result.urlscan_verdict,
            "score": score,
            "subpage_only": subpage_only,
            "screenshot": result.urlscan_screenshot,
            "server": api_text(page.get("server"), max_length=256),
            "ip": api_public_ip(page.get("ip")),
            "country": api_country(page.get("country")),
            "scan_id": scan["_id"],
            "scanned_at": scanned_at,
        }

        if not result.country:
            result.country = api_country(page.get("country"))

        return result
