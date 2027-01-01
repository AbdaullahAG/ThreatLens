"""Dates of provider evidence: parsing, outdated evidence, and where they are shown."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timedelta, timezone

import pytest
from openpyxl import load_workbook
from rich.console import Console

import main
from src.enrichers.abuseipdb import AbuseIPDBEnricher
from src.enrichers.otx import OTXEnricher
from src.enrichers.shodan import ShodanEnricher
from src.enrichers.urlscan import URLScanEnricher
from src.enrichers.virustotal import VirusTotalEnricher
from src.exporters.dispatcher import results_to_events
from src.models import IOC, EnrichmentResult, IOCType
from src.reporters import history, terminal_display
from src.reporters.excel_reporter import ExcelReporter
from src.reporters.other_reporters import CSVReporter, JSONReporter
from src.storage import InvestigationStore
from src.utils.dates import age_in_days, age_text, api_timestamp

IP = IOC("45.33.32.156", IOCType.IP)
DOMAIN = IOC("evil-domain.com", IOCType.DOMAIN)
HASH = IOC("a" * 64, IOCType.HASH)
NOW = datetime.now(timezone.utc)


def _ago(days):
    return NOW - timedelta(days=days)


def _iso(days):
    return _ago(days).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run(ioc, cls, payload, result=None):
    enricher = cls(api_key="test-key", delay=0)
    enricher.get = lambda *_args, **_kwargs: payload
    result = enricher.enrich(ioc, result or EnrichmentResult(ioc=ioc))
    result.set_verdict()
    return result


def _virustotal(ioc=IP, malicious=0, days=0, result=None):
    attributes = {
        "last_analysis_stats": {"malicious": malicious, "harmless": 60},
        "last_analysis_date": int(_ago(days).timestamp()),
    }
    return _run(ioc, VirusTotalEnricher, {"data": {"attributes": attributes}}, result)


# ── Parsing ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(("raw", "expected"), [
    (1798721442, "2026-12-31T12:50:42Z"),                           # VirusTotal
    ("2026-12-30T16:33:40+00:00", "2026-12-30T16:33:40Z"),          # AbuseIPDB
    ("2026-12-08T20:48:15.887205", "2026-12-08T20:48:15Z"),         # Shodan
    ("2026-11-02T00:02:32.168000", "2026-11-02T00:02:32Z"),         # OTX
    ("2026-12-31T22:02:21.900Z", "2026-12-31T22:02:21Z"),           # URLScan
    ("2026-12-30T01:00:00+03:00", "2026-12-29T22:00:00Z"),
    ("2026-12-30", "2026-12-30T00:00:00Z"),
])
def test_formats_providers_really_send(raw, expected):
    assert api_timestamp(raw) == expected


@pytest.mark.parametrize("raw", [
    None, True, 0, -5, 10**18, 1.5, "", "yesterday", "2026-13-45", "2026-12-30T25:00:00Z",
    "9999-01-01", "=cmd|calc", "2026-12-30\n", ["2026-12-30"], "2" * 500,
])
def test_implausible_dates_are_dropped(raw):
    assert api_timestamp(raw) is None


@pytest.mark.parametrize(("days", "text"), [
    (0, "today"), (1, "1 day ago"), (59, "59 days ago"), (90, "3 months ago"), (800, "2 years ago"),
])
def test_age_text(days, text):
    assert age_text(days) == text
    assert age_in_days(_iso(days)) == days


def test_yesterday_evening_is_not_today():
    assert age_in_days("2026-12-31T22:00:00Z", datetime(2027, 1, 1, 9, tzinfo=timezone.utc)) == 1


# ── Collection ────────────────────────────────────────────────────────────────

def test_every_dated_source_records_its_evidence_date():
    assert _virustotal(days=3).evidence_dates == {"virustotal": _iso(3)}
    abuse = {"data": {"abuseConfidenceScore": 50, "lastReportedAt": _iso(4)}}
    assert _run(IP, AbuseIPDBEnricher, abuse).evidence_dates == {"abuseipdb": _iso(4)}
    assert _run(IP, ShodanEnricher, {"ports": [22], "last_update": _iso(5)}).evidence_dates == {"shodan": _iso(5)}
    pulses = [{"modified": _iso(400)}, {"modified": _iso(6)}, {"created": _iso(30)}, "junk"]
    otx = {"pulse_info": {"count": 4, "pulses": pulses}}
    assert _run(IP, OTXEnricher, otx).evidence_dates == {"otx": _iso(6)}


def test_urlscan_records_when_the_page_was_scanned():
    scan = {
        "_id": "01a2ce3a-a8b2-76b2-822c-1324601e7051",
        "page": {"domain": DOMAIN.value, "url": f"https://{DOMAIN.value}/"}, "task": {"time": _iso(7)},
    }
    payload = {"results": [scan], "verdicts": {"overall": {"malicious": True, "score": 100}}}
    result = _run(DOMAIN, URLScanEnricher, payload)
    assert result.evidence_dates == {"urlscan": _iso(7)}
    assert result.sources["urlscan"]["scanned_at"] == _iso(7)


@pytest.mark.parametrize("date", [None, "soon", -1])
def test_missing_date_is_neither_invented_nor_outdated(date):
    attributes = {"last_analysis_stats": {"harmless": 5}, "last_analysis_date": date}
    result = _run(IP, VirusTotalEnricher, {"data": {"attributes": attributes}})
    assert result.evidence_dates == {}
    assert result.freshness_note() is None


# ── Outdated evidence ─────────────────────────────────────────────────────────

@pytest.mark.parametrize(("days", "outdated"), [(0, []), (90, []), (91, ["virustotal"])])
def test_default_limit_is_ninety_days(days, outdated):
    assert _virustotal(days=days).outdated_sources() == outdated


def test_outdated_evidence_lowers_confidence_but_not_the_verdict():
    fresh, old = _virustotal(malicious=10), _virustotal(malicious=10, days=400)
    assert fresh.verdict == old.verdict == "Malicious"
    assert old.confidence_score == fresh.confidence_score - 20
    assert "may have been cleaned up" in old.freshness_note()
    assert old.freshness_note() in old.explanation


def test_note_mentions_that_nothing_newer_supports_the_verdict_only_when_true():
    result = _virustotal(malicious=10, days=400)
    abuse = {"data": {"abuseConfidenceScore": 90, "lastReportedAt": _iso(1)}}
    result = _run(IP, AbuseIPDBEnricher, abuse, result)
    assert "VirusTotal last scan" in result.freshness_note()
    assert "Nothing newer" not in result.freshness_note()


def test_old_clean_scan_warns_that_it_may_have_changed():
    assert "may have become malicious" in _virustotal(days=400).freshness_note()
    assert "engines may detect the file now" in _virustotal(HASH, days=400).freshness_note()


def test_file_detections_do_not_expire():
    result = _virustotal(HASH, malicious=50, days=2000)
    assert result.outdated_sources() == []
    assert result.evidence_dates == {"virustotal": _iso(2000)}  # still shown


def test_old_reports_matter_only_when_they_raise_suspicion():
    quiet = {"data": {"abuseConfidenceScore": 0, "lastReportedAt": _iso(300)}}
    assert _run(IP, AbuseIPDBEnricher, quiet).outdated_sources() == []
    pulses = {"count": 2, "pulses": [{"modified": _iso(300)}]}
    assert _run(IP, OTXEnricher, {"pulse_info": pulses}).outdated_sources() == ["otx"]
    benign = {"pulse_info": pulses, "validation": [{"source": "whitelist"}]}
    assert _run(IP, OTXEnricher, benign).outdated_sources() == []


def test_limit_is_configurable_and_reapplied_to_cached_results(tmp_path):
    store = InvestigationStore(str(tmp_path / "db.sqlite"))
    store.cache_result(_virustotal(malicious=10, days=40), 9_999_999_999)
    cached = store.get_cached(IP, 0)
    assert cached.evidence_dates == {"virustotal": _iso(40)}
    before = cached.confidence_score
    cached.refresh(30)
    assert cached.outdated_sources() == ["virustotal"]
    assert cached.confidence_score == before - 20
    cached.refresh(90)
    assert (cached.outdated_sources(), cached.confidence_score) == ([], before)


@pytest.mark.parametrize(("days", "valid"), [("1", True), ("3650", True), ("0", False), ("3651", False)])
def test_stale_after_option_is_bounded(days, valid):
    args = main.build_parser().parse_args(["-i", IP.value, "--stale-after", days])
    assert main.validate_args(args) is valid


# ── Output ────────────────────────────────────────────────────────────────────

def _print(monkeypatch, module, action):
    console = Console(record=True, width=200)
    monkeypatch.setattr(module, "console", console)
    action()
    return console.export_text()


def test_terminal_shows_dates_ages_and_the_warning(monkeypatch):
    results = [_virustotal(malicious=10, days=400), _virustotal(DOMAIN, days=2)]
    text = _print(monkeypatch, terminal_display, lambda: terminal_display.display_results(results))
    assert "Evidence Dates (UTC)" in text
    assert _iso(400)[:10] in text and "13 months ago ⚠" in text
    assert _iso(2)[:10] in text and "2 days ago" in text
    assert f"⚠ {IP.value}: Outdated evidence" in text
    assert f"⚠ {DOMAIN.value}" not in text


def test_terminal_omits_the_table_without_dates(monkeypatch):
    result = EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE))
    text = _print(monkeypatch, terminal_display, lambda: terminal_display.display_results([result]))
    assert "Evidence Dates" not in text


def test_reports_and_exports_carry_the_dates(tmp_path):
    results = [_virustotal(malicious=10, days=400), _virustotal(DOMAIN), _virustotal(HASH)]
    exported = json.loads(open(JSONReporter().generate(results, str(tmp_path)), encoding="utf-8").read())["results"]
    assert exported[0]["evidence_dates"] == {"virustotal": _iso(400)}
    assert exported[0]["outdated_sources"] == ["virustotal"]

    with open(CSVReporter().generate(results, str(tmp_path)), encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert (rows[0]["virustotal_last_scan"], rows[0]["outdated_sources"]) == (_iso(400), "virustotal")
    assert rows[1]["outdated_sources"] == ""

    book = load_workbook(ExcelReporter().generate(results, str(tmp_path)))
    for sheet in book.worksheets[1:4]:
        row = dict(zip([cell.value for cell in sheet[1]], [cell.value for cell in sheet[2]]))
        assert row["VT Last Scan"] in {_iso(400), _iso(0)}
        assert ("Outdated" in row["Outdated Evidence"]) is (row["VT Last Scan"] == _iso(400))
    assert "Outdated evidence" in str([cell.value for line in book.worksheets[0] for cell in line])

    event = results_to_events(results)[0]
    assert (event["evidence_dates"], event["outdated_sources"]) == ({"virustotal": _iso(400)}, ["virustotal"])


def test_history_shows_the_scan_date_and_tolerates_older_records(monkeypatch, tmp_path):
    store = InvestigationStore(str(tmp_path / "db.sqlite"))
    old_record = _virustotal(DOMAIN)
    old_record.evidence_dates = {}
    store.record_investigation([_virustotal(days=12), old_record])
    text = _print(monkeypatch, history, lambda: history.display_history(store.search_history()))
    assert "VT last scan" in text and _iso(12)[:10] in text
