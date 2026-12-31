"""Names of the VirusTotal engines behind a verdict, and the VirusTotal-only warning."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timedelta, timezone

import pytest
from openpyxl import load_workbook
from rich.console import Console

from src.enrichers.virustotal import VirusTotalEnricher
from src.exporters.dispatcher import results_to_events
from src.models import IOC, EnrichmentResult, IOCType
from src.reporters import terminal_display
from src.reporters.excel_reporter import ExcelReporter
from src.reporters.other_reporters import CSVReporter, JSONReporter
from src.utils.security import bounded_json_response

IP = IOC("45.33.32.156", IOCType.IP)
DOMAIN = IOC("evil-domain.com", IOCType.DOMAIN)
URL = IOC("https://evil-domain.com/a", IOCType.URL)
HASH = IOC("a" * 64, IOCType.HASH)


def _days_ago(days):
    return datetime.now(timezone.utc) - timedelta(days=days, minutes=5)


def _entry(category, result):
    return {"method": "blacklist", "category": category, "result": result}


def _scan(ioc=IP, malicious=3, days=0, engines=None):
    """A VirusTotal answer in the shape the real API returns."""
    if engines is None:
        engines = {f"Engine {n:02}": _entry("malicious", "malware") for n in range(malicious)}
        engines["Quiet"] = _entry("harmless", "clean")
    attributes = {
        "last_analysis_stats": {"malicious": malicious, "suspicious": 0, "harmless": 55, "undetected": 35},
        "last_analysis_date": int(_days_ago(days).timestamp()),
        "last_analysis_results": engines,
    }
    enricher = VirusTotalEnricher(api_key="test-key", delay=0)
    enricher.get = lambda *_args, **_kwargs: {"data": {"attributes": attributes}}
    result = enricher.enrich(ioc, EnrichmentResult(ioc=ioc))
    result.set_verdict()
    return result


def _add(result, source, data, days=1, **fields):
    result.sources[source] = data
    result.evidence_dates[source] = _days_ago(days).strftime("%Y-%m-%dT%H:%M:%SZ")
    for name, value in fields.items():
        setattr(result, name, value)
    result.set_verdict()
    return result


# ── Engine names ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("ioc", [IP, DOMAIN, URL, HASH])
def test_only_flagging_engines_are_named_for_every_type(ioc):
    engines = {
        "Zeta": _entry("suspicious", "suspicious"), "ESET": _entry("malicious", "malware"),
        "Criminal IP": _entry("malicious", "malicious"), "Quiet": _entry("harmless", "clean"),
        "Silent": _entry("undetected", None),
    }
    result = _scan(ioc, malicious=2, engines=engines)
    assert result.flagging_engines() == ["Criminal IP", "ESET (malware)", "Zeta (suspicious)"]
    assert "Flagged on VirusTotal by: Criminal IP, ESET (malware), Zeta (suspicious)." in result.explanation


@pytest.mark.parametrize("engines", [
    None, [], "text", {"X": None}, {"X": "malicious"}, {"X": {"category": ["malicious"]}},
    {"bad\x1b[31m": _entry("malicious", "x")}, {"n" * 65: _entry("malicious", "x")}, {"": _entry("malicious", "x")},
])
def test_unreadable_engine_results_never_break_the_verdict(engines):
    attributes = {"last_analysis_stats": {"malicious": 3, "harmless": 5}, "last_analysis_results": engines}
    enricher = VirusTotalEnricher(api_key="test-key", delay=0)
    enricher.get = lambda *_args, **_kwargs: {"data": {"attributes": attributes}}
    result = enricher.enrich(IP, EnrichmentResult(ioc=IP))
    result.set_verdict()
    assert (result.verdict, result.flagging_engines()) == ("Malicious", [])


def test_names_with_spaces_survive_response_validation():
    """The whole request path, not only the parser: keys pass a strict filter first."""
    engines = {
        "Criminal IP": _entry("malicious", "malicious"), "Vendor (Lab) 2": _entry("malicious", "malware"),
        "<script>": _entry("malicious", "x"), "a\nb": _entry("malicious", "x"), " lead": _entry("malicious", "x"),
    }
    attributes = {
        "last_analysis_stats": {"malicious": 5, "harmless": 50}, "last_analysis_results": engines,
        "categories": {"Forcepoint ThreatSeeker": "parked domain", "Sophos": "news"},
    }
    body = json.dumps({"data": {"attributes": attributes}}).encode()

    class Response:
        headers: dict = {}

        def iter_content(self, chunk_size):
            yield body

        def close(self):
            pass

    payload = bounded_json_response(Response())
    enricher = VirusTotalEnricher(api_key="test-key", delay=0)
    enricher.get = lambda *_args, **_kwargs: payload
    result = enricher.enrich(DOMAIN, EnrichmentResult(ioc=DOMAIN))
    assert result.flagging_engines() == ["Criminal IP", "Vendor (Lab) 2 (malware)"]
    assert result.categories == ["news", "parked domain"]


def test_unprintable_label_is_dropped_but_the_engine_is_kept():
    assert _scan(malicious=1, engines={"ESET": _entry("malicious", "a\x1b[31m")}).flagging_engines() == ["ESET"]


@pytest.mark.parametrize("stored", [None, "x", [None, "x", {}, {"engine": ""}]])
def test_results_stored_without_engine_names_still_load(stored):
    result = _scan()
    result.sources["virustotal"]["flagged_by"] = stored
    assert EnrichmentResult.from_dict(result.to_dict()).flagging_engines() == []


# ── VirusTotal alone ──────────────────────────────────────────────────────────

@pytest.mark.parametrize(("malicious", "verdict"), [(1, "Suspicious"), (3, "Malicious"), (40, "Malicious")])
def test_warning_never_changes_the_verdict(malicious, verdict):
    result = _scan(malicious=malicious)
    assert (result.verdict, result.virustotal_only()) == (verdict, True)
    assert "no other reputation source answered" in result.virustotal_only_note()
    assert result.virustotal_only_note() in result.explanation


def test_note_names_the_sources_that_had_nothing():
    result = _add(_scan(), "abuseipdb", {}, abuse_score=0)
    result = _add(result, "otx", {"pulse_count": 0})
    assert "no recent supporting signal from AbuseIPDB, OTX" in result.virustotal_only_note()


@pytest.mark.parametrize(("source", "data", "fields"), [
    ("abuseipdb", {}, {"abuse_score": 60}),
    ("otx", {"pulse_count": 2}, {}),
    ("urlscan", {"verdict": "Malicious"}, {}),
])
def test_recent_support_removes_the_warning_and_old_support_does_not(source, data, fields):
    assert not _add(_scan(), source, data, days=1, **fields).virustotal_only()
    assert _add(_scan(), source, data, days=400, **fields).virustotal_only()


def test_no_warning_when_it_does_not_apply():
    assert not _scan(malicious=0, engines={}).virustotal_only()     # clean
    assert not _scan(HASH, malicious=50).virustotal_only()          # file content cannot change
    old = _scan(days=400)                                           # the outdated-evidence note covers it
    assert not old.virustotal_only() and "Nothing newer" in old.freshness_note()
    assert not EnrichmentResult(ioc=IP).virustotal_only()


# ── Output ────────────────────────────────────────────────────────────────────

def test_terminal_names_engines_and_prints_the_warning(monkeypatch):
    console = Console(record=True, width=200)
    monkeypatch.setattr(terminal_display, "console", console)
    terminal_display.display_results([_scan(malicious=12), _scan(DOMAIN, malicious=0, engines={})])
    text = console.export_text()
    assert "Flagged on VirusTotal by" in text and "12/102" in text
    assert "Engine 09 (malware), +2 more" in text and "Engine 10" not in text
    assert f"⚠ {IP.value}: Only VirusTotal" in text and f"⚠ {DOMAIN.value}" not in text


def test_engine_names_are_not_read_as_markup(monkeypatch):
    console = Console(record=True, width=200)
    monkeypatch.setattr(terminal_display, "console", console)
    terminal_display.display_results([_scan(malicious=1, engines={"[red]X[/red]": _entry("malicious", "[/]")})])
    assert "[red]X[/red] ([/])" in console.export_text()


def test_reports_and_exports_carry_engines_and_the_warning(tmp_path):
    results = [_scan(), _scan(DOMAIN), _scan(HASH)]
    row = json.loads(open(JSONReporter().generate(results, str(tmp_path)), encoding="utf-8").read())["results"][0]
    assert row["virustotal_only"] is True
    assert row["sources"]["virustotal"]["flagged_by"][0] == {
        "engine": "Engine 00", "category": "malicious", "result": "malware",
    }
    with open(CSVReporter().generate(results, str(tmp_path)), encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["virustotal_engines"].split("|")[0] == "Engine 00 (malware)"
    assert [r["virustotal_only"] for r in rows] == ["True", "True", "False"]

    book = load_workbook(ExcelReporter().generate(results, str(tmp_path)))
    for sheet, warned in zip(book.worksheets[1:4], (True, True, False)):
        cells = dict(zip([c.value for c in sheet[1]], [c.value for c in sheet[2]]))
        assert cells["VT Engines"].startswith("Engine 00 (malware), ")
        assert cells["VirusTotal Only"].startswith("Only VirusTotal") is warned
    assert "VirusTotal only" in str([c.value for line in book.worksheets[0] for c in line])
    assert [event["virustotal_only"] for event in results_to_events(results)] == [True, True, False]


def test_formula_like_engine_name_is_neutralised_in_csv(tmp_path):
    result = _scan(malicious=1, engines={"=cmd|calc": _entry("malicious", "x")})
    with open(CSVReporter().generate([result], str(tmp_path)), encoding="utf-8", newline="") as handle:
        assert not next(csv.DictReader(handle))["virustotal_engines"].startswith("=")
