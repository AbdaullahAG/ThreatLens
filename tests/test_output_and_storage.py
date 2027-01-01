"""Reports, terminal output, exports and the local database."""

from __future__ import annotations

import csv
import io
import json
import stat
import subprocess
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from openpyxl import load_workbook
from rich.console import Console

from src.decision.cve_decision import decide
from src.exporters.dispatcher import results_to_events
from src.exporters.elastic import ElasticExporter
from src.exporters.sentinel import MAX_SENTINEL_BATCH_BYTES, SentinelExporter
from src.exporters.splunk import SplunkExporter
from src.models import IOC, EnrichmentResult, IOCType
from src.reporters import history, terminal_display
from src.reporters.excel_reporter import ExcelReporter
from src.reporters.other_reporters import CSVReporter, JSONReporter
from src.storage import InvestigationStore

IP = IOC("45.33.32.156", IOCType.IP)


def _cve(**fields):
    result = EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE), sources={
        "nvd": {}, "epss": {}, "cisa_kev": {"listed": True}})
    result.cvss_score, result.epss_score, result.cisa_kev = 10.0, 0.97, True
    result.cisa_kev_due_date = "2021-12-24"
    for name, value in fields.items():
        setattr(result, name, value)
    result.set_verdict()
    return result


def _ip(**fields):
    result = EnrichmentResult(ioc=IP, sources={
        "virustotal": {"malicious": 12, "suspicious": 0, "flagged_by": [{"engine": "A", "category": "malicious"}]}})
    result.total_scanners, result.malicious_votes = 90, 12
    result.open_ports = list(range(1, 15))
    result.errors["abuseipdb"] = "timed out"
    result.failed_sources = ["abuseipdb"]
    for name, value in fields.items():
        setattr(result, name, value)
    result.set_verdict()
    return result


def _screen(monkeypatch, module, action, width=80):
    console = Console(width=width, file=io.StringIO(), force_terminal=False)
    monkeypatch.setattr(module, "console", console)
    action()
    return console.file.getvalue()


class TestTerminal:
    def test_nothing_is_lost_at_80_columns(self, monkeypatch):
        text = _screen(monkeypatch, terminal_display, lambda: terminal_display.display_results([_ip(), _cve()]))
        assert max(map(len, text.splitlines())) <= 80
        joined = " ".join(text.replace("│", " ").split())
        for part in ("45.33.32.156", "12 malicious", "+4 more", "AbuseIPDB: —", "timed out", "+11 not named",
                     "fix due 2021-12-24", "97.0%", "CVE-2021-44228"):
            assert part in joined, part

    def test_no_record_is_told_apart_from_no_answer(self, monkeypatch):
        def screen(failed):
            result = EnrichmentResult(ioc=IOC("new.example.org", IOCType.DOMAIN), sources={"otx": {"pulse_count": 0}},
                                      errors={"virustotal": "Not found"}, failed_sources=failed)
            result.set_verdict()
            assert result.verdict == "Unknown"
            return _screen(monkeypatch, terminal_display, lambda: terminal_display.display_results([result]), 150)

        known = screen([])
        assert "VirusTotal: no record" in known
        assert "VirusTotal has no scan of it" in known
        failed = screen(["virustotal"])
        assert "VirusTotal: —" in failed
        assert "Not answered: VirusTotal" in failed

    def test_known_good_pulses_say_so(self, monkeypatch):
        result = EnrichmentResult(ioc=IOC("example.com", IOCType.DOMAIN),
                                  sources={"otx": {"pulse_count": 50, "allow_listed": True}})
        assert terminal_display._otx_text(result) == "50 pulse(s), but OTX lists it as known good"

    def test_provider_text_is_never_markup(self, monkeypatch):
        result = _ip(organization="[/x] [red]Org[/red]", country="US")
        text = _screen(monkeypatch, terminal_display, lambda: terminal_display.display_results([result]), 200)
        assert "[/x] [red]Org[/red]" in text

    def test_exploited_cve_is_not_counted_as_clean(self):
        assert _cve(cvss_score=2.0).summary_group() == "malicious"

    def test_history_ids_are_whole_at_80_columns(self, monkeypatch, tmp_path):
        store = InvestigationStore(str(tmp_path / "h.db"))
        investigation = store.record_investigation([_ip()])
        text = _screen(monkeypatch, history, lambda: history.display_history(store.search_history(), title="[/x]"))
        assert investigation in text.replace("\n", "").replace("│", "").replace(" ", "")


class TestReports:
    def _generate(self, tmp_path, results, cards=()):
        options = {"output_dir": str(tmp_path), "investigation_id": "abc-1", "decision_cards": cards}
        data = json.loads(Path(JSONReporter().generate(results, **options)).read_text(encoding="utf-8"))
        with open(CSVReporter().generate(results, **options), encoding="utf-8-sig", newline="") as handle:
            rows = list(csv.DictReader(handle))
        return data, rows, load_workbook(ExcelReporter().generate(results, **options))

    def test_missing_answers_are_not_zeros(self, tmp_path):
        data, rows, book = self._generate(tmp_path, [_ip()])
        assert data["results"][0]["abuse_score"] is None
        assert rows[0]["abuse_score"] == ""
        assert book["🌐 IP Addresses"]["C2"].value == "—"
        assert "VT Malicious: 12/90" in book.worksheets[0]["E10"].value

    def test_exploitation_confidence_and_decision_are_in_every_format(self, tmp_path):
        result = _cve(cve_description="x" * 1000)
        data, rows, book = self._generate(tmp_path, [result], [decide(result)])
        entry = data["results"][0]
        assert (entry["cisa_kev"], entry["epss_score"], entry["decision"]["decision"]) == (True, 0.97, "Patch")
        assert (rows[0]["cisa_kev"], rows[0]["epss_score"], rows[0]["decision"]) == ("True", "0.97", "Patch")
        assert rows[0]["confidence_score"] and len(rows[0]["cve_description"]) == 1000
        assert book["⚠️ CVEs"]["J2"].value == "Yes"
        assert book["🧭 Decisions"]["B2"].value == "Patch"

    def test_reports_never_overwrite_each_other(self, tmp_path):
        paths = {CSVReporter().generate([_ip()], str(tmp_path)) for _ in range(5)}
        assert len(paths) == len(list(tmp_path.iterdir())) == 5

    def test_non_ascii_csv_is_marked_for_excel(self, tmp_path):
        plain = Path(CSVReporter().generate([_ip()], str(tmp_path))).read_bytes()
        accented = Path(CSVReporter().generate([_ip(organization="Société")], str(tmp_path))).read_bytes()
        assert not plain.startswith(b"\xef\xbb\xbf") and accented.startswith(b"\xef\xbb\xbf")

    def test_odd_provider_text_does_not_stop_excel(self, tmp_path):
        for text in ("#N/A", "x" * 40_000, "bad \ud800 \ufffe"):
            ExcelReporter().generate([_ip(organization=text)], str(tmp_path))


def _exporter_answer(status=200, body=None):
    encoded = json.dumps(body or {}).encode()
    response = MagicMock(status_code=status, headers={"Content-Length": str(len(encoded))})
    response.iter_content.return_value = [encoded]
    return response


class TestExports:
    def _elastic(self, answer):
        exporter = ElasticExporter("https://es.internal:9200", "k", allowed_hosts={"es.internal"})
        exporter.session.post = MagicMock(return_value=answer)
        return exporter

    def test_refused_documents_are_not_reported_as_sent(self):
        body = {"errors": True, "items": [
            {"create": {"status": 201}}, {"create": {"status": 400, "error": {"type": "mapper_parsing_exception"}}}]}
        result = self._elastic(_exporter_answer(body=body)).send_batch([{"a": 1}, {"a": 2}])
        assert (result.success, result.sent, result.failed) == (False, 1, 1)
        assert "mapper_parsing_exception" in result.error

    def test_events_carry_time_and_investigation(self):
        event = results_to_events([_ip(looked_up_at="2027-01-01T10:00:00Z")], "inv-1")[0]
        assert (event["@timestamp"], event["investigation_id"], event["abuse_score"]) == (
            "2027-01-01T10:00:00Z", "inv-1", None)

    def test_splunk_accepts_the_full_collector_address(self):
        exporter = SplunkExporter("https://splunk.internal:8088/services/collector/event", "t",
                                  allowed_hosts={"splunk.internal"})
        exporter.session.post = MagicMock(return_value=_exporter_answer())
        assert exporter.send_batch([{"@timestamp": "2027-01-01T10:00:00Z"}]).success
        call = exporter.session.post.call_args
        assert call.args[0] == "https://splunk.internal:8088/services/collector/event"
        assert json.loads(call.kwargs["data"])["time"] == 1798797600

    def test_sentinel_batches_fit_and_tls_stays_on(self):
        exporter = SentinelExporter(
            tenant_id="123e4567-e89b-12d3-a456-426614174000", client_id="c", client_secret="s",
            dce_endpoint="https://my-dce.eastus-1.ingest.monitor.azure.com",
            dcr_immutable_id="123e4567-e89b-12d3-a456-426614174000", stream_name="Custom-X", verify_tls=False)
        assert exporter.verify_tls is True
        exporter._token, exporter._token_expires_at = "t", 9e12
        exporter.session.post = MagicMock(side_effect=lambda *_a, **_k: _exporter_answer(status=204))
        assert exporter.send_batch([{"@timestamp": "now", "text": "x" * 300_000}] * 7).sent == 7
        for call in exporter.session.post.call_args_list:
            assert len(json.dumps(call.kwargs["json"])) <= MAX_SENTINEL_BATCH_BYTES + 5_000
            assert call.kwargs["json"][0]["TimeGenerated"] == "now"


class TestDatabase:
    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
    def test_only_the_owner_can_read_it(self, tmp_path):
        path = tmp_path / "x.db"
        path.touch(mode=0o644)
        InvestigationStore(str(path))
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    def test_parallel_first_runs(self, tmp_path):
        errors = []

        def start():
            try:
                InvestigationStore(str(tmp_path / "x.db")).record_investigation([_ip()])
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=start) for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert errors == []
        assert len(InvestigationStore(str(tmp_path / "x.db")).search_history()) == 12

    def test_cut_history_is_reported(self, tmp_path):
        store = InvestigationStore(str(tmp_path / "x.db"))
        for _ in range(3):
            store.record_investigation([_ip()])
        assert len(store.search_history(limit=2)) == 2 and store.history_truncated
        assert len(store.search_history(limit=3)) == 3 and not store.history_truncated

    def test_offline_lookup_prefers_the_answer_with_most_sources(self, tmp_path):
        store = InvestigationStore(str(tmp_path / "x.db"))
        rich = _ip()
        rich.sources["otx"] = {}
        store.cache_result(rich, 2_000_000_000, "v3:otx,virustotal")
        store.cache_result(_ip(), 2_000_000_500, "v3:virustotal")
        assert "otx" in store.get_cached_any_scope(IP, 1_900_000_000).sources


class TestWatchlist:
    @pytest.fixture
    def store(self, tmp_path):
        store = InvestigationStore(str(tmp_path / "w.db"))
        store.add_watchlist_iocs([IP])
        return store

    def _seen(self, score=0, votes=0, failed=(), verdict="Clean"):
        sources = {"abuseipdb": {}, "virustotal": {"malicious": votes}}
        for name in failed:
            del sources[name]
        return EnrichmentResult(ioc=IP, verdict=verdict, abuse_score=score, malicious_votes=votes,
                                sources=sources, failed_sources=list(failed))

    def test_changes_show_old_and_new_values(self, store):
        assert store.record_watchlist_observation(self._seen())["is_baseline"]
        change = store.record_watchlist_observation(self._seen(score=90, verdict="Malicious"))
        assert change["changes"] == [("verdict", "Clean", "Malicious"), ("abuse_score", 0, 90)]

    def test_an_outage_is_not_a_change_and_is_not_remembered(self, store):
        store.record_watchlist_observation(self._seen(score=90, verdict="Malicious"))
        outage = store.record_watchlist_observation(self._seen(failed=["abuseipdb"]))
        assert outage["changes"] == [] and outage["unanswered"] == ["abuseipdb"]
        assert store.record_watchlist_observation(self._seen(score=90, verdict="Malicious"))["changes"] == []
        back = store.record_watchlist_observation(self._seen())
        assert ("abuse_score", 90, 0) in back["changes"]

    def test_removed_entries_leave_no_observations(self, store):
        store.record_watchlist_observation(self._seen())
        store.remove_watchlist_iocs([IP])
        store.add_watchlist_iocs([IP])
        assert store.record_watchlist_observation(self._seen(score=5))["is_baseline"]


def _run(tmp_path, *arguments, encoding="cp1252"):
    """Run the real program without any network access."""
    root = Path(__file__).resolve().parent.parent
    return subprocess.run(
        [sys.executable, "-B", "main.py", *arguments, "--cache-path", str(tmp_path / "run.db"),
         "--output", str(tmp_path / "out")],
        cwd=root, capture_output=True, timeout=60,
        env={"COLUMNS": "80", "PYTHONIOENCODING": encoding, "PATH": "", "SYSTEMROOT": "C:\\Windows"},
    )


class TestProgram:
    SCAN = ("--privacy-mode", "local-only")

    def test_offline_scan_writes_every_format(self, tmp_path):
        done = _run(tmp_path, "-i", "8.8.8.8", "-c", "CVE-2021-44228", "-d", "https://evil-host.com/[/x]",
                    "--format", "all", "--decision-cards", "--evidence-pack", *self.SCAN)
        assert done.returncode == 0, done.stdout + done.stderr
        assert sorted(path.suffix for path in (tmp_path / "out").iterdir()) == [".csv", ".json", ".xlsx", ".zip"]
        assert b"Undetermined" in done.stdout and b"Traceback" not in done.stderr

    def test_inventory_can_be_imported_on_its_own(self, tmp_path):
        inventory = tmp_path / "a.csv"
        inventory.write_text("host,criticality\nweb1,low\n[/x]=,low\n", encoding="utf-8")
        done = _run(tmp_path, "--import-assets", str(inventory))
        assert done.returncode == 0 and b"Line 3 was not imported" in done.stdout

    def test_failed_import_stops_the_run(self, tmp_path):
        done = _run(tmp_path, "-c", "CVE-2021-44228", "--import-assets", str(tmp_path / "no.csv"), *self.SCAN)
        assert done.returncode == 1 and not (tmp_path / "out").exists()

    def test_report_that_cannot_be_written_is_a_failure(self, tmp_path):
        (tmp_path / "out").write_text("a file, not a directory", encoding="utf-8")
        done = _run(tmp_path, "-i", "8.8.8.8", *self.SCAN)
        assert done.returncode == 1 and b"could not be saved" in done.stdout

    @pytest.mark.parametrize("arguments", [
        ("--decision-cards",), ("--watchlist-list", "--evidence-pack"), ("--history-list", "--import-assets", "x.csv"),
        ("--watchlist-add",), ("-i", "8.8.8.8", "--export-insecure-tls"), ("-i", "8.8.8.8", "--config", "none.env"),
        ("--history-delete", "123e4567-e89b-12d3-a456-426614174000"),
    ])
    def test_requests_that_do_nothing_fail(self, tmp_path, arguments):
        done = _run(tmp_path, *arguments)
        assert done.returncode != 0 and b"Traceback" not in done.stderr

    def test_unusable_database_is_explained(self, tmp_path):
        (tmp_path / "run.db").write_text("not a database, but long enough to be read as one" * 20, encoding="utf-8")
        done = _run(tmp_path, "-i", "8.8.8.8", *self.SCAN)
        assert done.returncode == 1 and b"cannot be" in done.stdout and b"Traceback" not in done.stderr


def test_priority_and_next_steps_reach_every_report(tmp_path):
    from src.decision.cve_decision import AssetContext
    from src.reporters.excel_reporter import ExcelReporter
    from src.reporters.other_reporters import CSVReporter, JSONReporter

    result = EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE), cisa_kev=True)
    asset = {"hostname": "db", "criticality": "critical", "internet_facing": False, "version": "1.0"}
    cards = [decide(result, AssetContext(has_product_data=True, affected_assets=[asset]))]
    step = cards[0].next_steps[0]
    files = {
        reporter: reporter().generate([result], output_dir=str(tmp_path), decision_cards=cards)
        for reporter in (CSVReporter, ExcelReporter, JSONReporter)
    }
    with open(files[CSVReporter], encoding="utf-8-sig", newline="") as handle:
        row = next(csv.DictReader(handle))
    assert (row["decision_priority"], row["decision_next_steps"]) == ("Critical", step)
    sheet = load_workbook(files[ExcelReporter])["🧭 Decisions"]
    columns = {cell.value: sheet.cell(2, cell.column).value for cell in sheet[1]}
    assert (columns["Priority"], columns["Next steps"]) == ("Critical", f"1. {step}")
    with open(files[JSONReporter], encoding="utf-8") as handle:
        decision = json.load(handle)["results"][0]["decision"]
    assert (decision["priority"], decision["next_steps"]) == ("Critical", [step])


def test_most_urgent_decision_is_listed_first(tmp_path):
    import logging
    from types import SimpleNamespace

    from src.utils.config import Config
    from src.engine import ThreatLensEngine

    engine = ThreatLensEngine(Config(config_path=str(tmp_path / "none.env")), logging.getLogger("t"), SimpleNamespace(cache_path=str(tmp_path / "x.db")))
    results = [
        EnrichmentResult(ioc=IOC(f"CVE-2024-000{number}", IOCType.CVE), sources={"nvd": {}, "cisa_kev": {}}, **fields)
        for number, fields in enumerate([{"cvss_score": 2.0}, {"cvss_score": 9.9}, {"cisa_kev": True}])
    ]
    assert [card.priority.value for card in engine._build_decision_cards(results)] == ["High", "Medium", "Low"]
