"""Large logs: limited sources are spent where they matter, and nothing is silently left out."""

from __future__ import annotations

import io
import logging
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from rich.console import Console

from src.enrichers.base import BaseEnricher
from src.enrichers.virustotal import VirusTotalEnricher
from src.lookup import LookupRunner
from src.models import IOC, IOCType
from src.storage import InvestigationStore
from src.utils.quota import RequestBudget

ALL = [IOCType.IP, IOCType.DOMAIN, IOCType.URL, IOCType.HASH]


class _Source(BaseEnricher):
    """Answers from a table, and records who was asked about."""

    def __init__(self, name, supports, answer):
        super().__init__(api_key="k", delay=0)
        self.name, self.supports, self.answer, self.asked = name, supports, answer, []

    def enrich(self, ioc, result):
        self.asked.append(ioc.value)
        return self.answer(ioc, result)


def _abuse(ioc, result):
    score = {"9.9.9.9": 40, "8.8.4.4": 100}.get(ioc.value, 0)
    result.abuse_score = score
    result.sources["abuseipdb"] = {"abuse_score": score}
    return result


def _vt(ioc, result):
    result.sources["virustotal"] = {"malicious": 0, "suspicious": 0}
    return result


IOCS = [IOC(value, IOCType.IP) for value in ("1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9")] + [
    IOC("new.example.org", IOCType.DOMAIN), IOC("a" * 64, IOCType.HASH),
]


def _run(tmp_path, vt_max, *, budget=250, vt_answer=_vt, iocs=IOCS, **options):
    args = SimpleNamespace(**{
        "vt_max": vt_max, "no_cache": False, "cache_ttl": 3600, "allow_private_iocs": False, "stale_after": 90,
        "privacy_mode": "standard", "watchlist_scan": False, **options,
    })
    sources = [_Source("abuseipdb", [IOCType.IP], _abuse), _Source("virustotal", ALL, vt_answer)]
    output = Console(file=io.StringIO(), width=300)
    runner = LookupRunner(
        InvestigationStore(tmp_path / "x.db"), args, RequestBudget(budget), logging.getLogger("t"), output,
    )
    return runner, runner.run(iocs, sources), sources[1].asked, output.file.getvalue()


class TestVirusTotalLimit:
    def test_few_indicators_are_all_asked_in_order(self, tmp_path):
        _runner, results, asked, text = _run(tmp_path, vt_max=6)
        assert asked == [ioc.value for ioc in IOCS]
        assert all("virustotal" in result.sources for result in results)
        assert "--vt-max" not in text

    def test_many_indicators_are_asked_by_usefulness(self, tmp_path):
        _runner, results, asked, text = _run(tmp_path, vt_max=3)
        # The doubtful IP, then what only VirusTotal may know.
        assert asked == ["9.9.9.9", "a" * 64, "new.example.org"]
        assert [result.ioc.value for result in results] == [ioc.value for ioc in IOCS]
        assert "3 of 6 indicators" in text
        skipped = results[0]
        assert skipped.verdict == "Clean"  # AbuseIPDB answered
        assert "not asked: over the limit of 3" in skipped.unanswered_text()

    def test_zero_means_no_limit(self, tmp_path):
        assert len(_run(tmp_path, vt_max=0)[2]) == len(IOCS)

    def test_skipped_indicators_come_first_next_time(self, tmp_path):
        first = _run(tmp_path, vt_max=3)[2]
        second = _run(tmp_path, vt_max=3)[2]
        assert set(first) | set(second) == {ioc.value for ioc in IOCS}

    def test_interruption_keeps_every_result(self, tmp_path):
        def interrupt(ioc, result):
            raise KeyboardInterrupt
        runner, results, _asked, _text = _run(tmp_path, vt_max=3, vt_answer=interrupt)
        assert runner.interrupted and len(results) == len(IOCS)
        assert all("interrupted" in result.unanswered_text() for result in results)


class TestRequestBudget:
    def test_requests_are_kept_for_the_postponed_source(self):
        budget = RequestBudget(10)
        assert budget.hold(40) == 5
        assert [budget.acquire("x") for _ in range(6)] == [True] * 5 + [False]
        budget.release(5)
        assert budget.acquire("virustotal")

    def test_too_low_a_limit_is_said_before_starting(self, tmp_path):
        assert "About 10 requests are needed and 4 are allowed" in _run(tmp_path, vt_max=0, budget=4)[3]
        assert "requests are needed" not in _run(tmp_path, vt_max=0)[3]


def test_free_key_limit_is_respected_once_virustotal_reports_it(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _seconds: None)
    enricher = VirusTotalEnricher(api_key="k", delay=0)
    ok = MagicMock(status_code=200, headers={"Content-Type": "application/json"})
    enricher.session.get = MagicMock(side_effect=[MagicMock(status_code=429, headers={}), ok])
    assert enricher.rate_limit is None  # a paid key is not slowed down
    enricher._request("https://www.virustotal.com/api/v3/x", None, None)
    assert enricher.rate_limit == (4, 60)


@pytest.mark.parametrize("value", ["-1", "x"])
def test_invalid_limit_is_refused(value, monkeypatch, capsys):
    import main
    monkeypatch.setattr("sys.argv", ["main.py", "-i", "8.8.8.8", "--vt-max", value])
    with pytest.raises(SystemExit) as stopped:
        main.main()
    assert stopped.value.code == 2
