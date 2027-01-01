"""Engine actions whose outcome users and scripts depend on."""

from __future__ import annotations

import logging

import pytest

import main
from src.engine import ThreatLensEngine
from src.enrichers import registry
from src.models import IOC, IOCType
from src.utils.config import Config


@pytest.fixture
def run(tmp_path):
    """Build an engine from real CLI arguments with isolated local storage."""
    def _run(*argv):
        args = main.build_parser().parse_args(
            [*argv, "--cache-path", str(tmp_path / "db.sqlite"), "--no-report"]
        )
        engine = ThreatLensEngine(Config(config_path=str(tmp_path / "none.env")), logging.getLogger("test"), args)
        return engine, engine.run()
    return _run


@pytest.mark.parametrize("content", [
    "hostname,criticality\n=web2,high\n",      # every row invalid
    "hostname,criticality\n",                  # header only
    "host;crit\nweb2;high\n",                 # unreadable header
])
def test_failed_asset_import_keeps_previous_inventory(run, tmp_path, content):
    good, bad = tmp_path / "good.csv", tmp_path / "bad.csv"
    good.write_text("hostname,criticality,product\nweb1,critical,nginx\n", encoding="utf-8")
    bad.write_text(content, encoding="utf-8")
    scan = ("-i", "8.8.8.8", "--privacy-mode", "local-only", "--import-assets")
    run(*scan, str(good))
    engine, _ = run(*scan, str(bad))
    assert [asset["hostname"] for asset in engine.store.list_assets()] == ["web1"]


def test_rejected_watchlist_removal_reports_failure(run):
    assert run("--watchlist-remove", "junk")[1] is False
    assert run("--watchlist-remove", "IP:8.8.8.8")[1] is True


def test_results_cached_under_older_verdict_rules_are_not_reused(run, monkeypatch):
    engine, _ = run("--watchlist-list")
    stale = registry.EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE), verdict="Low")
    engine.store.cache_result(stale, 9_999_999_999, "v1:nvd")
    seen = []

    def fake_enrich(ioc, enrichers, **_kwargs):
        seen.append(ioc.value)
        return registry.EnrichmentResult(ioc=ioc)

    monkeypatch.setattr("src.lookup.enrich_ioc", fake_enrich)
    run("-c", "CVE-2021-44228", "--apis", "nvd")
    assert seen == ["CVE-2021-44228"]
