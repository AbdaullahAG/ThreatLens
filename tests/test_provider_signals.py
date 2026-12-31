"""How signals from several providers combine into one verdict."""

from __future__ import annotations

import itertools

import pytest

from src.enrichers.otx import OTXEnricher
from src.enrichers.shodan import ShodanEnricher
from src.enrichers.urlscan import URLScanEnricher
from src.enrichers.virustotal import VirusTotalEnricher
from src.models import IOC, EnrichmentResult, IOCType
from src.reporters.excel_reporter import _key_finding
from src.reporters.terminal_display import _count_text

IP = IOC("8.8.8.8", IOCType.IP)
DOMAIN = IOC("evil-domain.com", IOCType.DOMAIN)
URL = IOC("https://evil-domain.com/a", IOCType.URL)
HASH = IOC("a" * 64, IOCType.HASH)


def _enricher(cls, payload):
    enricher = cls(api_key="test-key", delay=0)
    enricher.get = lambda *_args, **_kwargs: payload
    return enricher


def _virustotal(malicious=0, suspicious=0):
    stats = {"malicious": malicious, "suspicious": suspicious, "harmless": 70}
    return _enricher(VirusTotalEnricher, {"data": {"attributes": {"last_analysis_stats": stats}}})


def _otx(pulses, *validation):
    return _enricher(OTXEnricher, {
        "pulse_info": {"count": pulses}, "validation": [{"source": source} for source in validation],
    })


SCAN_ID = "01a2ce3a-a8b2-76b2-822c-1324601e7051"


def _scan(domain="evil-domain.com", url="https://evil-domain.com/a", scan_id=SCAN_ID):
    # The shape urlscan.io really returns: search results carry no verdict.
    return {"_id": scan_id, "page": {"domain": domain, "url": url}, "task": {"url": url, "time": "2026-12-31"}}


def _urlscan(malicious=False, score=None, scans=None, report=True):
    front_page = _scan(url="https://evil-domain.com/")
    overall = {"malicious": malicious, "score": (100 if malicious else 0) if score is None else score}
    enricher = URLScanEnricher(api_key="test-key", delay=0)
    enricher.requested = []

    def get(url, **_kwargs):
        enricher.requested.append(url)
        if "/search/" in url:
            return {"results": [_scan(), front_page] if scans is None else scans}
        return {"verdicts": {"overall": overall}} if report else None

    enricher.get = get
    return enricher


def _run(ioc, enrichers):
    result = EnrichmentResult(ioc=ioc)
    for enricher in enrichers:
        result = enricher.enrich(ioc, result)
    result.set_verdict()
    return result


@pytest.mark.parametrize("ioc", [DOMAIN, URL], ids=["domain", "url"])
@pytest.mark.parametrize("order", list(itertools.permutations(range(3))))
def test_urlscan_detection_survives_clean_virustotal_in_any_order(ioc, order):
    providers = [_urlscan(True), _virustotal(), _otx(0)]
    assert _run(ioc, [providers[i] for i in order]).verdict == "Malicious"


@pytest.mark.parametrize("ioc", [IP, DOMAIN, URL, HASH], ids=lambda ioc: ioc.ioc_type.value)
@pytest.mark.parametrize("pulses", [1, 500])
def test_otx_pulses_alone_are_suspicious(ioc, pulses):
    assert _run(ioc, [_otx(pulses)]).verdict == "Suspicious"
    assert _run(ioc, [_otx(pulses), _virustotal()]).verdict == "Suspicious"


def test_virustotal_detection_is_still_malicious_next_to_otx():
    assert _run(IP, [_otx(3), _virustotal(malicious=4)]).verdict == "Malicious"


def test_all_providers_without_findings_is_clean():
    assert _run(DOMAIN, [_otx(0), _urlscan(False), _virustotal()]).verdict == "Clean"


def test_each_provider_keeps_its_own_counts():
    result = _run(DOMAIN, [_urlscan(True), _virustotal()])
    assert result.sources["virustotal"]["malicious"] == 0
    assert result.virustotal_votes("malicious") == 0
    assert "VT Malicious: 0 | URLScan: Malicious" == _key_finding(result)


def test_virustotal_columns_do_not_invent_a_count():
    result = _run(DOMAIN, [_urlscan(True)])
    assert _count_text(result.virustotal_votes("malicious")) == "—"
    assert "VT Malicious: —" in _key_finding(result)


def test_urlscan_reads_the_verdict_from_the_scan_result():
    enricher = _urlscan(True)
    result = _run(DOMAIN, [enricher])
    assert enricher.requested[1] == f"https://urlscan.io/api/v1/result/{SCAN_ID}/"
    assert result.sources["urlscan"]["scan_id"] == SCAN_ID


@pytest.mark.parametrize("ioc", [DOMAIN, URL], ids=["domain", "url"])
def test_urlscan_ignores_scans_of_other_pages(ioc):
    other = _scan("sub.evil-domain.com", "https://evil-domain.com/a/longer")
    result = _run(ioc, [_urlscan(True, scans=[other])])
    assert result.verdict == "Unknown"
    assert result.errors["urlscan"] == "No scan results found"


def test_malicious_subpage_does_not_condemn_the_whole_host():
    scans = [_scan("evil-domain.com", "https://evil-domain.com/a")]
    assert _run(DOMAIN, [_urlscan(True, scans=scans), _virustotal()]).verdict == "Suspicious"
    assert _run(URL, [_urlscan(True, scans=scans), _virustotal()]).verdict == "Malicious"


def test_urlscan_skips_scans_whose_page_did_not_load():
    failed, loaded = _scan(url="https://evil-domain.com/"), _scan(scan_id=SCAN_ID[:-1] + "2")
    loaded["page"]["status"] = "200"
    result = _run(DOMAIN, [_urlscan(scans=[failed, loaded])])
    assert result.sources["urlscan"]["scan_id"] == loaded["_id"]


@pytest.mark.parametrize("scan_id", ["../../user", "", None])
def test_urlscan_does_not_build_requests_from_malformed_ids(scan_id):
    enricher = _urlscan(True, scans=[_scan(scan_id=scan_id)])
    _run(DOMAIN, [enricher])
    assert len(enricher.requested) == 1


@pytest.mark.parametrize(("score", "label"), [(0, "No verdict"), (-100, "Clean"), (60, "Suspicious")])
def test_urlscan_labels(score, label):
    assert _run(DOMAIN, [_urlscan(score=score)]).urlscan_verdict == label


def test_urlscan_unreadable_result_is_an_error_not_a_clean_scan():
    result = _run(DOMAIN, [_urlscan(report=False)])
    assert "could not be read" in result.errors["urlscan"]
    assert result.verdict == "Unknown"


@pytest.mark.parametrize("ioc", [IP, DOMAIN, URL, HASH], ids=lambda ioc: ioc.ioc_type.value)
def test_silence_from_sources_that_cannot_clear_is_unknown(ioc):
    providers = [_otx(0)] + ([_urlscan()] if ioc in (DOMAIN, URL) else [])
    result = _run(ioc, providers)
    assert (result.verdict, result.confidence_score) == ("Unknown", 0)
    assert _run(ioc, [*providers, _virustotal()]).verdict == "Clean"


@pytest.mark.parametrize("source", ["whitelist", "false_positive"])
def test_otx_pulses_on_indicators_it_lists_as_benign_are_ignored(source):
    result = _run(DOMAIN, [_otx(50, source), _virustotal()])
    assert result.verdict == "Clean"
    assert result.sources["otx"] == {"pulse_count": 50, "allow_listed": True, "alexa": None}
    assert _run(DOMAIN, [_otx(50, "akamai"), _virustotal()]).verdict == "Suspicious"


def test_virustotal_without_any_analysis_is_not_clean():
    empty = _enricher(VirusTotalEnricher, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 0}}}})
    assert _run(DOMAIN, [empty]).verdict == "Unknown"


@pytest.mark.parametrize("vulns", [["CVE-2021-44228", "junk"], {"CVE-2021-44228": {}}])
def test_shodan_reads_both_vulnerability_formats(vulns):
    result = _run(IP, [_enricher(ShodanEnricher, {"ports": [443], "vulns": vulns})])
    assert result.shodan_vulns == ["CVE-2021-44228"]


def test_open_ports_alone_do_not_make_an_ip_clean():
    result = EnrichmentResult(ioc=IP, open_ports=[53])
    result.sources["shodan"] = {"ports": [53]}
    result.set_verdict()
    assert (result.verdict, result.confidence_score) == ("Unknown", 0)

    result.sources["abuseipdb"] = {"abuse_score": 0}
    result.set_verdict()
    assert result.verdict == "Clean"


@pytest.mark.parametrize("ioc", [IP, DOMAIN, URL], ids=lambda ioc: ioc.ioc_type.value)
@pytest.mark.parametrize(("engines", "verdict"), [
    (0, "Clean"), (1, "Suspicious"), (2, "Suspicious"), (3, "Malicious"), (40, "Malicious"),
])
def test_virustotal_needs_three_engines_for_malicious(ioc, engines, verdict):
    result = _run(ioc, [_virustotal(malicious=engines)])
    assert result.verdict == verdict
    assert result.virustotal_votes("malicious") == engines  # reports keep the real count


@pytest.mark.parametrize("ioc", [DOMAIN, URL], ids=["domain", "url"])
@pytest.mark.parametrize("order", [1, -1])
def test_urlscan_confirms_a_single_engine_detection(ioc, order):
    providers = [_urlscan(True), _virustotal(malicious=1)][::order]
    assert _run(ioc, providers).verdict == "Malicious"


def test_high_abuse_score_is_malicious_despite_few_engines():
    result = _run(IP, [_virustotal(malicious=1)])
    result.abuse_score = 80
    result.set_verdict()
    assert result.verdict == "Malicious"
    result.abuse_score = 30
    result.set_verdict()
    assert result.verdict == "Suspicious"
