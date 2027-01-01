"""How failed, limited and odd provider answers are reported and used."""

from __future__ import annotations

import json
import logging
from unittest.mock import MagicMock

import pytest
import requests

from src.enrichers import base
from src.enrichers.cisa_kev import CISAKEVEnricher
from src.enrichers.nvd import NVDEnricher
from src.enrichers.registry import enrich_ioc
from src.enrichers.virustotal import VirusTotalEnricher
from src.models import IOC, EnrichmentResult, IOCType
from src.utils import logger as logger_module
from src.utils.quota import RequestBudget
from src.utils.security import (
    IOCValidationError,
    bounded_json_response,
    sanitize_ioc_for_external,
    sanitize_sensitive_data,
    validate_ioc,
)

IP = IOC("45.33.32.156", IOCType.IP)
CVE = IOC("CVE-2021-44228", IOCType.CVE)


def _response(status=200, body=None, headers=None):
    response = MagicMock()
    response.status_code = status
    encoded = json.dumps(body if body is not None else {}).encode()
    response.headers = {"Content-Type": "application/json", "Content-Length": str(len(encoded)), **(headers or {})}
    response.iter_content.return_value = [encoded]
    return response


def _asked(enricher, *answers, ioc=IP):
    """Ask an enricher whose connection returns the given answers in turn."""
    enricher.session.get = MagicMock(side_effect=answers)
    return enricher.enrich(ioc, EnrichmentResult(ioc=ioc))


@pytest.fixture
def slept(monkeypatch):
    waits = []
    monkeypatch.setattr(base.time, "sleep", waits.append)
    return waits


def _virustotal(**options):
    return VirusTotalEnricher(api_key="k", delay=0, **options)


@pytest.mark.parametrize(("answers", "reason"), [
    ([requests.exceptions.ReadTimeout()], "timed out"),
    ([requests.exceptions.ConnectionError()] * 2, "connection failed"),
    ([_response(401)], "API key rejected"),
    ([_response(500)], "provider error (HTTP 500)"),
    ([_response(503)] * 2, "provider error (HTTP 503)"),
    ([_response(429)] * 3, "rate limited"),
])
def test_each_failure_says_what_happened(slept, answers, reason):
    result = _asked(_virustotal(), *answers)
    assert result.errors["virustotal"] == reason
    assert result.failed_sources == ["virustotal"]


def test_not_found_is_an_answer(slept):
    result = _asked(_virustotal(), _response(404))
    assert result.errors["virustotal"] == "Not found"
    assert result.failed_sources == []


def test_used_up_budget_is_a_failure(slept):
    budget = RequestBudget(1)
    budget.acquire("x")
    result = _asked(_virustotal(request_budget=budget))
    assert "--max-requests" in result.errors["virustotal"]
    assert result.failed_sources == ["virustotal"]


def test_limits_are_waited_out_as_the_provider_asks(slept):
    body = {"data": {"attributes": {"last_analysis_stats": {"harmless": 60}}}}
    result = _asked(_virustotal(), _response(429, headers={"Retry-After": "7"}), _response(200, body))
    assert slept == [7]
    assert "virustotal" in result.sources


def test_provider_that_stays_limited_is_left_alone(slept):
    enricher = _virustotal()
    _asked(enricher, *[_response(429)] * 3)
    result = _asked(enricher)  # would raise if it sent a request
    assert result.errors["virustotal"] == "rate limited"


def test_nvd_stays_within_its_published_limit(monkeypatch):
    clock, waits = [0.0], []

    def sleep(seconds):
        waits.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(base.time, "sleep", sleep)
    monkeypatch.setattr(base.time, "monotonic", lambda: clock[0])
    enricher = NVDEnricher(api_key=None, delay=0)
    for _ in range(6):
        _asked(enricher, _response(200, {"vulnerabilities": []}), ioc=CVE)
    assert waits and sum(waits) == pytest.approx(30)


def _nvd(metrics=None, **cve):
    item = {"id": CVE.value, "metrics": metrics or {}, **cve}
    enricher = NVDEnricher(api_key=None, delay=0)
    enricher.get = lambda *_args, **_kwargs: {"vulnerabilities": [{"cve": item}]}
    result = enricher.enrich(CVE, EnrichmentResult(ioc=CVE))
    result.set_verdict()
    return result


def _metric(score, source):
    return {"source": source, "cvssData": {"baseScore": score}}


def test_nist_score_is_used_and_a_higher_one_is_mentioned():
    result = _nvd({"cvssMetricV31": [_metric(9.8, "vendor@example.org"), _metric(6.5, "nvd@nist.gov")]})
    assert (result.cvss_score, result.cvss_source, result.cvss_version) == (6.5, "NIST", "CVSS 3.1")
    assert any("9.8" in line for line in result.explanation)


def test_without_nist_the_highest_score_counts_and_cvss_4_is_read():
    assert _nvd({"cvssMetricV31": [_metric(4.0, "a@x.org"), _metric(8.1, "b@x.org")]}).cvss_score == 8.1
    assert _nvd({"cvssMetricV40": [_metric(9.3, "a@x.org")]}).cvss_version == "CVSS 4.0"


def test_a_score_of_zero_is_a_score():
    assert _nvd({"cvssMetricV31": [_metric(0.0, "nvd@nist.gov")]}).verdict == "Low"


def test_description_with_line_breaks_is_kept():
    result = _nvd(descriptions=[{"lang": "en", "value": "First line.\n\nSecond line."}])
    assert result.cve_description == "First line. Second line."


def test_unknown_cve_is_an_answer_and_not_a_low_severity(slept):
    result = _asked(NVDEnricher(api_key=None, delay=0), _response(200, {"vulnerabilities": []}), ioc=CVE)
    result.set_verdict()
    assert result.errors["nvd"] == "NVD has no such CVE"
    assert result.verdict == "Unknown"


def test_empty_kev_catalog_does_not_clear_every_cve(slept):
    result = _asked(CISAKEVEnricher(api_key=None, delay=0), _response(200, {"vulnerabilities": []}), ioc=CVE)
    assert "cisa_kev" not in result.sources
    assert result.failed_sources == ["cisa_kev"]


def test_engines_that_only_timed_out_do_not_clear_an_ip(slept):
    body = {"data": {"attributes": {"last_analysis_stats": {"timeout": 60, "harmless": 0}}}}
    result = _asked(_virustotal(), _response(200, body))
    result.set_verdict()
    assert result.verdict == "Unknown"


def test_every_source_is_asked_even_after_a_bad_score():
    first, second = MagicMock(), MagicMock()
    first.name, second.name = "abuseipdb", "otx"
    first.supports = second.supports = [IOCType.IP]

    def bad(_ioc, result):
        result.abuse_score = 100
        result.sources["abuseipdb"] = {}
        return result

    first.enrich.side_effect = bad
    second.enrich.side_effect = lambda _ioc, result: result
    enrich_ioc(IP, [first, second])
    assert second.enrich.called


def test_type_without_a_source_is_explained():
    result = enrich_ioc(CVE, [])
    assert "CVE" in result.errors["registry"]
    assert result.verdict == "Unknown"


def test_verbose_log_hides_keys_even_in_tracebacks(monkeypatch):
    lines = []

    class Collect(logging.Handler):
        def emit(self, record):
            lines.append(self.format(record))

    handler = Collect()
    handler.addFilter(logger_module._redaction)
    monkeypatch.setattr(logger_module._redaction, "secrets", ())
    logger_module.protect_secrets(["s3cr3t-key"])
    log = logging.getLogger("threatlens.test-redaction")
    log.addHandler(handler)
    log.propagate = False
    log.warning("GET %s", "https://api.shodan.io/x?key=s3cr3t-key")
    try:
        raise RuntimeError("failed: https://api.shodan.io/x?key=s3cr3t-key")
    except RuntimeError:
        log.error("boom", exc_info=True)
    assert len(lines) == 2 and "RuntimeError" in lines[1]
    assert "s3cr3t-key" not in "".join(lines)


@pytest.mark.parametrize(("url", "expected"), [
    ("https://evil-host.com/a?x=%41&token=abc&y=a+b", "https://evil-host.com/a?x=%41&y=a+b"),
    ("https://evil-host.com/a?monkey=1&design=2", "https://evil-host.com/a?monkey=1&design=2"),
    ("https://evil-host.com/a?sig=abc", "https://evil-host.com/a"),
])
def test_only_sensitive_parameters_leave_the_url(url, expected):
    assert sanitize_ioc_for_external(IOC(url, IOCType.URL)).value == expected


def test_report_text_about_tokens_is_not_damaged():
    text = "The server accepts any token: an attacker can log in."
    assert sanitize_sensitive_data(text) == text


@pytest.mark.parametrize(("value", "ioc_type"), [
    ("8.8.8.8", IOCType.DOMAIN), ("printer.local", IOCType.DOMAIN), ("dc01.corp", IOCType.DOMAIN),
    ("224.0.0.1", IOCType.IP), ("http://intranet.lan/a", IOCType.URL),
])
def test_internal_names_and_misplaced_types_are_refused(value, ioc_type):
    with pytest.raises(IOCValidationError):
        validate_ioc(value, ioc_type)


@pytest.mark.parametrize(("value", "ioc_type", "expected"), [
    ("_dmarc.evil-host.com", IOCType.DOMAIN, "_dmarc.evil-host.com"),
    ("http://[2606:4700:4700::1111]/x", IOCType.URL, "http://[2606:4700:4700::1111]/x"),
    ("straße.de", IOCType.DOMAIN, "xn--strae-oqa.de"),
])
def test_valid_names_are_accepted(value, ioc_type, expected):
    assert validate_ioc(value, ioc_type) == expected


def test_one_long_field_does_not_discard_the_answer():
    payload = bounded_json_response(_response(200, {"a": "x" * 200_000, "b": 1}))
    assert payload["b"] == 1
