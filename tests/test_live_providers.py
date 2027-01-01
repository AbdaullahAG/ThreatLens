"""
Live provider checks — confirm that real responses are still understood.

Skipped by default. Each check uses the key in config/keys.env and is skipped
when that key is missing. Only well-known public indicators are sent:
    pytest tests/test_live_providers.py --run-e2e -v
"""

from __future__ import annotations

import pytest

from src.enrichers.registry import build_enrichers, enrich_ioc
from src.models import IOC, IOCType
from src.utils.config import Config

EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

pytestmark = pytest.mark.e2e


@pytest.mark.parametrize(("provider", "ioc", "expected"), [
    ("abuseipdb", IOC("8.8.8.8", IOCType.IP), {"abuse_score"}),
    ("virustotal", IOC("8.8.8.8", IOCType.IP), {"malicious"}),
    ("virustotal", IOC("45.33.32.156", IOCType.IP), {"malicious"}),
    ("virustotal", IOC("example.com", IOCType.DOMAIN), {"malicious"}),
    ("virustotal", IOC("https://example.com/", IOCType.URL), {"malicious"}),
    ("virustotal", IOC(EICAR, IOCType.HASH), {"malicious", "total"}),
    ("otx", IOC("8.8.8.8", IOCType.IP), {"pulse_count", "allow_listed"}),
    ("otx", IOC("example.com", IOCType.DOMAIN), {"pulse_count", "allow_listed"}),
    ("otx", IOC(EICAR, IOCType.HASH), {"pulse_count"}),
    ("shodan", IOC("8.8.8.8", IOCType.IP), {"ports"}),
    ("urlscan", IOC("example.com", IOCType.DOMAIN), {"verdict", "score"}),
    ("urlscan", IOC("https://example.com/", IOCType.URL), {"verdict", "score"}),
    ("cisa_kev", IOC("CVE-2021-44228", IOCType.CVE), {"listed", "product"}),
    ("nvd", IOC("CVE-2021-44228", IOCType.CVE), {"cvss_score", "affected_count"}),
    ("epss", IOC("CVE-2021-44228", IOCType.CVE), {"epss_score"}),
], ids=lambda value: value if isinstance(value, str) else getattr(getattr(value, "ioc_type", None), "value", ""))
def test_provider_answers_in_the_supported_format(provider, ioc, expected):
    enrichers = build_enrichers(Config(), selected_apis=[provider])
    if not enrichers:
        pytest.skip(f"no API key configured for {provider}")
    result = enrich_ioc(ioc, enrichers)
    assert not result.errors
    assert expected <= set(result.sources[provider])
    dated = {"abuseipdb", "virustotal", "shodan", "urlscan"}
    if provider in dated or result.sources[provider].get("pulse_count"):
        assert provider in result.evidence_dates
    if provider == "virustotal":
        named = [item for item in result.sources[provider]["flagged_by"] if item["category"] == "malicious"]
        assert len(named) == result.sources[provider]["malicious"]
    if ioc.value == EICAR and provider == "virustotal":
        assert result.verdict == "Malicious"
