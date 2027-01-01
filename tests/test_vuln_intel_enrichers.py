"""
Unit tests for the CISA KEV and EPSS enrichers, and the InvestigationStore
feed-cache methods that back CISA KEV's local caching.
"""

from __future__ import annotations

import time
import json
from unittest.mock import MagicMock, patch

import pytest

from src.exporters.dispatcher import results_to_events
from src.enrichers.cisa_kev import CISAKEVEnricher
from src.enrichers.epss import EPSSEnricher
from src.enrichers.nvd import NVDEnricher
from src.models import IOC, IOCType, EnrichmentResult
from src.storage import InvestigationStore


def _mock_response(status: int, body: dict, content_type: str = "application/json") -> MagicMock:
    resp = MagicMock()
    resp.status_code = status
    resp.headers = {"Content-Type": content_type}
    encoded = json.dumps(body).encode("utf-8")
    resp.headers["Content-Length"] = str(len(encoded))
    resp.iter_content.return_value = [encoded]
    resp.json.return_value = body
    return resp


KEV_FEED = {
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "Apache",
            "product": "Log4j2",
            "vulnerabilityName": "Log4Shell",
            "dateAdded": "2021-12-10",
            "shortDescription": "RCE via JNDI lookup",
            "requiredAction": "Apply updates",
            "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Known",
        }
    ]
}


class TestCISAKEVEnricher:
    def _enricher(self, store=None):
        return CISAKEVEnricher(api_key=None, timeout=5, delay=0.0, store=store)

    def test_listed_cve_marks_kev(self):
        enricher = self._enricher()
        with patch.object(enricher.session, "get", return_value=_mock_response(200, KEV_FEED)):
            result = EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE))
            result = enricher.enrich(IOC("CVE-2021-44228", IOCType.CVE), result)
        assert result.cisa_kev is True
        assert result.cisa_kev_due_date == "2021-12-24"
        assert result.cisa_kev_ransomware_use is True

    def test_unlisted_cve_not_kev(self):
        enricher = self._enricher()
        with patch.object(enricher.session, "get", return_value=_mock_response(200, KEV_FEED)):
            result = EnrichmentResult(ioc=IOC("CVE-2099-00001", IOCType.CVE))
            result = enricher.enrich(IOC("CVE-2099-00001", IOCType.CVE), result)
        assert result.cisa_kev is False
        assert result.sources["cisa_kev"] == {"listed": False}

    def test_non_cve_ioc_is_noop(self):
        enricher = self._enricher()
        result = EnrichmentResult(ioc=IOC("8.8.8.8", IOCType.IP))
        out = enricher.enrich(IOC("8.8.8.8", IOCType.IP), result)
        assert out.cisa_kev is False
        assert "cisa_kev" not in out.sources

    def test_feed_download_failure_records_error(self):
        enricher = self._enricher()
        with patch.object(enricher.session, "get", return_value=_mock_response(500, {})):
            result = EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE))
            result = enricher.enrich(IOC("CVE-2021-44228", IOCType.CVE), result)
        assert "cisa_kev" in result.errors

    def test_uses_local_cache_and_skips_second_download(self, tmp_path):
        store = InvestigationStore(str(tmp_path / "kev_cache.db"))
        enricher = self._enricher(store=store)
        with patch.object(enricher.session, "get", return_value=_mock_response(200, KEV_FEED)) as mock_get:
            enricher.enrich(IOC("CVE-2021-44228", IOCType.CVE), EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE)))
            enricher.enrich(IOC("CVE-2021-44228", IOCType.CVE), EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE)))
        assert mock_get.call_count == 1

    def test_missing_fields_are_tolerated(self):
        """CISA may add/omit fields; the enricher must not crash on missing ones."""
        feed = {"vulnerabilities": [{"cveID": "CVE-2020-0001", "dateAdded": "2020-01-01"}]}
        enricher = self._enricher()
        with patch.object(enricher.session, "get", return_value=_mock_response(200, feed)):
            result = EnrichmentResult(ioc=IOC("CVE-2020-0001", IOCType.CVE))
            result = enricher.enrich(IOC("CVE-2020-0001", IOCType.CVE), result)
        assert result.cisa_kev is True
        assert result.cisa_kev_due_date is None
        assert result.cisa_kev_ransomware_use is False


EPSS_BODY = {
    "data": [
        {"cve": "CVE-2021-44228", "epss": "0.97", "percentile": "0.99"},
    ]
}


class TestEPSSEnricher:
    def _enricher(self):
        return EPSSEnricher(api_key=None, timeout=5, delay=0.0)

    def test_single_lookup(self):
        enricher = self._enricher()
        with patch.object(enricher.session, "get", return_value=_mock_response(200, EPSS_BODY)):
            result = EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE))
            result = enricher.enrich(IOC("CVE-2021-44228", IOCType.CVE), result)
        assert result.epss_score == pytest.approx(0.97)
        assert result.epss_percentile == pytest.approx(0.99)

    def test_prefetch_batches_and_avoids_second_request(self):
        enricher = self._enricher()
        with patch.object(enricher.session, "get", return_value=_mock_response(200, EPSS_BODY)) as mock_get:
            enricher.prefetch(["CVE-2021-44228", "CVE-2021-44228"])
            result = EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE))
            enricher.enrich(IOC("CVE-2021-44228", IOCType.CVE), result)
        assert mock_get.call_count == 1
        assert result.epss_score == pytest.approx(0.97)

    def test_no_data_records_error(self):
        enricher = self._enricher()
        with patch.object(enricher.session, "get", return_value=_mock_response(200, {"data": []})):
            result = EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE))
            result = enricher.enrich(IOC("CVE-2021-44228", IOCType.CVE), result)
        assert "epss" in result.errors

    def test_non_cve_ioc_is_noop(self):
        enricher = self._enricher()
        result = EnrichmentResult(ioc=IOC("evil.com", IOCType.DOMAIN))
        out = enricher.enrich(IOC("evil.com", IOCType.DOMAIN), result)
        assert out.epss_score is None


class TestFeedCache:
    def test_cache_roundtrip_and_expiry(self, tmp_path):
        store = InvestigationStore(str(tmp_path / "cache.db"))
        now = int(time.time())
        store.cache_feed("demo", {"a": 1}, now, now + 100)
        assert store.get_cached_feed("demo", now) == {"a": 1}
        assert store.get_cached_feed("demo", now + 200) is None

    def test_cache_overwrite(self, tmp_path):
        store = InvestigationStore(str(tmp_path / "cache.db"))
        now = int(time.time())
        store.cache_feed("demo", {"a": 1}, now, now + 100)
        store.cache_feed("demo", {"a": 2}, now, now + 100)
        assert store.get_cached_feed("demo", now) == {"a": 2}


class TestNVDResponseValidation:
    def _enricher(self):
        return NVDEnricher(api_key=None, timeout=5, delay=0.0)

    @staticmethod
    def _body(cve_id="CVE-2021-44228"):
        return {
            "vulnerabilities": [{
                "cve": {
                    "id": cve_id,
                    "descriptions": [{"lang": "en", "value": "Remote code execution"}],
                    "published": "2021-12-10T10:00:00.000",
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:apache:log4j:2.14:*"}]}]}],
                    "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}],
                }
            }],
            "unexpected": {"secret": "ignored"},
        }

    def test_nvd_extracts_only_allowlisted_valid_fields(self):
        enricher = self._enricher()
        with patch.object(enricher.session, "get", return_value=_mock_response(200, self._body())):
            result = enricher.enrich(
                IOC("CVE-2021-44228", IOCType.CVE),
                EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE)),
            )
        assert result.cvss_score == pytest.approx(9.8)
        assert result.severity == "CRITICAL"
        assert result.affected_products == ["Apache Log4J"]
        assert result.references == ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]

    def test_nvd_rejects_response_for_different_requested_cve(self):
        enricher = self._enricher()
        with patch.object(enricher.session, "get", return_value=_mock_response(200, self._body("CVE-2020-0001"))):
            result = enricher.enrich(
                IOC("CVE-2021-44228", IOCType.CVE),
                EnrichmentResult(ioc=IOC("CVE-2021-44228", IOCType.CVE)),
            )
        assert result.sources == {}
        assert "nvd" in result.errors

    def _enrich_with_matches(self, matches):
        body = self._body()
        body["vulnerabilities"][0]["cve"]["configurations"] = [{"nodes": [{"cpeMatch": matches}]}]
        enricher = self._enricher()
        ioc = IOC("CVE-2021-44228", IOCType.CVE)
        with patch.object(enricher.session, "get", return_value=_mock_response(200, body)):
            return enricher.enrich(ioc, EnrichmentResult(ioc=ioc))

    def test_nvd_keeps_every_product_for_matching_but_caps_display(self):
        result = self._enrich_with_matches(
            [{"criteria": f"cpe:2.3:a:vendor:product_{i:03d}:*", "vulnerable": True} for i in range(300)]
        )
        assert len(result.affected_cpe_products) == 300
        assert len(result.affected_products) == 20
        assert result.affected_products_truncated is False
        assert result.sources["nvd"]["affected_count"] == 300

    def test_nvd_skips_platforms_that_are_not_vulnerable(self):
        result = self._enrich_with_matches([
            {"criteria": "cpe:2.3:a:google:chrome:*", "vulnerable": True},
            {"criteria": "cpe:2.3:o:microsoft:windows:-", "vulnerable": False},
        ])
        assert result.affected_cpe_products == ["google:chrome"]

    def test_nvd_unescapes_cpe_names(self):
        result = self._enrich_with_matches(
            [{"criteria": r"cpe:2.3:a:f5:big\-ip_access\:policy:1.0:*", "vulnerable": True}]
        )
        assert result.affected_cpe_products == ["f5:big-ip access policy"]

    def test_nvd_unreadable_product_marks_list_incomplete(self):
        result = self._enrich_with_matches([
            {"criteria": "cpe:2.3:a:apache:log4j:*", "vulnerable": True},
            {"criteria": "not-a-cpe", "vulnerable": True},
        ])
        assert result.affected_cpe_products == ["apache:log4j"]
        assert result.affected_products_truncated is True

    def test_full_product_list_survives_cache_and_stays_out_of_siem_events(self, tmp_path):
        result = self._enrich_with_matches([{"criteria": "cpe:2.3:a:apache:log4j:*", "vulnerable": True}])
        store = InvestigationStore(str(tmp_path / "cache.db"))
        store.cache_result(result, expires_at=9_999_999_999)
        assert store.get_cached(result.ioc, now=1).affected_cpe_products == ["apache:log4j"]
        event = results_to_events([result])[0]
        assert "affected_cpe_products" not in event
        assert event["affected_products"] == ["Apache Log4J"]
