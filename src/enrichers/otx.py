"""
AlienVault OTX Enricher — Open Threat Exchange.
Supports: IP, Domain, URL, Hash
Free tier: unlimited public pulse lookups
https://otx.alienvault.com/api
"""

from __future__ import annotations

from urllib.parse import quote

from src.models import IOC, IOCType, EnrichmentResult
from src.enrichers.base import BaseEnricher
from src.utils.dates import api_timestamp
from src.utils.security import allowlisted_object, api_asn, api_country, api_integer, api_text

_FIELDS = frozenset({
    "pulse_info", "country_code", "country_name", "asn", "reputation", "alexa", "analysis", "validation",
})


class OTXEnricher(BaseEnricher):
    name = "otx"
    supports = [IOCType.IP, IOCType.DOMAIN, IOCType.URL, IOCType.HASH]

    BASE_URL = "https://otx.alienvault.com/api/v1/indicators"
    allowed_hosts = {"otx.alienvault.com"}

    def is_available(self) -> bool:
        return bool(self.api_key)

    def _headers(self) -> dict:
        return {"X-OTX-API-KEY": self.api_key}

    def _get_section(self, ioc_type: str, ioc_value: str, section: str) -> dict | None:
        url = f"{self.BASE_URL}/{ioc_type}/{ioc_value}/{section}"
        data = self.get(url, headers=self._headers(), only=_FIELDS)
        return allowlisted_object(data, set(_FIELDS)) if isinstance(data, dict) else None

    @staticmethod
    def _pulse_count(general: dict) -> int | None:
        pulse_info = allowlisted_object(general.get("pulse_info"), {"count"})
        return api_integer(pulse_info.get("count"), maximum=1_000_000)

    def _record_pulse_date(self, general: dict, result: EnrichmentResult) -> None:
        """Keep the latest update among the pulses OTX returns (at most 50)."""
        pulses = allowlisted_object(general.get("pulse_info"), {"pulses"}).get("pulses")
        updates = [
            api_timestamp(pulse.get("modified")) or api_timestamp(pulse.get("created"))
            for pulse in (pulses if isinstance(pulses, list) else [])[:100]
            if isinstance(pulse, dict)
        ]
        latest = max(filter(None, updates), default=None)
        if latest:
            result.evidence_dates[self.name] = latest

    @staticmethod
    def _is_allow_listed(general: dict) -> bool:
        """Whether OTX itself marks the indicator as whitelisted or a false positive."""
        entries = general.get("validation")
        return isinstance(entries, list) and any(
            isinstance(entry, dict) and entry.get("source") in {"whitelist", "false_positive"}
            for entry in entries[:100]
        )

    @staticmethod
    def _add_pulse_signal(pulse_count: int, allow_listed: bool, result: EnrichmentResult) -> None:
        """
        Record pulses as one suspicious signal, whatever their number.

        Anyone can publish a pulse, and popular legitimate infrastructure
        (public DNS resolvers, CDNs) appears in many of them, so pulses alone
        do not establish that an indicator is malicious. Pulses about an
        indicator that OTX itself lists as benign are not a signal at all.
        """
        if pulse_count > 0 and not allow_listed:
            result.suspicious_votes = max(result.suspicious_votes, 1)

    def enrich(self, ioc: IOC, result: EnrichmentResult) -> EnrichmentResult:
        if ioc.ioc_type == IOCType.IP:
            return self._enrich_ip(ioc, result)
        elif ioc.ioc_type == IOCType.DOMAIN:
            return self._enrich_domain(ioc, result)
        elif ioc.ioc_type == IOCType.URL:
            return self._enrich_url(ioc, result)
        elif ioc.ioc_type == IOCType.HASH:
            return self._enrich_hash(ioc, result)
        return result

    def _enrich_ip(self, ioc: IOC, result: EnrichmentResult) -> EnrichmentResult:
        general = self._get_section("IPv6" if ":" in ioc.value else "IPv4", ioc.value, "general")
        if not general:
            return self.fail(result, "No data")

        pulse_count = self._pulse_count(general)
        if pulse_count is None:
            return self.fail(result, "Provider response did not match the supported schema")
        allow_listed = self._is_allow_listed(general)
        self._record_pulse_date(general, result)

        if not result.country:
            result.country = api_country(general.get("country_code"))
        if not result.asn:
            result.asn = api_asn(general.get("asn"))

        result.sources[self.name] = {
            "pulse_count": pulse_count,
            "allow_listed": allow_listed,
            "country": api_text(general.get("country_name"), max_length=128),
            "reputation": api_integer(general.get("reputation"), minimum=-10_000, maximum=10_000),
        }

        self._add_pulse_signal(pulse_count, allow_listed, result)
        return result

    def _enrich_domain(self, ioc: IOC, result: EnrichmentResult) -> EnrichmentResult:
        return self._enrich_name("domain", ioc.value, result)

    def _enrich_name(self, section: str, value: str, result: EnrichmentResult) -> EnrichmentResult:
        general = self._get_section(section, value, "general")
        if not general:
            return self.fail(result, "No data")

        pulse_count = self._pulse_count(general)
        if pulse_count is None:
            return self.fail(result, "Provider response did not match the supported schema")
        allow_listed = self._is_allow_listed(general)
        self._record_pulse_date(general, result)

        result.sources[self.name] = {
            "pulse_count": pulse_count,
            "allow_listed": allow_listed,
            "alexa": api_integer(general.get("alexa"), maximum=100_000_000),
        }
        self._add_pulse_signal(pulse_count, allow_listed, result)
        return result

    def _enrich_url(self, ioc: IOC, result: EnrichmentResult) -> EnrichmentResult:
        # Ask about the URL itself: pulses about its host say nothing about
        # one page on a shared site.
        return self._enrich_name("url", quote(ioc.value, safe=""), result)

    def _enrich_hash(self, ioc: IOC, result: EnrichmentResult) -> EnrichmentResult:
        # Only supported hash lengths are accepted.
        length = len(ioc.value)
        if length not in (32, 40, 64):
            return result

        general = self._get_section("file", ioc.value, "general")
        if not general:
            return self.fail(result, "No data")

        pulse_count = self._pulse_count(general)
        if pulse_count is None:
            return self.fail(result, "Provider response did not match the supported schema")
        allow_listed = self._is_allow_listed(general)
        self._record_pulse_date(general, result)

        analysis = allowlisted_object(general.get("analysis"), {"info"})
        info = allowlisted_object(analysis.get("info"), {"results"})
        analysis_results = allowlisted_object(info.get("results"), {"file_class"})
        result.sources[self.name] = {
            "pulse_count": pulse_count,
            "allow_listed": allow_listed,
            "file_class": api_text(analysis_results.get("file_class"), max_length=128),
        }
        self._add_pulse_signal(pulse_count, allow_listed, result)
        return result
