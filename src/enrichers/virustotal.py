"""
VirusTotal Enricher — multi-IOC threat intelligence.
Supports: IP, Domain, URL, Hash
Free tier: 4 lookups/min, 500/day
https://developers.virustotal.com/reference
"""

from __future__ import annotations

import base64
from src.models import IOC, IOCType, EnrichmentResult
from src.enrichers.base import BaseEnricher
from src.utils.dates import api_timestamp
from src.utils.security import allowlisted_object, api_asn, api_country, api_integer, api_mapping_values, api_string_list, api_text


class VirusTotalEnricher(BaseEnricher):
    name = "virustotal"
    supports = [IOCType.IP, IOCType.DOMAIN, IOCType.URL, IOCType.HASH]

    BASE_URL = "https://www.virustotal.com/api/v3"
    allowed_hosts = {"www.virustotal.com"}
    rate_limit_waits = (20, 45)  # the free limit is counted per minute
    possible_rate_limit = (4, 60)  # free keys; paid ones allow more

    def is_available(self) -> bool:
        return bool(self.api_key)

    def _headers(self) -> dict:
        return {"x-apikey": self.api_key}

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

    def _parse_stats(self, attributes: dict, result: EnrichmentResult) -> dict[str, int] | None:
        """
        Merge last_analysis_stats into the result and return VirusTotal's own counts.

        Votes are merged with ``max`` because other providers may already have
        recorded a signal that a zero from VirusTotal must not erase.
        """
        stats = allowlisted_object(
            attributes.get("last_analysis_stats"),
            {"malicious", "suspicious", "harmless", "undetected", "timeout", "failure", "confirmed-timeout"},
        )
        counts = {
            key: parsed
            for key, value in stats.items()
            if (parsed := api_integer(value, maximum=100_000)) is not None
        }
        # Engines that timed out or failed say nothing about the indicator.
        analysed = sum(counts.get(kind, 0) for kind in ("malicious", "suspicious", "harmless", "undetected"))
        if not analysed:
            return None
        result.malicious_votes = max(result.malicious_votes, counts.get("malicious", 0))
        result.suspicious_votes = max(result.suspicious_votes, counts.get("suspicious", 0))
        result.harmless_votes = counts.get("harmless", 0)
        result.positives = counts.get("malicious", 0)
        result.total_scanners = analysed
        scanned_at = api_timestamp(attributes.get("last_analysis_date"))
        if scanned_at:
            result.evidence_dates[self.name] = scanned_at
        return counts

    @staticmethod
    def _flagged_by(attributes: dict) -> list[dict[str, str | None]]:
        """Engines that flagged the IOC, malicious before suspicious, then by name."""
        verdicts = attributes.get("last_analysis_results")
        flagged = []
        for name, verdict in list(verdicts.items())[:500] if isinstance(verdicts, dict) else []:
            engine = api_text(name, max_length=64)
            details = allowlisted_object(verdict, {"category", "result"})
            category = details.get("category")
            if engine and category in ("malicious", "suspicious"):
                flagged.append({
                    "engine": engine,
                    "category": category,
                    "result": api_text(details.get("result"), max_length=128),
                })
        return sorted(flagged, key=lambda item: (item["category"], item["engine"].lower()))

    @staticmethod
    def _attributes(data: dict) -> dict:
        """Select only VT fields consumed by this client."""
        root = allowlisted_object(data.get("data"), {"attributes"})
        return allowlisted_object(
            root.get("attributes"),
            {
                "last_analysis_stats", "country", "asn", "as_owner", "categories", "tags",
                "last_final_url", "meaningful_name", "names", "type_description", "size",
                "last_analysis_date", "last_analysis_results",
            },
        )

    def _enrich_ip(self, ioc: IOC, result: EnrichmentResult) -> EnrichmentResult:
        data = self.get(
            f"{self.BASE_URL}/ip_addresses/{ioc.value}",
            headers=self._headers(),
        )
        if not data:
            return self.fail(result, "No data")

        attrs = self._attributes(data)
        counts = self._parse_stats(attrs, result)
        if counts is None:
            return self.fail(result, "Known to VirusTotal, but no engine has given a result yet", answered=True)

        # Fill in missing fields from VT
        if not result.country:
            result.country = api_country(attrs.get("country"))
        if not result.asn:
            asn = attrs.get("asn")
            safe_asn = api_integer(asn, maximum=4_294_967_295)
            result.asn = api_asn(safe_asn)
        if not result.organization:
            result.organization = api_text(attrs.get("as_owner"), max_length=512)

        result.sources[self.name] = {
            "malicious": counts.get("malicious", 0),
            "flagged_by": self._flagged_by(attrs),
            "suspicious": counts.get("suspicious", 0),
            "harmless": counts.get("harmless", 0),
            "country": api_country(attrs.get("country")),
        }
        return result

    def _enrich_domain(self, ioc: IOC, result: EnrichmentResult) -> EnrichmentResult:
        data = self.get(
            f"{self.BASE_URL}/domains/{ioc.value}",
            headers=self._headers(),
        )
        if not data:
            return self.fail(result, "No data")

        attrs = self._attributes(data)
        counts = self._parse_stats(attrs, result)
        if counts is None:
            return self.fail(result, "Known to VirusTotal, but no engine has given a result yet", answered=True)

        result.categories = sorted(set(api_mapping_values(attrs.get("categories"), max_items=100, max_length=256)))
        result.tags = api_string_list(attrs.get("tags"), max_items=100, max_length=128)

        result.sources[self.name] = {
            "malicious": counts.get("malicious", 0),
            "flagged_by": self._flagged_by(attrs),
            "suspicious": counts.get("suspicious", 0),
            "categories": result.categories,
        }
        return result

    def _enrich_url(self, ioc: IOC, result: EnrichmentResult) -> EnrichmentResult:
        # VT requires URL to be base64url-encoded (no padding)
        url_id = base64.urlsafe_b64encode(ioc.value.encode()).decode().rstrip("=")
        data = self.get(
            f"{self.BASE_URL}/urls/{url_id}",
            headers=self._headers(),
        )
        if not data:
            return self.fail(result, "No data")

        attrs = self._attributes(data)
        counts = self._parse_stats(attrs, result)
        if counts is None:
            return self.fail(result, "Known to VirusTotal, but no engine has given a result yet", answered=True)

        result.categories = sorted(set(api_mapping_values(attrs.get("categories"), max_items=100, max_length=256)))
        result.sources[self.name] = {
            "malicious": counts.get("malicious", 0),
            "flagged_by": self._flagged_by(attrs),
            "suspicious": counts.get("suspicious", 0),
            "categories": result.categories,
            "final_url": api_text(attrs.get("last_final_url"), max_length=2048),
        }
        return result

    def _enrich_hash(self, ioc: IOC, result: EnrichmentResult) -> EnrichmentResult:
        data = self.get(
            f"{self.BASE_URL}/files/{ioc.value}",
            headers=self._headers(),
        )
        if not data:
            return self.fail(result, "No data")

        attrs = self._attributes(data)
        counts = self._parse_stats(attrs, result)
        if counts is None:
            return self.fail(result, "Known to VirusTotal, but no engine has given a result yet", answered=True)

        result.file_name = api_text(attrs.get("meaningful_name"), max_length=512)
        if result.file_name is None:
            names = api_string_list(attrs.get("names"), max_items=100, max_length=512)
            result.file_name = names[0] if names else None
        result.file_type = api_text(attrs.get("type_description"), max_length=128)
        result.file_size = api_integer(attrs.get("size"), maximum=10**15)
        result.tags = api_string_list(attrs.get("tags"), max_items=100, max_length=128)

        result.sources[self.name] = {
            "malicious": counts.get("malicious", 0),
            "flagged_by": self._flagged_by(attrs),
            "suspicious": counts.get("suspicious", 0),
            "total": result.total_scanners,
            "file_type": result.file_type,
            "file_name": result.file_name,
            "size": result.file_size,
        }
        return result
