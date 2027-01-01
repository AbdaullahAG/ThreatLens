"""
NVD Enricher — NIST National Vulnerability Database.
Supports: CVE
Rate limits: 5 requests per 30 seconds without a key, 50 with a free key
https://nvd.nist.gov/developers/vulnerabilities
"""

from __future__ import annotations

import re

from src.models import AFFECTED_PRODUCTS_DISPLAY_LIMIT, IOC, IOCType, EnrichmentResult
from src.enrichers.base import BaseEnricher
from src.utils.security import allowlisted_object, api_cve, api_float, api_paragraph, api_text, validate_ioc, IOCValidationError

# Bounds on the CPE configuration walk. Reaching one marks the product list as
# incomplete, so asset matching cannot conclude "Not affected" from it.
_MAX_CONFIGURATIONS = 500
_PLUGIN_PLATFORMS = {
    "confluence", "discourse", "drupal", "grafana", "jenkins", "jira", "joomla!", "magento", "moodle",
    "prestashop", "redmine", "shopware", "typo3", "visual_studio_code", "wordpress",
}
_MAX_NODES = 200
_MAX_CPE_MATCHES = 5_000
_MAX_AFFECTED_PRODUCTS = 5_000
_MAX_VERSION_RULES = 1_000  # per product


class NVDEnricher(BaseEnricher):
    name = "nvd"
    supports = [IOCType.CVE]

    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    allowed_hosts = {"services.nvd.nist.gov"}
    rate_limit_statuses = frozenset({403, 429})  # NVD answers 403 over the limit
    rate_limit_waits = (15, 30)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.rate_limit = (50, 30) if self.api_key else (5, 30)

    def is_available(self) -> bool:
        return True  # Free without key

    def _headers(self) -> dict:
        h = {}
        if self.api_key:
            h["apiKey"] = self.api_key
        return h

    def enrich(self, ioc: IOC, result: EnrichmentResult) -> EnrichmentResult:
        if ioc.ioc_type != IOCType.CVE:
            return result

        data = self.get(
            self.BASE_URL,
            params={"cveId": ioc.value},
            headers=self._headers(),
        )

        if not data:
            return self.fail(result, "No data")

        vulns = data.get("vulnerabilities")
        if not isinstance(vulns, list) or not vulns:
            return self.fail(result, "NVD has no such CVE", answered=vulns == [])

        envelope = allowlisted_object(vulns[0], {"cve"})
        cve_item = allowlisted_object(
            envelope.get("cve"),
            {"id", "descriptions", "published", "metrics", "configurations", "references"},
        )
        if api_cve(cve_item.get("id")) != ioc.value.upper():
            return self.fail(result, "Provider response did not match the requested CVE")

        # Description (English preferred)
        descriptions = cve_item.get("descriptions")
        for raw_desc in descriptions[:50] if isinstance(descriptions, list) else []:
            desc = allowlisted_object(raw_desc, {"lang", "value"})
            if desc.get("lang") == "en":
                result.cve_description = api_paragraph(desc.get("value"))
                break

        # Published date
        published = api_text(cve_item.get("published"), max_length=64)
        result.published_date = published[:10] if published and len(published) >= 10 else None

        chosen, other_scores = _select_cvss(cve_item.get("metrics"))
        if chosen:
            result.cvss_score = chosen["score"]
            result.cvss_version = chosen["version"]
            result.cvss_source = chosen["source"]
            result.attack_vector = chosen["attack_vector"]
            result.severity = _score_to_severity(result.cvss_score)
            higher = [item for item in other_scores if item["score"] > result.cvss_score]
            if higher:
                top = max(higher, key=lambda item: item["score"])
                result.notes.append(
                    f"{chosen['source']} rates this CVE {chosen['score']}, but {top['source']} "
                    f"rates it {top['score']} ({top['version']})."
                )

        # Affected products (CPE)
        cpe_products, versions, platforms, truncated = _affected_products(cve_item.get("configurations"))
        result.affected_versions = versions
        result.affected_platforms = platforms
        result.affected_cpe_products = [f"{vendor}:{product}" for vendor, product in cpe_products]
        result.affected_products_truncated = truncated
        result.affected_products = sorted(
            {f"{vendor} {product}".title() for vendor, product in cpe_products}
        )[:AFFECTED_PRODUCTS_DISPLAY_LIMIT]

        # References
        refs = cve_item.get("references", [])
        result.references = []
        for raw_reference in refs[:10] if isinstance(refs, list) else []:
            reference = allowlisted_object(raw_reference, {"url"})
            url = api_text(reference.get("url"), max_length=2048)
            if url:
                try:
                    result.references.append(validate_ioc(url, IOCType.URL))
                except IOCValidationError:
                    continue

        result.sources[self.name] = {
            "cvss_source": result.cvss_source,
            "cvss_version": result.cvss_version,
            "other_scores": other_scores,
            "cvss_score": result.cvss_score,
            "severity": result.severity,
            "published": result.published_date,
            "affected_count": len(result.affected_cpe_products),
        }

        return result


_CVSS_VERSIONS = (  # by preference; v3.1 and v3.0 scores are comparable
    ("cvssMetricV31", "CVSS 3.1", 0), ("cvssMetricV30", "CVSS 3.0", 0),
    ("cvssMetricV40", "CVSS 4.0", 1), ("cvssMetricV2", "CVSS 2.0", 2),
)
_NIST = "nvd@nist.gov"


def _select_cvss(metrics: object) -> tuple[dict | None, list[dict]]:
    """Return the score to use, and every other score NVD publishes for the CVE.

    A CVE can carry scores from NIST, the vendor and others, in any order.
    NIST's own score is used when there is one, as on the NVD website;
    otherwise the highest, so that a disagreement never hides a severe CVE.
    """
    metrics = allowlisted_object(metrics, {key for key, _name, _rank in _CVSS_VERSIONS})
    found = []
    for key, version, rank in _CVSS_VERSIONS:
        entries = metrics.get(key)
        for raw_metric in entries[:50] if isinstance(entries, list) else []:
            metric = allowlisted_object(raw_metric, {"cvssData", "source"})
            data = allowlisted_object(metric.get("cvssData"), {"baseScore", "attackVector", "accessVector"})
            score = api_float(data.get("baseScore"), maximum=10.0)
            if score is not None:
                source = api_text(metric.get("source"), max_length=128) or "unknown source"
                found.append((rank, source != _NIST, -score, {
                    "score": score, "version": version, "source": "NIST" if source == _NIST else source,
                    "attack_vector": api_text(data.get("attackVector") or data.get("accessVector"), max_length=32),
                }))
    found.sort(key=lambda item: item[:3])
    entries = [item[3] for item in found]
    return (entries[0], entries[1:]) if entries else (None, [])


def _bounded(value: object, limit: int) -> tuple[list, bool]:
    """Return at most ``limit`` list items and whether anything was dropped."""
    if not isinstance(value, list):
        return [], False
    return value[:limit], len(value) > limit


def _version_rule(cpe_parts: list[str], cpe_match: dict) -> str:
    """One affected version or range, as described in src/decision/versions.py."""
    version, update = (re.sub(r"[\\\s]+", "", part).lower() for part in (cpe_parts + ["*", "*", "*"])[5:7])
    if version not in {"*", "-"}:
        return f"={version}" + (f" {update}" if update not in {"*", "-", ""} else "")
    bounds = []
    for operator, name in (
        (">=", "versionStartIncluding"), (">", "versionStartExcluding"),
        ("<", "versionEndExcluding"), ("<=", "versionEndIncluding"),
    ):
        if name in cpe_match:
            bound = re.sub(r"\s+", "", api_text(cpe_match[name], max_length=64) or "").lower()
            if not bound:
                return "-"  # an unreadable limit must not widen the range
            bounds.append(operator + bound)
    return " ".join(bounds) or version


def _affected_products(
    configurations: object,
) -> tuple[list[tuple[str, str]], dict[str, list[str]], list[str], bool]:
    """
    Collect every vulnerable (vendor, product) pair from NVD configurations,
    their affected versions, and the applications of which they are plug-ins.

    Entries marked ``"vulnerable": false`` are only the platform the affected
    product runs on (e.g. Windows for a browser CVE) and are skipped.
    """
    products: set[tuple[str, str]] = set()
    platforms: set[str] = set()
    versions: dict[str, list[str]] = {}
    raw_configs, truncated = _bounded(configurations, _MAX_CONFIGURATIONS)
    for raw_config in raw_configs:
        raw_nodes, cut = _bounded(allowlisted_object(raw_config, {"nodes"}).get("nodes"), _MAX_NODES)
        truncated |= cut
        for raw_node in raw_nodes:
            raw_matches, cut = _bounded(
                allowlisted_object(raw_node, {"cpeMatch"}).get("cpeMatch"), _MAX_CPE_MATCHES
            )
            truncated |= cut
            for raw_match in raw_matches:
                cpe_match = allowlisted_object(raw_match, {
                    "criteria", "vulnerable", "versionStartIncluding", "versionStartExcluding",
                    "versionEndIncluding", "versionEndExcluding",
                })
                if cpe_match.get("vulnerable") is False:
                    continue
                cpe = api_text(cpe_match.get("criteria"), max_length=512) or ""
                parts = re.split(r"(?<!\\):", cpe)  # "\:" is an escaped colon inside a field
                vendor, product = (
                    re.sub(r"[:_\s]+", " ", part.replace("\\", "")).strip() for part in parts[3:5]
                ) if cpe.startswith("cpe:2.3:") and len(parts) >= 5 else ("", "")
                if not vendor or not product:
                    truncated = True  # an unreadable entry could be any product
                    continue
                if len(products) >= _MAX_AFFECTED_PRODUCTS and (vendor, product) not in products:
                    return sorted(products), versions, sorted(platforms), True
                # Field 10 names the software that the product runs in.
                platform = parts[10].replace("\\", "").lower() if len(parts) > 10 else ""
                if platform in _PLUGIN_PLATFORMS:
                    platforms.add(platform)
                products.add((vendor, product))
                rules = versions.setdefault(f"{vendor}:{product}", [])
                rule = _version_rule(parts, cpe_match)
                if len(rules) >= _MAX_VERSION_RULES:
                    rule = "-"  # the list is incomplete, so it cannot clear a version
                if rule not in rules:
                    rules.append(rule)
    return sorted(products), versions, sorted(platforms), truncated


def _score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"
