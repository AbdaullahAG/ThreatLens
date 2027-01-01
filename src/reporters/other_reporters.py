"""
JSON & CSV Reporters — machine-readable output formats.
"""

from __future__ import annotations

import csv
import datetime
import io
import json
from datetime import timezone
from typing import Iterable, List

from src import __version__
from src.models import EnrichmentResult
from src.reporters.files import create_report_file
from src.utils.security import sanitize_result_for_output, sanitize_sensitive_data, spreadsheet_value


class JSONReporter:

    def generate(
        self,
        results: List[EnrichmentResult],
        output_dir: str = "output",
        secrets: Iterable[str] = (),
        investigation_id: str = "",
        decision_cards: Iterable = (),
    ) -> str:
        secret_values = tuple(secrets)
        results = [sanitize_result_for_output(result, secret_values) for result in results]
        cards = {card.cve_id: sanitize_sensitive_data(card.to_dict(), secret_values) for card in decision_cards}
        data = {
            "meta": {
                "tool": "ThreatLens",
                "version": __version__,
                "generated_at": datetime.datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "investigation_id": investigation_id or None,
                "total_iocs": len(results),
            },
            "results": [{**self._serialize(r), "decision": cards.get(r.ioc.value)} for r in results],
        }

        with create_report_file(output_dir, "json", investigation_id, encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str, ensure_ascii=False)
            return f.name

    @staticmethod
    def _serialize(r: EnrichmentResult) -> dict:
        return {
            "ioc": {"value": r.ioc.value, "type": r.ioc.ioc_type.value},
            "verdict": r.verdict,
            "confidence_score": r.confidence_score,
            "explanation": r.explanation,
            "cached": r.cached,
            "looked_up_at": r.looked_up_at or None,
            "evidence_dates": r.evidence_dates,
            "outdated_sources": r.outdated_sources(),
            "virustotal_only": r.virustotal_only(),
            "country": r.country,
            "isp": r.isp,
            "organization": r.organization,
            "asn": r.asn,
            # IP
            "abuse_score": r.abuseipdb_value("abuse_score"),
            "total_reports": r.abuseipdb_value("total_reports"),
            "last_reported": r.last_reported,
            "open_ports": r.open_ports,
            "shodan_vulns": r.shodan_vulns,
            "hostnames": r.hostnames,
            # Domain/URL
            "malicious_votes": r.virustotal_votes("malicious"),
            "suspicious_votes": r.virustotal_votes("suspicious"),
            "harmless_votes": r.virustotal_votes("harmless"),
            "categories": r.categories,
            "urlscan_verdict": r.urlscan_verdict,
            # Hash
            "file_name": r.file_name,
            "file_type": r.file_type,
            "file_size": r.file_size,
            "positives": r.positives,
            "total_scanners": r.total_scanners,
            # CVE
            "cvss_score": r.cvss_score,
            "cvss_version": r.cvss_version,
            "cvss_source": r.cvss_source,
            "severity": r.severity,
            "cve_description": r.cve_description,
            "published_date": r.published_date,
            "affected_products": r.affected_products,
            "references": r.references,
            "cisa_kev": _kev(r),
            "cisa_kev_due_date": r.cisa_kev_due_date,
            "cisa_kev_ransomware_use": r.cisa_kev_ransomware_use if r.cisa_kev else None,
            "epss_score": r.epss_score,
            "epss_percentile": r.epss_percentile,
            # Meta
            "sources": r.sources,
            "errors": r.errors,
            "failed_sources": r.failed_sources,
        }


def _kev(r: EnrichmentResult) -> bool | None:
    """Whether CISA lists the CVE as exploited, or None if that was not checked."""
    return True if r.cisa_kev else False if "cisa_kev" in r.sources else None


class CSVReporter:

    FIELDS = [
        "ioc_value", "ioc_type", "verdict", "country", "isp", "organization", "asn",
        "abuse_score", "total_reports", "last_reported", "open_ports", "shodan_vulns",
        "malicious_votes", "suspicious_votes", "harmless_votes", "categories",
        "urlscan_verdict", "file_name", "file_type", "file_size", "positives",
        "total_scanners", "cvss_score", "severity", "cve_description", "published_date",
        "errors", "virustotal_last_scan", "urlscan_last_scan", "shodan_last_scan",
        "otx_last_pulse_update", "outdated_sources", "virustotal_engines", "virustotal_only",
        "confidence_score", "explanation", "cvss_version", "cvss_source", "cisa_kev", "cisa_kev_due_date",
        "cisa_kev_ransomware_use", "epss_score", "epss_percentile", "decision", "decision_priority",
        "decision_next_steps", "decision_reasons", "decision_assets", "failed_sources", "otx_pulses", "looked_up_at", "cached",
    ]

    def generate(
        self,
        results: List[EnrichmentResult],
        output_dir: str = "output",
        secrets: Iterable[str] = (),
        investigation_id: str = "",
        decision_cards: Iterable = (),
    ) -> str:
        secret_values = tuple(secrets)
        results = [sanitize_result_for_output(result, secret_values) for result in results]
        cards = {card.cve_id: sanitize_sensitive_data(card.to_dict(), secret_values) for card in decision_cards}
        rows = [self._row(r, cards.get(r.ioc.value) or {}) for r in results]
        text = io.StringIO(newline="")
        writer = csv.DictWriter(text, fieldnames=self.FIELDS)
        writer.writeheader()
        writer.writerows(
            {key: spreadsheet_value("" if value is None else value) for key, value in row.items()} for row in rows
        )
        content = text.getvalue()
        # Excel reads other than plain English text correctly only after a
        # byte order mark; without such text, scripts are spared from it.
        encoding = "utf-8" if content.isascii() else "utf-8-sig"
        with create_report_file(output_dir, "csv", investigation_id, encoding=encoding, newline="") as f:
            f.write(content)
            return f.name

    @staticmethod
    def _row(r: EnrichmentResult, card: dict) -> dict:
        """One IOC as flat values; None is a value no source provided."""
        otx = r.sources.get("otx")
        return {
            "ioc_value": r.ioc.value,
            "ioc_type": r.ioc.ioc_type.value,
            "verdict": r.verdict,
            "country": r.country,
            "isp": r.isp,
            "organization": r.organization,
            "asn": r.asn,
            "abuse_score": r.abuseipdb_value("abuse_score"),
            "total_reports": r.abuseipdb_value("total_reports"),
            "last_reported": r.last_reported,
            "open_ports": "|".join(str(p) for p in r.open_ports),
            "shodan_vulns": "|".join(r.shodan_vulns),
            "malicious_votes": r.virustotal_votes("malicious"),
            "suspicious_votes": r.virustotal_votes("suspicious"),
            "harmless_votes": r.virustotal_votes("harmless"),
            "categories": "|".join(r.categories),
            "urlscan_verdict": r.urlscan_verdict,
            "file_name": r.file_name,
            "file_type": r.file_type,
            "file_size": r.file_size,
            "positives": r.positives if "virustotal" in r.sources else None,
            "total_scanners": r.total_scanners if "virustotal" in r.sources else None,
            "cvss_score": r.cvss_score,
            "severity": r.severity,
            "cve_description": r.cve_description,
            "published_date": r.published_date,
            "errors": "; ".join(f"{k}:{v}" for k, v in r.errors.items()),
            "virustotal_last_scan": r.evidence_dates.get("virustotal"),
            "urlscan_last_scan": r.evidence_dates.get("urlscan"),
            "shodan_last_scan": r.evidence_dates.get("shodan"),
            "otx_last_pulse_update": r.evidence_dates.get("otx"),
            "outdated_sources": "|".join(r.outdated_sources()),
            "virustotal_engines": "|".join(r.flagging_engines()),
            "virustotal_only": r.virustotal_only(),
            "confidence_score": r.confidence_score,
            "explanation": " ".join(r.explanation),
            "cvss_version": r.cvss_version,
            "cvss_source": r.cvss_source,
            "cisa_kev": _kev(r),
            "cisa_kev_due_date": r.cisa_kev_due_date,
            "cisa_kev_ransomware_use": r.cisa_kev_ransomware_use if r.cisa_kev else None,
            "epss_score": r.epss_score,
            "epss_percentile": r.epss_percentile,
            "decision": card.get("decision"),
            "decision_priority": card.get("priority"),
            "decision_next_steps": " ".join(card.get("next_steps", [])),
            "decision_reasons": " ".join(card.get("reasons", [])),
            "decision_assets": card_assets_text(card),
            "failed_sources": "|".join(r.failed_sources),
            "otx_pulses": otx.get("pulse_count") if isinstance(otx, dict) else None,
            "looked_up_at": r.looked_up_at,
            "cached": r.cached,
        }


def card_assets_text(card: dict) -> str:
    """The assets behind a decision, as "web01 2.14.1 (confirmed); db01 (possible)"."""
    return "; ".join(
        f"{asset.get('hostname') or asset.get('ip_address') or 'unnamed asset'}"
        + (f" {asset['version']}" if asset.get("version") else "") + f" ({asset['match']})"
        for asset in card.get("assets", [])
    )
