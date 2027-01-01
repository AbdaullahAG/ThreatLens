"""
Excel Reporter — generates a professional, color-coded Excel workbook.
"""

from __future__ import annotations

import datetime
from typing import Iterable, List

from openpyxl import Workbook
from openpyxl.styles import (
    PatternFill, Font, Alignment, Border, Side
)
from openpyxl.utils import get_column_letter

from src.models import EnrichmentResult, IOCType
from src.reporters.files import create_report_file
from src.reporters.other_reporters import card_assets_text
from src.utils.security import sanitize_result_for_output, sanitize_sensitive_data, spreadsheet_value


# ── Color palette ───────────────────────────────────────────────────────────
C_RED        = "FFDC143C"
C_ORANGE     = "FFFF8C00"
C_YELLOW     = "FFFFD700"
C_GREEN      = "FF228B22"
C_BLUE       = "FF1E90FF"
C_MID        = "FF16213E"
C_LIGHT_GRAY = "FFF5F5F5"
C_WHITE      = "FFFFFFFF"
C_HEADER_BG  = "FF0F3460"

VERDICT_COLORS = {
    "Malicious": C_RED,
    "Suspicious": C_ORANGE,
    "Clean":      C_GREEN,
    "Unknown":    "FF808080",
    "Critical":   C_RED,
    "High":       C_ORANGE,
    "Medium":     C_YELLOW,
    "Low":        C_GREEN,
    # Decisions
    "Isolate":      C_RED,
    "Patch":        C_ORANGE,
    "Monitor":      C_BLUE,
    "Not affected": C_GREEN,
}

THIN_BORDER = Border(
    left=Side(style="thin", color="FFD0D0D0"),
    right=Side(style="thin", color="FFD0D0D0"),
    top=Side(style="thin", color="FFD0D0D0"),
    bottom=Side(style="thin", color="FFD0D0D0"),
)


def _fill(hex_color: str) -> PatternFill:
    return PatternFill("solid", fgColor=hex_color)


def _bold_font(size: int = 11, color: str = "FF000000") -> Font:
    return Font(bold=True, size=size, color=color)


def _center() -> Alignment:
    return Alignment(horizontal="center", vertical="center", wrap_text=True)


def _left() -> Alignment:
    return Alignment(horizontal="left", vertical="center", wrap_text=True)


class ExcelReporter:

    def generate(
        self,
        results: List[EnrichmentResult],
        output_dir: str = "output",
        secrets: Iterable[str] = (),
        investigation_id: str = "",
        decision_cards: Iterable = (),
    ) -> str:
        secret_values = tuple(secrets)
        cards = [sanitize_sensitive_data(card.to_dict(), secret_values) for card in decision_cards]
        results = [sanitize_result_for_output(result, secret_values) for result in results]
        wb = Workbook()
        wb.remove(wb.active)  # Remove default sheet

        # Sheet 1: Summary Dashboard
        self._build_summary(wb, results)

        # Per-type sheets
        ip_results      = [r for r in results if r.ioc.ioc_type == IOCType.IP]
        domain_results  = [r for r in results if r.ioc.ioc_type in (IOCType.DOMAIN, IOCType.URL)]
        hash_results    = [r for r in results if r.ioc.ioc_type == IOCType.HASH]
        cve_results     = [r for r in results if r.ioc.ioc_type == IOCType.CVE]

        if ip_results:
            self._build_ip_sheet(wb, ip_results)
        if domain_results:
            self._build_domain_sheet(wb, domain_results)
        if hash_results:
            self._build_hash_sheet(wb, hash_results)
        if cve_results:
            self._build_cve_sheet(wb, cve_results)

        if cards:
            self._build_decision_sheet(wb, cards)

        with create_report_file(output_dir, "xlsx", investigation_id) as f:
            wb.save(f)
            return f.name

    # ── Summary Sheet ────────────────────────────────────────────────────────

    def _build_summary(self, wb: Workbook, results: List[EnrichmentResult]):
        ws = wb.create_sheet("📊 Summary")
        ws.sheet_view.showGridLines = False
        ws.column_dimensions["A"].width = 22
        ws.column_dimensions["B"].width = 18
        ws.column_dimensions["C"].width = 18
        ws.column_dimensions["D"].width = 18
        ws.column_dimensions["E"].width = 48
        ws.column_dimensions["F"].width = 14
        ws.column_dimensions["G"].width = 80

        # Title
        ws.merge_cells("A1:F1")
        title_cell = ws["A1"]
        title_cell.value = "🔍 ThreatLens — Threat Intelligence Report"
        title_cell.font = Font(bold=True, size=16, color=C_WHITE)
        title_cell.fill = _fill(C_HEADER_BG)
        title_cell.alignment = _center()
        ws.row_dimensions[1].height = 36

        # Timestamp
        ws.merge_cells("A2:F2")
        ts_cell = ws["A2"]
        ts_cell.value = f"Generated: {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}"
        ts_cell.font = Font(italic=True, size=10, color="FF888888")
        ts_cell.alignment = _center()

        ws.row_dimensions[3].height = 10  # spacer

        # Stats header
        headers = [
            "IOC Type", "Total", "Malicious / Critical", "Suspicious / High-Medium", "Clean / Low", "Unknown",
        ]
        for col, h in enumerate(headers, 1):
            cell = ws.cell(row=4, column=col, value=h)
            cell.font = _bold_font(11, C_WHITE)
            cell.fill = _fill(C_MID)
            cell.alignment = _center()
            cell.border = THIN_BORDER

        # Stats rows
        ioc_types = [
            (IOCType.IP, "🌐 IP Addresses"),
            (IOCType.DOMAIN, "🔗 Domains/URLs"),
            (IOCType.URL, None),
            (IOCType.HASH, "🔑 File Hashes"),
            (IOCType.CVE, "⚠️  CVEs"),
        ]

        row = 5
        for ioc_type, label in ioc_types:
            if label is None:
                continue
            type_results = [
                r for r in results
                if r.ioc.ioc_type == ioc_type
                or (ioc_type == IOCType.DOMAIN and r.ioc.ioc_type == IOCType.URL)
            ]
            if not type_results:
                continue

            total     = len(type_results)
            groups = [r.summary_group() for r in type_results]
            malicious, suspicious, clean, unknown = (
                groups.count(name) for name in ("malicious", "suspicious", "clean", "unknown")
            )

            row_data = [label, total, malicious, suspicious, clean, unknown]
            fills = [None, None, C_RED if malicious else None, C_ORANGE if suspicious else None, C_GREEN if clean else None, None]

            for col, (val, fill) in enumerate(zip(row_data, fills), 1):
                cell = ws.cell(row=row, column=col, value=spreadsheet_value(val))
                cell.alignment = _center()
                cell.border = THIN_BORDER
                if fill:
                    cell.fill = _fill(fill)
                    cell.font = Font(bold=True, color=C_WHITE)
                elif col == 1:
                    cell.font = _bold_font()
                    cell.fill = _fill(C_LIGHT_GRAY)
            row += 1

        # All IOCs table
        row += 2
        ws.cell(row=row, column=1, value="All Investigated IOCs").font = _bold_font(12)
        row += 1

        all_headers = ["IOC Value", "Type", "Verdict", "Country", "Key Finding", "Confidence", "Reason"]
        for col, h in enumerate(all_headers, 1):
            cell = ws.cell(row=row, column=col, value=h)
            cell.font = _bold_font(10, C_WHITE)
            cell.fill = _fill(C_HEADER_BG)
            cell.alignment = _center()
            cell.border = THIN_BORDER

        row += 1
        for r in results:
            key_finding = _key_finding(r)
            row_vals = [r.ioc.value, r.ioc.ioc_type.value, r.verdict, r.country or "—", key_finding,
                        r.confidence_score, " ".join(r.explanation) or "—"]
            for col, val in enumerate(row_vals, 1):
                cell = ws.cell(row=row, column=col, value=spreadsheet_value(val))
                cell.alignment = _left()
                cell.border = THIN_BORDER
                if col == 3:
                    color = VERDICT_COLORS.get(r.verdict, "FF808080")
                    cell.fill = _fill(color)
                    cell.font = Font(bold=True, color=C_WHITE)
            row += 1

    # ── IP Sheet ─────────────────────────────────────────────────────────────

    def _build_ip_sheet(self, wb: Workbook, results: List[EnrichmentResult]):
        ws = wb.create_sheet("🌐 IP Addresses")
        ws.sheet_view.showGridLines = False

        headers = [
            "IP Address", "Verdict", "Abuse Score", "Country", "ISP/Org",
            "Usage Type", "Total Reports", "Last Reported",
            "Open Ports", "Shodan Vulns", "Hostnames",
            "VT Malicious", "OTX Pulses", "ASN", "Errors",
            "VT Last Scan", "Shodan Last Scan", "OTX Last Pulse", "Outdated Evidence",
            "VT Engines", "VirusTotal Only",
        ]
        col_widths = [18, 12, 14, 12, 24, 18, 15, 20, 22, 22, 28, 14, 12, 16, 30, 22, 22, 22, 40, 40, 40]
        self._write_header_row(ws, headers, col_widths)

        for row_idx, r in enumerate(results, 2):
            s = r.sources
            row_vals = [
                r.ioc.value,
                r.verdict,
                _or_dash(r.abuseipdb_value("abuse_score")),
                r.country or "—",
                r.organization or r.isp or "—",
                r.usage_type or "—",
                _or_dash(r.abuseipdb_value("total_reports")),
                r.last_reported or "—",
                ", ".join(str(p) for p in r.open_ports) or "—",
                ", ".join(r.shodan_vulns) or "—",
                ", ".join(r.hostnames[:5]) or "—",
                s.get("virustotal", {}).get("malicious", "—"),
                s.get("otx", {}).get("pulse_count", "—"),
                r.asn or "—",
                "; ".join(f"{k}: {v}" for k, v in r.errors.items()) or "—",
                *_evidence_cells(r, "virustotal", "shodan", "otx"),
            ]
            self._write_data_row(ws, row_idx, row_vals, verdict=r.verdict, verdict_col=2)

    # ── Domain/URL Sheet ──────────────────────────────────────────────────────

    def _build_domain_sheet(self, wb: Workbook, results: List[EnrichmentResult]):
        ws = wb.create_sheet("🔗 Domains & URLs")
        ws.sheet_view.showGridLines = False

        headers = [
            "Domain / URL", "Type", "Verdict", "VT Malicious",
            "VT Suspicious", "VT Harmless", "Categories",
            "URLScan Verdict", "Tags", "Country", "Errors",
            "VT Last Scan", "URLScan Last Scan", "OTX Last Pulse", "Outdated Evidence",
            "VT Engines", "VirusTotal Only",
        ]
        col_widths = [40, 10, 12, 14, 14, 12, 28, 16, 22, 12, 30, 22, 22, 22, 40, 40, 40]
        self._write_header_row(ws, headers, col_widths)

        for row_idx, r in enumerate(results, 2):
            row_vals = [
                r.ioc.value,
                r.ioc.ioc_type.value,
                r.verdict,
                _vt_count(r, "malicious"),
                _vt_count(r, "suspicious"),
                _vt_count(r, "harmless"),
                ", ".join(r.categories) or "—",
                r.urlscan_verdict or "—",
                ", ".join(r.tags[:5]) or "—",
                r.country or "—",
                "; ".join(f"{k}: {v}" for k, v in r.errors.items()) or "—",
                *_evidence_cells(r, "virustotal", "urlscan", "otx"),
            ]
            self._write_data_row(ws, row_idx, row_vals, verdict=r.verdict, verdict_col=3)

    # ── Hash Sheet ────────────────────────────────────────────────────────────

    def _build_hash_sheet(self, wb: Workbook, results: List[EnrichmentResult]):
        ws = wb.create_sheet("🔑 File Hashes")
        ws.sheet_view.showGridLines = False

        headers = [
            "Hash", "Verdict", "File Name", "File Type",
            "File Size (bytes)", "Detections", "Total Scanners",
            "Detection Rate", "Tags", "OTX Pulses", "Errors",
            "VT Last Scan", "OTX Last Pulse", "Outdated Evidence",
            "VT Engines", "VirusTotal Only",
        ]
        col_widths = [68, 12, 28, 18, 18, 14, 16, 16, 30, 12, 30, 22, 22, 40, 40, 40]
        self._write_header_row(ws, headers, col_widths)

        for row_idx, r in enumerate(results, 2):
            det_rate = (
                f"{r.positives}/{r.total_scanners} "
                f"({r.positives*100//r.total_scanners}%)"
                if r.total_scanners else "—"
            )
            row_vals = [
                r.ioc.value,
                r.verdict,
                r.file_name or "—",
                r.file_type or "—",
                r.file_size or "—",
                r.positives if r.total_scanners else "—",
                r.total_scanners or "—",
                det_rate,
                ", ".join(r.tags[:5]) or "—",
                r.sources.get("otx", {}).get("pulse_count", "—"),
                "; ".join(f"{k}: {v}" for k, v in r.errors.items()) or "—",
                *_evidence_cells(r, "virustotal", "otx"),
            ]
            self._write_data_row(ws, row_idx, row_vals, verdict=r.verdict, verdict_col=2)

    # ── CVE Sheet ─────────────────────────────────────────────────────────────

    def _build_cve_sheet(self, wb: Workbook, results: List[EnrichmentResult]):
        ws = wb.create_sheet("⚠️ CVEs")
        ws.sheet_view.showGridLines = False

        headers = [
            "CVE ID", "Severity", "CVSS Score", "CVSS Version",
            "Published Date", "Description",
            "Affected Products (sample)", "References (sample)",
            "CVSS Source", "CISA KEV", "KEV Due Date", "Ransomware Use", "EPSS", "EPSS Percentile", "Errors",
        ]
        col_widths = [18, 12, 13, 14, 16, 60, 40, 60, 18, 14, 14, 16, 12, 16, 40]
        self._write_header_row(ws, headers, col_widths)

        for row_idx, r in enumerate(results, 2):
            row_vals = [
                r.ioc.value,
                r.severity or "Unknown",
                _or_dash(r.cvss_score),
                r.cvss_version or "—",
                r.published_date or "—",
                r.cve_description or "—",
                "; ".join(r.affected_products[:5]) or "—",
                "\n".join(r.references[:3]) or "—",
                r.cvss_source or "—",
                "Yes" if r.cisa_kev else "No" if "cisa_kev" in r.sources else "Not checked",
                r.cisa_kev_due_date or "—",
                ("Known" if r.cisa_kev_ransomware_use else "Not known") if r.cisa_kev else "—",
                _or_dash(r.epss_score),
                _or_dash(r.epss_percentile),
                "; ".join(f"{k}: {v}" for k, v in r.errors.items()) or "—",
            ]
            self._write_data_row(ws, row_idx, row_vals, verdict=r.verdict, verdict_col=2)
            ws.row_dimensions[row_idx].height = 60

    # ── Decision Sheet ────────────────────────────────────────────────────────

    def _build_decision_sheet(self, wb: Workbook, cards: list[dict]):
        ws = wb.create_sheet("🧭 Decisions")
        ws.sheet_view.showGridLines = False
        self._write_header_row(ws, [
            "CVE ID", "Decision", "Priority", "Next steps", "Exposure", "Assets", "Reasons",
        ], [18, 16, 12, 80, 14, 50, 110])
        for row_idx, card in enumerate(cards, 2):
            row_vals = [
                card["cve_id"], card["decision"], card["priority"],
                "\n".join(f"{number}. {step}" for number, step in enumerate(card["next_steps"], 1)) or "—",
                card["exposure"],
                card_assets_text(card) or "—", "\n".join(card["reasons"]),
            ]
            self._write_data_row(ws, row_idx, row_vals, verdict=card["decision"], verdict_col=2)
            ws.row_dimensions[row_idx].height = 15 * (max(len(card["reasons"]), 2 * len(card["next_steps"])) + 1)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _write_header_row(self, ws, headers: list, col_widths: list):
        for col, (h, w) in enumerate(zip(headers, col_widths), 1):
            cell = ws.cell(row=1, column=col, value=h)
            cell.font = _bold_font(10, C_WHITE)
            cell.fill = _fill(C_HEADER_BG)
            cell.alignment = _center()
            cell.border = THIN_BORDER
            ws.column_dimensions[get_column_letter(col)].width = w
        ws.row_dimensions[1].height = 28
        ws.freeze_panes = "A2"

    def _write_data_row(self, ws, row_idx: int, values: list, verdict: str, verdict_col: int):
        alt = row_idx % 2 == 0
        for col, val in enumerate(values, 1):
            cell = ws.cell(row=row_idx, column=col, value=spreadsheet_value(val))
            cell.border = THIN_BORDER
            cell.alignment = _left()
            if col == verdict_col:
                color = VERDICT_COLORS.get(verdict, "FF808080")
                cell.fill = _fill(color)
                cell.font = Font(bold=True, color=C_WHITE)
                cell.alignment = _center()
            elif alt:
                cell.fill = _fill(C_LIGHT_GRAY)
        ws.row_dimensions[row_idx].height = 18


def _or_dash(value: object) -> object:
    return "—" if value is None else value


def _vt_count(r: EnrichmentResult, kind: str) -> int | str:
    return _or_dash(r.virustotal_votes(kind))


def _evidence_cells(r: EnrichmentResult, *sources: str) -> list[str]:
    """Evidence dates of the given sources, then the warnings and the engines behind them."""
    return [r.evidence_dates.get(source, "—") for source in sources] + [
        r.freshness_note() or "—",
        ", ".join(r.flagging_engines()) or "—",
        r.virustotal_only_note() or "—",
    ]


def _more(items: list, shown: int) -> str:
    return f" +{len(items) - shown} more" if len(items) > shown else ""


def _key_finding(r: EnrichmentResult) -> str:
    finding = _main_finding(r)
    if r.outdated_sources():
        finding += " | Outdated evidence"
    return f"{finding} | VirusTotal only" if r.virustotal_only() else finding


def _main_finding(r: EnrichmentResult) -> str:
    if r.ioc.ioc_type == IOCType.IP:
        parts = []
        if r.virustotal_votes("malicious"):
            parts.append(f"VT Malicious: {_vt_count(r, 'malicious')}/{r.total_scanners}")
        if r.abuse_score:
            parts.append(f"Abuse: {r.abuse_score}%")
        if r.open_ports:
            parts.append(f"Ports: {', '.join(str(p) for p in r.open_ports[:4])}{_more(r.open_ports, 4)}")
        if r.shodan_vulns:
            parts.append(f"Vulns: {', '.join(r.shodan_vulns[:2])}{_more(r.shodan_vulns, 2)}")
        return "; ".join(parts) or "No notable findings"
    elif r.ioc.ioc_type in (IOCType.DOMAIN, IOCType.URL):
        return f"VT Malicious: {_vt_count(r, 'malicious')} | URLScan: {r.urlscan_verdict or 'N/A'}"
    elif r.ioc.ioc_type == IOCType.HASH:
        return f"Detections: {r.positives}/{r.total_scanners}" if r.total_scanners else "No scan data"
    elif r.ioc.ioc_type == IOCType.CVE:
        rating = "No CVSS data" if r.cvss_score is None else f"CVSS: {r.cvss_score} ({r.severity})"
        return f"Known to be exploited (CISA KEV) | {rating}" if r.cisa_kev else rating
    return "—"
