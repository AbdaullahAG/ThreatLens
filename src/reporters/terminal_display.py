"""
Terminal Display — Rich-powered live output for CLI mode.
"""

from __future__ import annotations

from typing import List

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.columns import Columns
from rich import box

from src.models import EVIDENCE_DATE_LABELS, EnrichmentResult, IOCType
from src.utils.dates import age_in_days, age_text

console = Console()

VERDICT_STYLES = {
    "Malicious": "bold red",
    "Suspicious": "bold yellow",
    "Clean":      "bold green",
    "Unknown":    "dim",
    "Critical":   "bold red",
    "High":       "bold orange1",
    "Medium":     "bold yellow",
    "Low":        "bold green",
}


def display_results(results: List[EnrichmentResult]):
    """Print all results to the terminal using Rich tables."""
    if not results:
        console.print("[yellow]No results to display.[/]")
        return

    # Split by type
    ips      = [r for r in results if r.ioc.ioc_type == IOCType.IP]
    domains  = [r for r in results if r.ioc.ioc_type in (IOCType.DOMAIN, IOCType.URL)]
    hashes   = [r for r in results if r.ioc.ioc_type == IOCType.HASH]
    cves     = [r for r in results if r.ioc.ioc_type == IOCType.CVE]

    if ips:
        console.print(_build_table("🌐  IP Address Results", ips, "cyan"))
    if domains:
        console.print(_build_table("🔗  Domain & URL Results", domains, "magenta"))
    if hashes:
        console.print(_build_table("🔑  File Hash Results", hashes, "yellow"))
    if cves:
        console.print(_build_table("⚠️   CVE Results", cves, "red"))
    if any(r.evidence_dates for r in results):
        console.print(_build_evidence_table(results))
    if any(r.flagging_engines() for r in results):
        console.print(_build_engines_table(results))
    _print_evidence_notes(results)

    _print_summary(results)


def _verdict_text(verdict: str) -> Text:
    style = VERDICT_STYLES.get(verdict, "")
    return Text(verdict, style=style)


def _count_text(count: int | None) -> str:
    return "—" if count is None else str(count)


def _some(items: list, limit: int) -> str:
    """The first items, and how many are not shown."""
    listed = ", ".join(str(item) for item in items[:limit])
    return listed + (f", +{len(items) - limit} more" if len(items) > limit else "")


def _virustotal_text(r: EnrichmentResult) -> str | None:
    malicious = r.virustotal_votes("malicious")
    if malicious is None:
        return None
    suspicious = r.virustotal_votes("suspicious") or 0
    text = f"{malicious} malicious" + (f", {suspicious} suspicious" if suspicious else "")
    return f"{text} of {r.total_scanners} engines" if r.total_scanners else "not scanned yet"


def _otx_text(r: EnrichmentResult) -> str | None:
    otx = r.sources.get("otx")
    count = otx.get("pulse_count") if isinstance(otx, dict) else None
    if count is None:
        return None
    known_good = count and otx.get("allow_listed")
    return f"{count} pulse(s)" + (", but OTX lists it as known good" if known_good else "")


def _findings(r: EnrichmentResult) -> list[tuple[str, str | None]]:
    """What each source said, as (label, text). None means it gave no value."""
    score = r.abuseipdb_value("abuse_score")
    if r.ioc.ioc_type == IOCType.IP:
        network = " · ".join(value for value in (r.country, r.organization or r.isp, r.asn) if value)
        return [
            ("AbuseIPDB", None if score is None else f"{score}%, {_count_text(r.total_reports)} report(s)"),
            ("VirusTotal", _virustotal_text(r)),
            ("OTX", _otx_text(r)),
            ("Network", network),
            ("Ports", _some(r.open_ports, 10)),
            ("Vulns", _some(r.shodan_vulns, 3)),
        ]
    if r.ioc.ioc_type == IOCType.HASH:
        size = f"{r.file_size:,} bytes" if r.file_size else None
        return [
            ("VirusTotal", _virustotal_text(r)),
            ("OTX", _otx_text(r)),
            ("File", " · ".join(value for value in (r.file_name, r.file_type, size) if value)),
            ("Tags", _some(r.tags, 5)),
        ]
    if r.ioc.ioc_type == IOCType.CVE:
        kev = r.sources.get("cisa_kev")
        exploited = None
        if r.cisa_kev:
            exploited = "yes" + (f", fix due {r.cisa_kev_due_date}" if r.cisa_kev_due_date else "") + (
                ", used by ransomware" if r.cisa_kev_ransomware_use else ""
            )
        elif isinstance(kev, dict):
            exploited = "not in the CISA KEV catalog"
        cvss = None if r.cvss_score is None else f"{r.cvss_score} ({r.cvss_version or 'CVSS'})"
        epss = None if r.epss_score is None else f"{r.epss_score:.1%} chance in 30 days"
        description = r.cve_description or ""
        return [
            ("Exploited", exploited),
            ("CVSS", cvss),
            ("EPSS", epss),
            ("Published", r.published_date or ""),
            ("Affects", _some(r.affected_products, 3)),
            ("About", description[:160] + ("…" if len(description) > 160 else "")),
        ]
    return [
        ("VirusTotal", _virustotal_text(r)),
        ("OTX", _otx_text(r)),
        ("URLScan", r.urlscan_verdict),
        ("Categories", _some(r.categories, 4)),
        ("Country", r.country or ""),
    ]


_LABEL_SOURCES = {
    "AbuseIPDB": "abuseipdb", "VirusTotal": "virustotal", "OTX": "otx",
    "URLScan": "urlscan", "CVSS": "nvd", "EPSS": "epss",
}


def _no_value_text(r: EnrichmentResult, label: str) -> str:
    """Tell a source that has no record apart from one that did not answer."""
    source = _LABEL_SOURCES.get(label)
    return "no record" if source in r.errors and source not in r.failed_sources else "—"


def _build_table(title: str, results: List[EnrichmentResult], color: str) -> Table:
    """Three columns whose text wraps, so a narrow terminal or a pipe loses nothing."""
    t = Table(title=title, box=box.ROUNDED, show_lines=True, border_style=color,
              header_style="bold white on blue")
    t.add_column("IOC", style=color, overflow="fold", ratio=3)
    t.add_column("Verdict", justify="center", no_wrap=True, min_width=11)
    t.add_column("Findings", overflow="fold", ratio=5)
    for r in results:
        verdict = _verdict_text(r.verdict)
        if r.confidence_score:
            verdict.append(f"\n{r.confidence_score}/100", style="not bold dim")
        if r.cached:
            verdict.append("\n(cached)", style="not bold dim")
        findings = Text()
        for label, text in _findings(r):
            if text != "":  # nothing worth a line; None is shown as unanswered
                findings.append(f"{label}: ", style="bold")
                findings.append(f"{_no_value_text(r, label) if text is None else text}\n")
        for reason in r.explanation[:1]:
            findings.append(reason, style="italic")
        unanswered = r.unanswered_text()
        if unanswered:
            findings.append(f"\n{unanswered}", style="yellow")
        t.add_row(Text(r.ioc.value), verdict, findings)
    return t


def _build_evidence_table(results: List[EnrichmentResult]) -> Table:
    """When each source last looked at, or received a report about, an IOC."""
    dated = [r for r in results if r.evidence_dates]
    sources = [name for name in EVIDENCE_DATE_LABELS if any(name in r.evidence_dates for r in dated)]
    t = Table(
        title="🕒  Evidence Dates (UTC)",
        box=box.ROUNDED,
        show_lines=True,
        border_style="blue",
        header_style="bold white on blue",
    )
    t.add_column("IOC", style="cyan", overflow="fold", max_width=44)
    for name in sources:
        t.add_column(EVIDENCE_DATE_LABELS[name].replace(" last", "\nlast"), justify="center")

    for r in dated:
        outdated = r.outdated_sources()
        cells = []
        for name in sources:
            days = age_in_days(r.evidence_dates.get(name))
            if days is None:
                cells.append(Text("—", style="dim"))
                continue
            text = f"{r.evidence_dates[name][:10]}\n{age_text(days)}"
            cells.append(Text(f"{text} ⚠", style="bold yellow") if name in outdated else Text(text))
        t.add_row(Text(r.ioc.value[:60] + ("…" if len(r.ioc.value) > 60 else "")), *cells)
    return t


def _build_engines_table(results: List[EnrichmentResult], limit: int = 10) -> Table:
    """Which VirusTotal engines flagged each IOC, so they can be checked."""
    t = Table(
        title="🛡  Flagged on VirusTotal by",
        box=box.ROUNDED,
        show_lines=True,
        border_style="blue",
        header_style="bold white on blue",
    )
    t.add_column("IOC", style="cyan", overflow="fold", max_width=44)
    t.add_column("Flagged", justify="right", no_wrap=True)
    t.add_column("Engines", overflow="fold")
    for r in results:
        engines = r.flagging_engines()
        if engines:
            more = f", +{len(engines) - limit} more (see the reports)" if len(engines) > limit else ""
            if r.unnamed_engines():
                more += f", +{r.unnamed_engines()} not named"
            votes = (r.virustotal_votes("malicious") or 0) + (r.virustotal_votes("suspicious") or 0)
            t.add_row(
                Text(r.ioc.value[:60] + ("…" if len(r.ioc.value) > 60 else "")),
                f"{max(votes, len(engines))}/{r.total_scanners}",
                Text(", ".join(engines[:limit]) + more),
            )
    return t


def _print_evidence_notes(results: List[EnrichmentResult], limit: int = 10) -> None:
    notes = [(r.ioc.value, " ".join(found)) for r in results if (found := r.evidence_notes())]
    for value, note in notes[:limit]:
        console.print(Text(f"⚠ {value[:60]}{'…' if len(value) > 60 else ''}: {note}", style="yellow"))
    if len(notes) > limit:
        console.print(f"[yellow]⚠ {len(notes) - limit} more IOC(s) have evidence warnings; see the JSON or Excel report.[/]")


def _print_summary(results: List[EnrichmentResult]):
    groups = [r.summary_group() for r in results]
    panels = [
        Panel(f"[{style}]{count}[/]", title=title, border_style=color)
        for title, count, style, color in (
            ("Total IOCs", len(results), "bold", "blue"),
            ("Malicious / Critical", groups.count("malicious"), "bold red", "red"),
            ("Suspicious / High-Medium", groups.count("suspicious"), "bold yellow", "yellow"),
            ("Clean / Low", groups.count("clean"), "bold green", "green"),
            ("Unknown", groups.count("unknown"), "dim", "grey50"),
        )
    ]
    console.print()
    console.print(Columns(panels))
    console.print()
