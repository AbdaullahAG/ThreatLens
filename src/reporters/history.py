"""Terminal presentation helpers for the local investigation history."""

from __future__ import annotations

from typing import Any

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

console = Console()


def display_history(rows: list[dict[str, Any]], *, title: str = "Local Investigation History") -> None:
    """Render bounded investigation observations without interpreting values as markup."""
    if not rows:
        console.print("[yellow]No matching local investigation history was found.[/]")
        return

    # Titles hold user input, and IDs are needed whole for --history-delete,
    # so nothing here is markup and nothing is cut in a narrow terminal.
    table = Table(title=Text(title), box=box.ROUNDED, show_lines=True)
    table.add_column("Observed (UTC)", style="dim", overflow="fold", min_width=10)
    table.add_column("IOC", overflow="fold", ratio=3)
    table.add_column("Verdict", overflow="fold", min_width=10)
    table.add_column("Evidence", overflow="fold", ratio=4)
    for row in rows:
        verdict = Text(str(row.get("verdict", "Unknown")))
        verdict.append(f"\n{row.get('confidence_score', 0)}/100", style="dim")
        sources = ", ".join(str(item) for item in row.get("sources", [])) or "—"
        table.add_row(
            Text(str(row.get("created_at", ""))[:19].replace("T", " ")),
            Text(f"{row.get('ioc_value', '')}\n({row.get('ioc_type', '')})"),
            verdict,
            Text.assemble(
                "Sources: ", sources, "\nVT last scan: ", _virustotal_date(row),
                ("\nID: " + str(row.get("investigation_id", "")), "dim"),
            ),
        )
    console.print(table)


def _virustotal_date(row: dict[str, Any]) -> str:
    """Date of the VirusTotal scan behind an observation, if it was recorded."""
    result = row.get("result")
    dates = result.get("evidence_dates") if isinstance(result, dict) else None
    return str(dates.get("virustotal") or "—")[:10] if isinstance(dates, dict) else "—"


def display_related_iocs(rows: list[dict[str, Any]], *, title: str = "Co-occurring IOCs") -> None:
    """Show indicators previously stored in the same investigation, without implying causality."""
    if not rows:
        console.print("[dim]No co-occurring IOCs were found in saved investigations.[/]")
        return

    table = Table(title=Text(title), box=box.SIMPLE)
    table.add_column("IOC", overflow="fold")
    table.add_column("Type")
    table.add_column("Shared investigations", justify="right")
    table.add_column("Last seen (UTC)")
    for row in rows:
        table.add_row(
            Text(str(row.get("ioc_value", ""))),
            Text(str(row.get("ioc_type", ""))),
            str(row.get("shared_investigations", 0)),
            Text(str(row.get("last_seen", ""))[:19].replace("T", " ")),
        )
    console.print(table)
