"""Terminal and JSON reporters for Phishing Detector."""

import json
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .analyzer import PhishingReport

RISK_STYLES = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "bold green",
}


def render_terminal_report(report: PhishingReport, console: Optional[Console] = None) -> None:
    out = console or Console()
    header = Text()
    header.append("PHISHING DETECTOR — STATIC EML TRIAGE REPORT\n", style="bold cyan")
    header.append(f"EML File   : {report.file_path}\n", style="white")
    header.append(f"Subject    : {report.subject}\n", style="white")
    header.append(f"From       : {report.from_display} <{report.from_address}>\n", style="white")
    if report.reply_to_address:
        header.append(f"Reply-To   : {report.reply_to_address}\n", style="dim")
    header.append("Risk Level : ", style="bold white")
    header.append(f"{report.risk_level} ({report.risk_score}/100)", style=RISK_STYLES.get(report.risk_level, "white"))

    border = "red" if report.risk_level in ("CRITICAL", "HIGH") else "yellow" if report.risk_level == "MEDIUM" else "green"
    out.print(Panel(header, border_style=border, title="[bold]Email Risk Summary[/bold]"))

    table = Table(title="Triggered Phishing Indicators", show_lines=True, header_style="bold magenta")
    table.add_column("Severity", justify="center", width=10)
    table.add_column("Points", justify="right", width=7)
    table.add_column("Indicator", width=28)
    table.add_column("Explanation & Evidence", ratio=2)

    if report.alerts:
        for alert in report.alerts:
            sev = Text(alert.severity, style=RISK_STYLES.get(alert.severity, "white"))
            body = f"[bold]{alert.title}[/bold]\n{alert.explanation}"
            if alert.evidence:
                body += f"\n[dim]Evidence: {alert.evidence}[/dim]"
            table.add_row(sev, f"+{alert.points}", alert.code, body)
    else:
        table.add_row("LOW", "0", "NONE", "No static phishing indicators triggered.")

    out.print(table)
    out.print(f"[dim]{report.disclaimer}[/dim]")


def export_json(report: PhishingReport, output_path: str) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(report.to_dict(), fh, indent=2, ensure_ascii=False)
    return path
