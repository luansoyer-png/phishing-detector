"""CLI entry point for Phishing Detector."""

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from rich.console import Console

from .analyzer import analyze_eml_file
from .reporters import export_json, render_terminal_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishing-detector",
        description="Static EML email analyzer for phishing triage (never opens attachments or visits URLs).",
    )
    parser.add_argument("eml_file", help="Path to the .eml email file to analyze.")
    parser.add_argument("--json-out", help="Optional path to export full JSON report.")
    parser.add_argument("--html-out", help="Optional path to export terminal snapshot as HTML.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = analyze_eml_file(args.eml_file)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    console = Console(record=bool(args.html_out), width=120)
    render_terminal_report(report, console=console)

    if args.json_out:
        out_json = export_json(report, args.json_out)
        console.print(f"[green]JSON report saved to:[/green] {out_json}")

    if args.html_out:
        html_path = Path(args.html_out)
        html_path.parent.mkdir(parents=True, exist_ok=True)
        console.save_html(str(html_path), inline_styles=True)
        console.print(f"[green]HTML snapshot saved to:[/green] {html_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
