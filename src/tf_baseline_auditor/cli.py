"""CLI for Multi-Cloud Terraform Security Baseline Auditor."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from tf_baseline_auditor.reporter import format_json, format_markdown, format_sarif
from tf_baseline_auditor.rules import SEVERITY_ORDER, audit_terraform_dir


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI parser."""
    parser = argparse.ArgumentParser(
        prog="tf-baseline-auditor",
        description="Audit AWS & GCP Terraform modules against CIS security baselines.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a Terraform file or directory.")
    scan.add_argument("path", help="Target .tf file or directory.")
    scan.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown")
    scan.add_argument("--output", help="Optional output file path.")
    scan.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
        default="HIGH",
        help="Minimum finding severity that causes a non-zero exit code.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run CLI and return exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    target = Path(args.path)

    if not target.exists():
        print(f"Error: target does not exist: {target}", file=sys.stderr)
        return 2

    summary = audit_terraform_dir(target)
    if args.format == "json":
        rendered = format_json(summary)
    elif args.format == "sarif":
        rendered = format_sarif(summary)
    else:
        rendered = format_markdown(summary)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        print(f"Wrote {args.format} report to {args.output}")
    else:
        print(rendered)

    if args.fail_on != "NONE":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f.severity, 9) <= threshold for f in summary.findings):
            return 1
    return 0
