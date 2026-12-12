"""Output formatters (Markdown, JSON, SARIF 2.1.0) for Terraform security findings."""

from __future__ import annotations

import json

from tf_baseline_auditor.rules import AuditSummary

_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def format_json(summary: AuditSummary) -> str:
    """Serialize `AuditSummary` to indented JSON."""
    return json.dumps(summary.to_dict(), indent=2)


def format_markdown(summary: AuditSummary) -> str:
    """Render `AuditSummary` as a Markdown compliance report."""
    status = "PASS" if summary.passed else "FAIL"
    lines = [
        f"# Multi-Cloud Terraform Security Audit: `{summary.target}`",
        "",
        f"- **Compliance Status:** {status}",
        f"- **Files Scanned:** {summary.files_scanned}",
        f"- **Resources Evaluated:** {summary.resources_scanned}",
        f"- **Findings:** {len(summary.findings)}",
        "",
    ]
    if not summary.findings:
        lines.append("All CIS-aligned AWS & GCP Terraform baseline controls passed.")
        return "\n".join(lines)

    lines.extend([
        "| Rule ID | Cloud | Severity | Resource | Finding | Remediation |",
        "|---|---|---|---|---|---|",
    ])
    for f in summary.findings:
        lines.append(
            f"| `{f.rule_id}` | {f.cloud} | {f.severity} | `{f.resource}` | "
            f"{f.message} | {f.remediation} |"
        )
    return "\n".join(lines)


def format_sarif(summary: AuditSummary) -> str:
    """Generate a SARIF 2.1.0 report compatible with GitHub Code Scanning."""
    rules_map: dict[str, dict] = {}
    results: list[dict] = []

    for f in summary.findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.message},
                "help": {"text": f.remediation},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(f.severity, "warning")},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "tf-baseline-auditor",
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
