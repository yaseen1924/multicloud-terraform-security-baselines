"""Tests for Markdown, JSON, SARIF output formatters and CLI exit codes."""

import json
from pathlib import Path

from tf_baseline_auditor.cli import main
from tf_baseline_auditor.reporter import format_json, format_markdown, format_sarif
from tf_baseline_auditor.rules import audit_terraform_dir

ROOT = Path(__file__).resolve().parent.parent


def test_sarif_and_json_outputs_are_valid() -> None:
    summary = audit_terraform_dir(ROOT / "examples" / "insecure_fixtures")
    sarif = json.loads(format_sarif(summary))
    raw_json = json.loads(format_json(summary))
    md = format_markdown(summary)

    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(summary.findings)
    assert raw_json["passed"] is False
    assert "| Rule ID |" in md


def test_cli_exit_codes_and_file_output(tmp_path: Path) -> None:
    out_sarif = tmp_path / "results.sarif"
    assert main(["scan", str(ROOT / "terraform"), "--fail-on", "LOW"]) == 0
    assert (
        main(
            [
                "scan",
                str(ROOT / "examples" / "insecure_fixtures"),
                "--format",
                "sarif",
                "--output",
                str(out_sarif),
                "--fail-on",
                "HIGH",
            ]
        )
        == 1
    )
    assert out_sarif.is_file()
    assert main(["scan", str(ROOT / "does-not-exist")]) == 2
