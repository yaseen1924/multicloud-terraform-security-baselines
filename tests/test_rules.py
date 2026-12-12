"""Compliance rule tests for AWS and GCP Terraform baseline modules."""

from pathlib import Path

from tf_baseline_auditor.hcl_parser import ParsedTerraform, parse_terraform_text
from tf_baseline_auditor.rules import audit_parsed_terraform, audit_terraform_dir

ROOT = Path(__file__).resolve().parent.parent


def test_hardened_terraform_baselines_pass_with_zero_findings() -> None:
    summary = audit_terraform_dir(ROOT / "terraform")
    assert summary.passed is True
    assert summary.findings == []


def test_insecure_fixture_triggers_expected_rules() -> None:
    summary = audit_terraform_dir(ROOT / "examples" / "insecure_fixtures")
    rule_ids = {f.rule_id for f in summary.findings}

    assert summary.passed is False
    assert {
        "TF-AWS-001",
        "TF-AWS-002",
        "TF-AWS-003",
        "TF-AWS-004",
        "TF-AWS-005",
        "TF-AWS-007",
        "TF-GCP-001",
        "TF-GCP-002",
        "TF-GCP-004",
        "TF-GOV-001",
    }.issubset(rule_ids)


def test_detects_hardcoded_secret_and_missing_vpc_flow_logs() -> None:
    hcl = '''
    resource "aws_vpc" "no_logs" {
      cidr_block = "10.0.0.0/16"
      db_password = "demo-insecure-string"
    }
    resource "google_compute_subnetwork" "no_pga" {
      name                     = "sub"
      ip_cidr_range            = "10.1.0.0/24"
      private_ip_google_access = false
    }
    '''
    parsed = ParsedTerraform(
        resources=parse_terraform_text(hcl, "test.tf"),
        files={"test.tf": hcl},
    )
    summary = audit_parsed_terraform(parsed, "inline")
    rule_ids = {f.rule_id for f in summary.findings}
    assert "TF-SEC-001" in rule_ids
    assert "TF-AWS-006" in rule_ids
    assert "TF-GCP-003" in rule_ids
