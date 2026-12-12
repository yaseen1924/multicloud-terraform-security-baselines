"""Unit tests for the HCL parser."""

from pathlib import Path

import pytest

from tf_baseline_auditor.hcl_parser import parse_terraform_dir, parse_terraform_text

ROOT = Path(__file__).resolve().parent.parent


def test_parse_terraform_text_handles_comments_and_nested_blocks() -> None:
    hcl = '''
    # resource "aws_s3_bucket" "commented_out" {}
    resource "aws_s3_bucket" "audit_bucket" {
      bucket = "example-bucket"
      tags = {
        Environment = "prod"
      }
    }
    '''
    blocks = parse_terraform_text(hcl)
    assert len(blocks) == 1
    assert blocks[0].resource_type == "aws_s3_bucket"
    assert blocks[0].resource_name == "audit_bucket"
    assert blocks[0].attributes["bucket"] == '"example-bucket"'


def test_parse_terraform_dir_reads_baseline_modules() -> None:
    parsed = parse_terraform_dir(ROOT / "terraform")
    assert len(parsed.files) >= 10
    types = {r.resource_type for r in parsed.resources}
    assert "aws_vpc" in types
    assert "aws_s3_bucket" in types
    assert "google_compute_network" in types
    assert "google_storage_bucket" in types


def test_parse_missing_path_raises() -> None:
    with pytest.raises(FileNotFoundError):
        parse_terraform_dir(ROOT / "nonexistent-dir")
