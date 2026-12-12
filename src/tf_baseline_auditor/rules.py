"""CIS-aligned AWS & GCP Terraform security baseline rules."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

from tf_baseline_auditor.hcl_parser import ParsedTerraform, ResourceBlock, parse_terraform_dir

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

_SECRET_LITERAL_RE = re.compile(
    r'(?im)^\s*(?:[a-z0-9_]*(?:secret_key|access_key|password|db_password|api_token)'
    r'[a-z0-9_]*)\s*=\s*"([^"${}]{4,})"'
)
_ADMIN_PORTS = {22, 3389}


@dataclass
class Finding:
    """Single Terraform compliance finding."""

    rule_id: str
    cloud: str
    severity: str
    resource: str
    file_path: str
    line: int
    message: str
    remediation: str


@dataclass
class AuditSummary:
    """Aggregated audit report across scanned Terraform files."""

    target: str
    files_scanned: int
    resources_scanned: int
    findings: list[Finding]

    @property
    def passed(self) -> bool:
        return not any(f.severity in {"CRITICAL", "HIGH"} for f in self.findings)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "resources_scanned": self.resources_scanned,
            "finding_count": len(self.findings),
            "passed": self.passed,
            "findings": [asdict(f) for f in self.findings],
        }


def _res_label(res: ResourceBlock) -> str:
    return f"{res.resource_type}.{res.resource_name}"


def _extract_ingress_blocks(body: str) -> list[str]:
    """Return raw inner text of ingress { ... } blocks."""
    blocks: list[str] = []
    for m in re.finditer(r"\bingress\s*\{", body):
        depth = 0
        start = m.end()
        for i in range(m.end() - 1, len(body)):
            if body[i] == "{":
                depth += 1
            elif body[i] == "}":
                depth -= 1
                if depth == 0:
                    blocks.append(body[start:i])
                    break
    return blocks


def audit_parsed_terraform(parsed: ParsedTerraform, target: str) -> AuditSummary:
    """Evaluate parsed AWS & GCP Terraform configurations against 12 baseline rules."""
    findings: list[Finding] = []

    by_type: dict[str, list[ResourceBlock]] = {}
    for res in parsed.resources:
        by_type.setdefault(res.resource_type, []).append(res)

    # TF-SEC-001: Hardcoded secrets across .tf files
    for file_path, content in parsed.files.items():
        for match in _SECRET_LITERAL_RE.finditer(content):
            line = content[: match.start()].count("\n") + 1
            findings.append(
                Finding(
                    rule_id="TF-SEC-001",
                    cloud="cross-cloud",
                    severity="CRITICAL",
                    resource="file_attribute",
                    file_path=file_path,
                    line=line,
                    message="Hardcoded secret or credential literal detected in Terraform file.",
                    remediation="Use sensitive variables, KMS, or Secrets Manager / Key Vault.",
                )
            )

    # AWS S3 checks: TF-AWS-001, TF-AWS-002, TF-AWS-003
    s3_buckets = by_type.get("aws_s3_bucket", [])
    pab_buckets = {
        r.attributes.get("bucket", "")
        for r in by_type.get("aws_s3_bucket_public_access_block", [])
    }
    ver_buckets = {
        r.attributes.get("bucket", "")
        for r in by_type.get("aws_s3_bucket_versioning", [])
    }
    sse_buckets = {
        r.attributes.get("bucket", "")
        for r in by_type.get("aws_s3_bucket_server_side_encryption_configuration", [])
    }

    for bucket in s3_buckets:
        ref_prefix = f"aws_s3_bucket.{bucket.resource_name}."
        if not any(ref_prefix in b for b in pab_buckets):
            findings.append(
                Finding(
                    rule_id="TF-AWS-001",
                    cloud="aws",
                    severity="HIGH",
                    resource=_res_label(bucket),
                    file_path=bucket.file_path,
                    line=bucket.line_number,
                    message="S3 bucket lacks aws_s3_bucket_public_access_block configuration.",
                    remediation="Attach aws_s3_bucket_public_access_block with all 4 flags = true.",
                )
            )
        if not any(ref_prefix in b for b in sse_buckets):
            findings.append(
                Finding(
                    rule_id="TF-AWS-002",
                    cloud="aws",
                    severity="HIGH",
                    resource=_res_label(bucket),
                    file_path=bucket.file_path,
                    line=bucket.line_number,
                    message="S3 bucket lacks server-side encryption configuration.",
                    remediation="Configure aws_s3_bucket_server_side_encryption_configuration.",
                )
            )
        if not any(ref_prefix in b for b in ver_buckets):
            findings.append(
                Finding(
                    rule_id="TF-AWS-003",
                    cloud="aws",
                    severity="MEDIUM",
                    resource=_res_label(bucket),
                    file_path=bucket.file_path,
                    line=bucket.line_number,
                    message="S3 bucket lacks object versioning.",
                    remediation="Enable aws_s3_bucket_versioning with status = 'Enabled'.",
                )
            )

    # TF-AWS-004: Security group unrestricted SSH/RDP ingress
    for sg in by_type.get("aws_security_group", []):
        for ingress in _extract_ingress_blocks(sg.body):
            if "0.0.0.0/0" in ingress or "::/0" in ingress:
                fp_match = re.search(r"from_port\s*=\s*(\d+)", ingress)
                tp_match = re.search(r"to_port\s*=\s*(\d+)", ingress)
                from_p = int(fp_match.group(1)) if fp_match else 0
                to_p = int(tp_match.group(1)) if tp_match else 65535
                if any(from_p <= port <= to_p for port in _ADMIN_PORTS):
                    findings.append(
                        Finding(
                            rule_id="TF-AWS-004",
                            cloud="aws",
                            severity="CRITICAL",
                            resource=_res_label(sg),
                            file_path=sg.file_path,
                            line=sg.line_number,
                            message=(
                                "Security group allows unrestricted 0.0.0.0/0 SSH/RDP ingress."
                            ),
                            remediation=(
                                "Restrict admin ingress CIDR or use AWS SSM Session Manager."
                            ),
                        )
                    )

    # TF-AWS-005: IAM wildcard Action:* on Resource:*
    for iam_res_type in ("aws_iam_policy", "aws_iam_role_policy"):
        for pol in by_type.get(iam_res_type, []):
            compact = " ".join(pol.body.split())
            if ('"*"' in compact or '"*:*"' in compact) and '"Allow"' in compact:
                if re.search(r'Action\s*[=:]\s*\[?\s*"\*(?::\*)?"', compact) and re.search(
                    r'Resource\s*[=:]\s*\[?\s*"\*"', compact
                ):
                    findings.append(
                        Finding(
                            rule_id="TF-AWS-005",
                            cloud="aws",
                            severity="CRITICAL",
                            resource=_res_label(pol),
                            file_path=pol.file_path,
                            line=pol.line_number,
                            message="IAM policy grants wildcard Action '*' on Resource '*'.",
                            remediation="Scope IAM actions and ARNs to least-privilege resources.",
                        )
                    )

    # TF-AWS-006: VPC Flow Logs check
    flow_vpcs = {r.attributes.get("vpc_id", "") for r in by_type.get("aws_flow_log", [])}
    for vpc in by_type.get("aws_vpc", []):
        if not any(f"aws_vpc.{vpc.resource_name}." in v for v in flow_vpcs):
            findings.append(
                Finding(
                    rule_id="TF-AWS-006",
                    cloud="aws",
                    severity="MEDIUM",
                    resource=_res_label(vpc),
                    file_path=vpc.file_path,
                    line=vpc.line_number,
                    message="AWS VPC does not have an associated aws_flow_log resource.",
                    remediation="Attach aws_flow_log capturing ALL traffic to CloudWatch or S3.",
                )
            )

    # TF-AWS-007: KMS key rotation enabled
    for kms in by_type.get("aws_kms_key", []):
        if kms.attributes.get("enable_key_rotation", "").lower() != "true":
            findings.append(
                Finding(
                    rule_id="TF-AWS-007",
                    cloud="aws",
                    severity="MEDIUM",
                    resource=_res_label(kms),
                    file_path=kms.file_path,
                    line=kms.line_number,
                    message="AWS KMS key does not have automatic annual rotation enabled.",
                    remediation="Set enable_key_rotation = true on aws_kms_key.",
                )
            )

    # TF-GCP-001 & TF-GCP-002: GCS uniform access + public access prevention
    for gcs in by_type.get("google_storage_bucket", []):
        if gcs.attributes.get("uniform_bucket_level_access", "").lower() != "true":
            findings.append(
                Finding(
                    rule_id="TF-GCP-001",
                    cloud="gcp",
                    severity="HIGH",
                    resource=_res_label(gcs),
                    file_path=gcs.file_path,
                    line=gcs.line_number,
                    message="GCS bucket does not enforce uniform_bucket_level_access = true.",
                    remediation="Set uniform_bucket_level_access = true.",
                )
            )
        if gcs.attributes.get("public_access_prevention", "").strip('"') != "enforced":
            findings.append(
                Finding(
                    rule_id="TF-GCP-002",
                    cloud="gcp",
                    severity="HIGH",
                    resource=_res_label(gcs),
                    file_path=gcs.file_path,
                    line=gcs.line_number,
                    message="GCS bucket does not set public_access_prevention = 'enforced'.",
                    remediation="Set public_access_prevention = \"enforced\".",
                )
            )

    # TF-GCP-003: Subnetwork Private Google Access & Flow Logs
    for sub in by_type.get("google_compute_subnetwork", []):
        if sub.attributes.get("private_ip_google_access", "").lower() != "true":
            findings.append(
                Finding(
                    rule_id="TF-GCP-003",
                    cloud="gcp",
                    severity="MEDIUM",
                    resource=_res_label(sub),
                    file_path=sub.file_path,
                    line=sub.line_number,
                    message="GCP subnetwork does not enable private_ip_google_access = true.",
                    remediation="Enable private_ip_google_access = true for private workloads.",
                )
            )

    # TF-GCP-004: GCP Firewall open SSH/RDP ingress
    for fw in by_type.get("google_compute_firewall", []):
        if "allow" in fw.body and "0.0.0.0/0" in fw.body:
            if any(p in fw.body for p in ('"22"', '"3389"', "all")):
                findings.append(
                    Finding(
                        rule_id="TF-GCP-004",
                        cloud="gcp",
                        severity="CRITICAL",
                        resource=_res_label(fw),
                        file_path=fw.file_path,
                        line=fw.line_number,
                        message="GCP firewall allows 0.0.0.0/0 ingress on admin or all ports.",
                        remediation="Use IAP tunneling (35.235.240.0/20) and tight source_ranges.",
                    )
                )

    # TF-GOV-001: Governance tags/labels on top-level storage/network resources
    for tagged in s3_buckets + by_type.get("aws_vpc", []):
        if "tags" not in tagged.body:
            findings.append(
                Finding(
                    rule_id="TF-GOV-001",
                    cloud="aws",
                    severity="LOW",
                    resource=_res_label(tagged),
                    file_path=tagged.file_path,
                    line=tagged.line_number,
                    message="Resource is missing mandatory FinOps/governance tags block.",
                    remediation="Pass Environment, Owner, and CostCenter via var.tags.",
                )
            )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule_id, f.file_path))
    return AuditSummary(
        target=target,
        files_scanned=len(parsed.files),
        resources_scanned=len(parsed.resources),
        findings=findings,
    )


def audit_terraform_dir(target_path: Path) -> AuditSummary:
    """Parse and audit all `.tf` files under `target_path`."""
    parsed = parse_terraform_dir(target_path)
    return audit_parsed_terraform(parsed, target=str(target_path))
