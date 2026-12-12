# Multi-Cloud Terraform Security Baselines

[![CI Validation](https://github.com/yaseen1924/multicloud-terraform-security-baselines/actions/workflows/ci.yml/badge.svg)](https://github.com/yaseen1924/multicloud-terraform-security-baselines/actions/workflows/ci.yml)
[![Terraform](https://img.shields.io/badge/Terraform-1.5%2B-7B42BC?logo=terraform&logoColor=white)](https://www.terraform.io/)
[![AWS](https://img.shields.io/badge/AWS-VPC_S3_KMS-232F3E?logo=amazonwebservices&logoColor=white)](https://aws.amazon.com/)
[![GCP](https://img.shields.io/badge/GCP-Network_GCS-4285F4?logo=googlecloud&logoColor=white)](https://cloud.google.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## 1. Professional Project Overview

**Multi-Cloud Terraform Security Baselines** pairs CIS-aligned, reusable Terraform infrastructure modules for **AWS** and **Google Cloud Platform (GCP)** with a zero-dependency Python static security auditor (`tf-baseline-auditor`) that scans `.tf` files for IAM, encryption, network exposure, and FinOps tagging violations and emits Markdown, JSON, or SARIF 2.1.0 reports.

## 2. Project Objectives

- Establish secure-by-default AWS and GCP network and object storage Terraform modules ready for enterprise landing zones.
- Enforce encryption at rest, TLS transport, private subnet isolation, VPC flow logging, and least-privilege network ingress.
- Provide an automated static IaC policy scanner capable of blocking non-compliant pull requests and exporting SARIF results for GitHub Code Scanning.

## 3. Key Features

- **AWS Hardened Modules**:
  - `secure-vpc`: Multi-AZ public/private subnets (`map_public_ip_on_launch = false`), restricted default SG, HTTPS-only app SG, NAT gateway, and CloudWatch VPC Flow Logs.
  - `secure-storage`: S3 bucket with customer-managed KMS key rotation, all 4 Public Access Block flags enabled, object versioning, and TLS-only bucket policy.
- **GCP Hardened Modules**:
  - `secure-network`: Custom-mode VPC, private subnet with Private Google Access and flow logs, Cloud Router + Cloud NAT, default deny-all ingress firewall rule, and scoped internal HTTPS rule.
  - `secure-storage`: GCS bucket enforcing `uniform_bucket_level_access = true`, `public_access_prevention = "enforced"`, versioning, and mandatory labels.
- **12-Rule Python Baseline Auditor**: Evaluates AWS, GCP, and cross-cloud secret/tagging controls (`TF-SEC-001`, `TF-AWS-001..007`, `TF-GCP-001..004`, `TF-GOV-001`) with Markdown, JSON, and SARIF 2.1.0 output.

## 4. Technologies and Tools Used

| Category | Technology / Tool | Role in Project |
|---|---|---|
| Infrastructure as Code | Terraform (`>= 1.5.0`, AWS `~> 5.0`, Google `~> 5.0`) | Declarative multi-cloud VPC, NAT, S3, KMS, GCS, and firewall provisioning |
| Security & Policy Scanner | Python 3.11+ (`tf-baseline-auditor`) | Brace-aware HCL parser, 12 CIS-aligned baseline rules, SARIF 2.1.0 reporter |
| Quality & Testing | pytest, Ruff | Automated unit tests, fixture checks, and lint enforcement |
| CI/CD Verification | GitHub Actions (`hashicorp/setup-terraform@v3`) | `terraform fmt -check`, `terraform validate`, `ruff`, `pytest`, and policy scans |

## 5. System Architecture / Workflow

1. **Module Composition**: Environment roots (`aws-baseline`, `gcp-baseline`) invoke reusable cloud modules while injecting standardized governance tags/labels (`Environment`, `Owner`, `CostCenter`).
2. **Static Parsing**: `tf_baseline_auditor.hcl_parser` strips comments safely and extracts Terraform resource blocks and attributes across nested directories.
3. **Rule Evaluation & Reporting**: `tf_baseline_auditor.rules` and `reporter` evaluate 12 cross-cloud security rules, sort findings by severity (`CRITICAL` to `LOW`), and emit Markdown, JSON, or SARIF 2.1.0 outputs with configurable `--fail-on` thresholds.

## 6. Project Architecture Diagram

```mermaid
flowchart TD
    TF["Terraform Modules & Environments (AWS / GCP)"] --> PARSER["hcl_parser.py"]
    PARSER --> RULES["rules.py (12 CIS-Aligned Rules)"]
    RULES --> MD["Markdown Compliance Report"]
    RULES --> JSON["JSON Automation Payload"]
    RULES --> SARIF["SARIF 2.1.0 Code Scanning Report"]
    TF --> CI["GitHub Actions: terraform fmt & validate"]
```

## 7. Repository Structure

```text
multicloud-terraform-security-baselines/
├── .github/
│   └── workflows/
│       └── ci.yml
├── examples/
│   └── insecure_fixtures/
│       └── insecure_cloud.tf
├── src/
│   └── tf_baseline_auditor/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── hcl_parser.py
│       ├── reporter.py
│       └── rules.py
├── terraform/
│   ├── aws/
│   │   └── modules/
│   │       ├── secure-storage/
│   │       │   ├── main.tf
│   │       │   ├── outputs.tf
│   │       │   └── variables.tf
│   │       └── secure-vpc/
│   │           ├── main.tf
│   │           ├── outputs.tf
│   │           └── variables.tf
│   ├── environments/
│   │   ├── aws-baseline/
│   │   │   ├── main.tf
│   │   │   ├── terraform.tfvars.example
│   │   │   ├── variables.tf
│   │   │   └── versions.tf
│   │   └── gcp-baseline/
│   │       ├── main.tf
│   │       ├── terraform.tfvars.example
│   │       ├── variables.tf
│   │       └── versions.tf
│   └── gcp/
│       └── modules/
│           ├── secure-storage/
│           │   ├── main.tf
│           │   ├── outputs.tf
│           │   └── variables.tf
│           └── secure-network/
│               ├── main.tf
│               ├── outputs.tf
│               └── variables.tf
├── tests/
│   ├── test_hcl_parser.py
│   ├── test_reporter_and_cli.py
│   └── test_rules.py
├── .gitignore
├── LICENSE
├── pyproject.toml
└── requirements.txt
```

## 8. Prerequisites

- Python 3.10+ (verified locally on Python 3.13.0)
- Terraform `>= 1.5.0` (verified in GitHub Actions CI via `hashicorp/setup-terraform@v3`; not required to run the Python auditor locally)
- AWS / GCP accounts only if applying live infrastructure with `terraform apply`

## 9. Installation and Setup

```bash
git clone https://github.com/yaseen1924/multicloud-terraform-security-baselines.git
cd multicloud-terraform-security-baselines
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

## 10. Configuration

Copy the environment variable template before running Terraform plans in your cloud account:

```bash
cp terraform/environments/aws-baseline/terraform.tfvars.example terraform/environments/aws-baseline/terraform.tfvars
cp terraform/environments/gcp-baseline/terraform.tfvars.example terraform/environments/gcp-baseline/terraform.tfvars
```

Never commit populated `.tfvars` files or `.tfstate` files (excluded via `.gitignore`).

## 11. Step-by-Step Execution Instructions

1. **Audit the hardened baseline modules**:
   ```bash
   python -m tf_baseline_auditor scan terraform --fail-on LOW
   ```
2. **Audit non-compliant sample fixtures** to observe rule detection:
   ```bash
   python -m tf_baseline_auditor scan examples/insecure_fixtures --fail-on NONE
   ```
3. **Export a SARIF 2.1.0 report**:
   ```bash
   python -m tf_baseline_auditor scan examples/insecure_fixtures --format sarif --output baseline-results.sarif --fail-on NONE
   ```
4. **Validate Terraform syntax** (when Terraform CLI is installed):
   ```bash
   terraform fmt -check -recursive terraform/
   terraform -chdir=terraform/environments/aws-baseline init -backend=false && terraform -chdir=terraform/environments/aws-baseline validate
   terraform -chdir=terraform/environments/gcp-baseline init -backend=false && terraform -chdir=terraform/environments/gcp-baseline validate
   ```

## 12. Usage Examples

```bash
python -m tf_baseline_auditor scan terraform/aws --format json
python -m tf_baseline_auditor scan examples/insecure_fixtures --fail-on HIGH
```

## 13. Testing and Validation

### Local Verification (Executed)

```bash
ruff check src tests
python -m pytest -v
```

Observed results:
- `pytest -v`: `8 passed in 0.44s` covering HCL block parsing, all 12 baseline rules on compliant modules (0 findings) and insecure fixtures (10 findings), SARIF/JSON/Markdown formatters, and CLI exit codes.
- `ruff check src tests`: verified clean after formatting long lines.

### GitHub Actions CI & Environment Scope

- `.github/workflows/ci.yml` executes `ruff check`, `pytest -v`, `terraform fmt -check -recursive terraform/`, and `terraform init -backend=false && terraform validate` for both `aws-baseline` and `gcp-baseline` on `ubuntu-latest`.
- `terraform` binary is not installed in the local authoring environment and live cloud credentials are intentionally absent; `terraform plan`/`apply` require target AWS/GCP credentials.

## 14. Security Considerations

- **No Hardcoded Credentials**: `TF-SEC-001` flags plaintext `secret_key`, `access_key`, `password`, or `api_token` attributes in `.tf` files.
- **Least-Privilege Networking**: Default AWS security groups drop all rules; GCP firewalls install explicit `65534` deny-all ingress before scoped allow rules.
- **Data Protection**: S3 enforces customer-managed KMS with annual key rotation and denies non-TLS transport (`aws:SecureTransport = false`). GCS enforces uniform IAM and `public_access_prevention = "enforced"`.

## 15. Expected Results

Verified output of `python -m tf_baseline_auditor scan terraform --fail-on LOW`:

```markdown
# Multi-Cloud Terraform Security Audit: `terraform`

- **Compliance Status:** PASS
- **Files Scanned:** 18
- **Resources Evaluated:** 25
- **Findings:** 0

All CIS-aligned AWS & GCP Terraform baseline controls passed.
```

## 16. Workflow & Output Examples

Verified output of `python -m tf_baseline_auditor scan examples/insecure_fixtures --fail-on NONE`:

```markdown
# Multi-Cloud Terraform Security Audit: `examples\insecure_fixtures`

- **Compliance Status:** FAIL
- **Files Scanned:** 1
- **Resources Evaluated:** 6
- **Findings:** 10
```

Findings raised include `TF-AWS-004` (open SSH 0.0.0.0/0), `TF-AWS-005` (IAM wildcard `*`), `TF-GCP-004` (GCP firewall 0.0.0.0/0), `TF-AWS-001` (missing S3 Public Access Block), `TF-AWS-002` (missing S3 encryption), `TF-GCP-001`/`TF-GCP-002` (GCS public prevention & uniform access), `TF-AWS-003`, `TF-AWS-007`, and `TF-GOV-001`.

## 17. Troubleshooting

- **`terraform fmt -check` exits non-zero**: Run `terraform fmt -recursive terraform/` to normalize spacing before committing.
- **`Error: target does not exist`**: Confirm the scanned path points to an existing `.tf` file or directory.

## 18. Future Improvements

- Add AWS EKS and GCP GKE private cluster Terraform modules with Workload Identity / IRSA bindings.
- Integrate Terraform plan JSON parsing to evaluate computed module inputs after variable interpolation.

## 19. License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for full details.
