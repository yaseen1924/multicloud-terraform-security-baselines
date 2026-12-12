# Intentional insecure AWS and GCP Terraform resources for baseline audit verification.

resource "aws_s3_bucket" "unprotected_logs" {
  bucket = "example-unprotected-logs-bucket"
}

resource "aws_security_group" "open_ssh" {
  name        = "insecure-ssh-sg"
  description = "Allows unrestricted SSH ingress"
  vpc_id      = "vpc-00000000"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "wildcard_admin" {
  name = "insecure-wildcard-policy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_kms_key" "no_rotation" {
  description         = "Key without rotation"
  enable_key_rotation = false
}

resource "google_storage_bucket" "public_gcs" {
  name                        = "example-insecure-gcs"
  location                    = "US"
  uniform_bucket_level_access = false
  public_access_prevention    = "inherited"
}

resource "google_compute_firewall" "open_admin" {
  name    = "insecure-allow-ssh"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["0.0.0.0/0"]
}
