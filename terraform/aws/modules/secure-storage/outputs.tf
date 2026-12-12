output "bucket_id" {
  description = "S3 bucket name"
  value       = aws_s3_bucket.this.id
}

output "bucket_arn" {
  description = "S3 bucket ARN"
  value       = aws_s3_bucket.this.arn
}

output "kms_key_arn" {
  description = "KMS key ARN encrypting bucket objects"
  value       = aws_kms_key.storage.arn
}
