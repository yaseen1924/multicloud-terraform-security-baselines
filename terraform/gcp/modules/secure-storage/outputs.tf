output "bucket_name" {
  description = "Created GCS bucket name"
  value       = google_storage_bucket.this.name
}

output "bucket_url" {
  description = "GCS URI for the bucket"
  value       = google_storage_bucket.this.url
}
