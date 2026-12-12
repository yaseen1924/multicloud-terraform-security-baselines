output "network_id" {
  description = "GCP VPC network self-link ID"
  value       = google_compute_network.this.id
}

output "private_subnet_id" {
  description = "GCP private subnetwork ID"
  value       = google_compute_subnetwork.private.id
}
