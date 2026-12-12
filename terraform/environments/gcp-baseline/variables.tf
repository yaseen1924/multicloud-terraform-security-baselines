variable "gcp_project_id" {
  description = "Target GCP project ID"
  type        = string
  default     = "example-devsecops-project"
}

variable "region" {
  description = "GCP region"
  type        = string
  default     = "us-central1"
}

variable "project_name" {
  description = "Workload identifier"
  type        = string
  default     = "devsecops-core"
}

variable "environment" {
  description = "Deployment tier"
  type        = string
  default     = "prod"
}

variable "owner" {
  description = "Owning team label (lowercase per GCP constraints)"
  type        = string
  default     = "platform-security"
}

variable "cost_center" {
  description = "FinOps cost allocation label"
  type        = string
  default     = "cc-4100"
}

variable "subnet_cidr" {
  description = "Private subnet CIDR range"
  type        = string
  default     = "10.30.0.0/20"
}
