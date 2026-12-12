variable "name_prefix" {
  description = "Naming prefix applied to GCP network resources"
  type        = string
}

variable "region" {
  description = "GCP deployment region"
  type        = string
  default     = "us-central1"
}

variable "subnet_cidr" {
  description = "CIDR block for the private GCP subnet"
  type        = string
  default     = "10.30.0.0/20"
}
