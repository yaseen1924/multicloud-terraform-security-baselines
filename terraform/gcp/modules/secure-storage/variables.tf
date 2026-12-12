variable "bucket_name" {
  description = "Globally unique GCS bucket name"
  type        = string
}

variable "location" {
  description = "GCS bucket multi-region or region location"
  type        = string
  default     = "US"
}

variable "labels" {
  description = "Mandatory governance labels applied to GCS bucket"
  type        = map(string)
}
