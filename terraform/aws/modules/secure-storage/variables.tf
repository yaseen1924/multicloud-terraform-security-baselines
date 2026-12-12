variable "bucket_name" {
  description = "Globally unique S3 bucket name"
  type        = string
}

variable "tags" {
  description = "Mandatory governance tags applied to storage resources"
  type        = map(string)
}
