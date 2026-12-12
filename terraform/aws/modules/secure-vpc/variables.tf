variable "name_prefix" {
  description = "Naming prefix applied to all VPC resources"
  type        = string
}

variable "vpc_cidr" {
  description = "CIDR block for the VPC"
  type        = string
  default     = "10.20.0.0/16"
}

variable "availability_zones" {
  description = "List of availability zones matching subnet counts"
  type        = list(string)
}

variable "private_subnet_cidrs" {
  description = "CIDR blocks for private subnets"
  type        = list(string)
}

variable "public_subnet_cidrs" {
  description = "CIDR blocks for public subnets"
  type        = list(string)
}

variable "flow_log_retention_days" {
  description = "Retention period in days for VPC Flow Logs"
  type        = number
  default     = 90
}

variable "tags" {
  description = "Mandatory governance tags applied to all resources"
  type        = map(string)
}
