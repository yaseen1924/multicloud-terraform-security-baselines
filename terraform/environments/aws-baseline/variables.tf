variable "aws_region" {
  description = "AWS deployment region"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Workload identifier"
  type        = string
  default     = "devsecops-core"
}

variable "environment" {
  description = "Environment tier"
  type        = string
  default     = "prod"
}

variable "owner" {
  description = "Owning platform team"
  type        = string
  default     = "platform-security"
}

variable "cost_center" {
  description = "FinOps cost allocation code"
  type        = string
  default     = "CC-4100"
}

variable "vpc_cidr" {
  description = "VPC CIDR block"
  type        = string
  default     = "10.20.0.0/16"
}

variable "availability_zones" {
  description = "Availability zones"
  type        = list(string)
  default     = ["us-east-1a", "us-east-1b"]
}

variable "private_subnet_cidrs" {
  description = "Private subnet CIDRs"
  type        = list(string)
  default     = ["10.20.1.0/24", "10.20.2.0/24"]
}

variable "public_subnet_cidrs" {
  description = "Public subnet CIDRs"
  type        = list(string)
  default     = ["10.20.101.0/24", "10.20.102.0/24"]
}
