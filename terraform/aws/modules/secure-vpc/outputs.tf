output "vpc_id" {
  description = "ID of the hardened VPC"
  value       = aws_vpc.this.id
}

output "private_subnet_ids" {
  description = "IDs of the private subnets"
  value       = aws_subnet.private[*].id
}

output "public_subnet_ids" {
  description = "IDs of the public subnets"
  value       = aws_subnet.public[*].id
}

output "app_security_group_id" {
  description = "ID of the application tier security group"
  value       = aws_security_group.app_tier.id
}
