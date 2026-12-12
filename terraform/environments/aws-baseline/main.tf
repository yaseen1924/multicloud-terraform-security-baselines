module "secure_vpc" {
  source = "../../aws/modules/secure-vpc"

  name_prefix          = "${var.project_name}-${var.environment}"
  vpc_cidr             = var.vpc_cidr
  availability_zones   = var.availability_zones
  private_subnet_cidrs = var.private_subnet_cidrs
  public_subnet_cidrs  = var.public_subnet_cidrs
  tags                 = local.mandatory_tags
}

module "secure_storage" {
  source = "../../aws/modules/secure-storage"

  bucket_name = "${var.project_name}-${var.environment}-audit-artifacts"
  tags        = local.mandatory_tags
}

locals {
  mandatory_tags = {
    Environment = var.environment
    Owner       = var.owner
    CostCenter  = var.cost_center
  }
}
