module "secure_network" {
  source = "../../gcp/modules/secure-network"

  name_prefix = "${var.project_name}-${var.environment}"
  region      = var.region
  subnet_cidr = var.subnet_cidr
}

module "secure_storage" {
  source = "../../gcp/modules/secure-storage"

  bucket_name = "${var.project_name}-${var.environment}-gcs-artifacts"
  location    = "US"
  labels      = local.mandatory_labels
}

locals {
  mandatory_labels = {
    environment = var.environment
    owner       = var.owner
    cost_center = var.cost_center
  }
}
