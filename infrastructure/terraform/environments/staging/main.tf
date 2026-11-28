terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
  # Partial configuration: terraform init -backend-config=backend.hcl (see backend.hcl.example).
  backend "s3" {}
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project     = "cybersoc"
      Environment = "staging"
    }
  }
}

module "stack" {
  source                   = "../../stack"
  environment              = "staging"
  region                   = var.region
  vpc_cidr                 = "10.20.0.0/16"
  github_repository        = var.github_repository
  kubernetes_namespace     = "cybersoc-staging"
  single_nat_gateway       = true
  db_multi_az              = false
  db_deletion_protection   = false
  db_backup_retention_days = 7
  node_min                 = 2
  node_max                 = 3
  # The OIDC provider is account-wide: create it with the first environment only.
  create_github_oidc_provider = true
}

output "cluster_name" {
  value = module.stack.cluster_name
}

output "deploy_role_arn" {
  value = module.stack.deploy_role_arn
}

output "external_secrets_role_arn" {
  value = module.stack.external_secrets_role_arn
}

output "database_subnet_cidrs" {
  value = module.stack.database_subnet_cidrs
}
