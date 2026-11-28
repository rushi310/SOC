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
      Environment = "production"
    }
  }
}

module "stack" {
  source                   = "../../stack"
  environment              = "production"
  region                   = var.region
  vpc_cidr                 = "10.30.0.0/16"
  github_repository        = var.github_repository
  kubernetes_namespace     = "cybersoc"
  single_nat_gateway       = false
  db_multi_az              = true
  db_deletion_protection   = true
  db_backup_retention_days = 35
  db_instance_class        = "db.r6g.large"
  node_min                 = 3
  node_max                 = 6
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
