locals {
  name = "cybersoc-${var.environment}"
  tags = merge(var.tags, {
    Project     = "cybersoc"
    Environment = var.environment
    ManagedBy   = "terraform"
  })
}

data "aws_caller_identity" "current" {}

# One customer-managed key per environment for RDS, Secrets Manager, EKS secrets and logs; rotated yearly.
resource "aws_kms_key" "this" {
  description             = "${local.name} data key"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "CloudWatchLogs"
        Effect    = "Allow"
        Principal = { Service = "logs.${var.region}.amazonaws.com" }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
        Resource  = "*"
      }
    ]
  })
  tags = local.tags
}

resource "aws_kms_alias" "this" {
  name          = "alias/${local.name}"
  target_key_id = aws_kms_key.this.key_id
}

module "network" {
  source             = "../modules/network"
  name               = local.name
  cidr               = var.vpc_cidr
  single_nat_gateway = var.single_nat_gateway
  logs_kms_key_arn   = aws_kms_key.this.arn
  tags               = local.tags
}

module "eks" {
  source              = "../modules/eks"
  name                = local.name
  private_subnet_ids  = module.network.private_subnet_ids
  public_access_cidrs = var.eks_public_access_cidrs
  kms_key_arn         = aws_kms_key.this.arn
  node_instance_types = var.node_instance_types
  node_min            = var.node_min
  node_max            = var.node_max
  tags                = local.tags
}

module "database" {
  source                = "../modules/database"
  name                  = local.name
  vpc_id                = module.network.vpc_id
  subnet_ids            = module.network.database_subnet_ids
  allowed_cidrs         = module.network.private_subnet_cidrs
  kms_key_arn           = aws_kms_key.this.arn
  instance_class        = var.db_instance_class
  multi_az              = var.db_multi_az
  deletion_protection   = var.db_deletion_protection
  backup_retention_days = var.db_backup_retention_days
  tags                  = local.tags
}

module "app_secrets" {
  source            = "../modules/app-secrets"
  environment       = var.environment
  kms_key_arn       = aws_kms_key.this.arn
  db_endpoint       = module.database.endpoint
  db_port           = module.database.port
  oidc_provider_arn = module.eks.oidc_provider_arn
  oidc_issuer       = module.eks.oidc_issuer
  tags              = local.tags
}

module "github_oidc" {
  source            = "../modules/github-oidc"
  environment       = var.environment
  github_repository = var.github_repository
  cluster_name      = module.eks.cluster_name
  cluster_arn       = module.eks.cluster_arn
  namespace         = var.kubernetes_namespace
  create_provider   = var.create_github_oidc_provider
  tags              = local.tags
}
