output "cluster_name" {
  description = "Repository variable EKS_CLUSTER_<ENV>."
  value       = module.eks.cluster_name
}

output "deploy_role_arn" {
  description = "Repository variable AWS_DEPLOY_ROLE_ARN."
  value       = module.github_oidc.role_arn
}

output "external_secrets_role_arn" {
  value = module.app_secrets.external_secrets_role_arn
}

output "database_endpoint" {
  value = module.database.endpoint
}

output "database_master_secret_arn" {
  value = module.database.master_user_secret_arn
}

output "database_subnet_cidrs" {
  description = "Use in the overlay's NetworkPolicy egress rule."
  value       = module.network.database_subnet_cidrs
}
