# Terraform: AWS foundation for CyberSOC

Nothing here has been applied. It is a reviewed starting point: `terraform validate` passes, and CI checks formatting.
Applying it creates billable AWS resources; do that only from an approved change with your own AWS account.

```
modules/
  network/       VPC over 3 AZs: public (load balancers), private (EKS nodes), database subnets; NAT; flow logs
  database/      RDS PostgreSQL 16: private, encrypted (KMS), TLS enforced, Multi-AZ option, managed master password
  eks/           EKS cluster (private API endpoint option, secrets encrypted with KMS), managed node group, IRSA
  app-secrets/   Secrets Manager entry cybersoc/<env>/api with generated JWT and connector keys
  github-oidc/   GitHub Actions OIDC role for deploy.yml (no long-lived AWS keys), scoped to one repo/environment
stack/           composes the modules for one environment
environments/
  staging/       10.20.0.0/16, single NAT, single-AZ database
  production/    10.30.0.0/16, NAT per AZ, Multi-AZ database, deletion protection
```

Usage (per environment):
```
cd environments/staging
cp backend.hcl.example backend.hcl          # S3 state bucket + DynamoDB lock table you created beforehand
terraform init -backend-config=backend.hcl
terraform plan -out plan.tfplan              # review
terraform apply plan.tfplan
```
State contains generated secrets: keep the bucket private, versioned and encrypted (see backend.hcl.example).
After apply: install ingress-nginx, cert-manager, External Secrets (ClusterSecretStore "aws-secrets-manager" with the
IRSA role from the `external_secrets_role_arn` output) and kube-prometheus-stack, then run the Deploy workflow.
