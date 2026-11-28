# Generated secrets for the API. The values exist only in Secrets Manager and in Terraform state (encrypted bucket);
# External Secrets copies them into the Kubernetes Secret "cybersoc-api-secrets".
resource "random_password" "jwt" {
  length  = 64
  special = false
}

resource "random_password" "connector_key" {
  length  = 64
  special = false
}

resource "random_password" "db_app" {
  length  = 40
  special = false
}

resource "aws_secretsmanager_secret" "api" {
  name                    = "cybersoc/${var.environment}/api"
  description             = "CyberSOC API runtime secrets (${var.environment})"
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = 7
  tags                    = var.tags
}

resource "aws_secretsmanager_secret_version" "api" {
  secret_id = aws_secretsmanager_secret.api.id
  secret_string = jsonencode({
    DB_URL               = "jdbc:postgresql://${var.db_endpoint}:${var.db_port}/cybersoc?sslmode=verify-full"
    DB_USERNAME          = "cybersoc_app"
    DB_PASSWORD          = random_password.db_app.result
    JWT_SECRET           = random_password.jwt.result
    CONNECTOR_SECRET_KEY = random_password.connector_key.result
  })
}

# Role External Secrets assumes (IRSA) to read only this environment's entry.
resource "aws_iam_role" "external_secrets" {
  name = "cybersoc-${var.environment}-external-secrets"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = var.oidc_provider_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${var.oidc_issuer}:sub" = "system:serviceaccount:external-secrets:external-secrets"
          "${var.oidc_issuer}:aud" = "sts.amazonaws.com"
        }
      }
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "external_secrets" {
  name = "read-cybersoc-secrets"
  role = aws_iam_role.external_secrets.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
        Resource = aws_secretsmanager_secret.api.arn
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = var.kms_key_arn
      }
    ]
  })
}
