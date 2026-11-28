variable "environment" {
  type = string
}

variable "kms_key_arn" {
  type = string
}

variable "db_endpoint" {
  type = string
}

variable "db_port" {
  type = number
}

variable "oidc_provider_arn" {
  type = string
}

variable "oidc_issuer" {
  type = string
}

variable "tags" {
  type    = map(string)
  default = {}
}
