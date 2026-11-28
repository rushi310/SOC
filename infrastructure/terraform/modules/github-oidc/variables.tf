variable "environment" {
  type = string
}

variable "github_repository" {
  type        = string
  description = "owner/name of the repository whose deploy workflow may assume the role."
}

variable "cluster_name" {
  type = string
}

variable "cluster_arn" {
  type = string
}

variable "namespace" {
  type = string
}

variable "create_provider" {
  type        = bool
  description = "Create the account-wide GitHub OIDC provider (only once per AWS account)."
  default     = false
}

variable "tags" {
  type    = map(string)
  default = {}
}
