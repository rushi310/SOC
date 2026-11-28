variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "github_repository" {
  type        = string
  description = "owner/name, e.g. from terraform.tfvars (not committed)."
}
