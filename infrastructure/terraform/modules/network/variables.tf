variable "name" {
  type        = string
  description = "Name prefix, e.g. cybersoc-staging."
}

variable "cidr" {
  type        = string
  description = "VPC CIDR (a /16)."
}

variable "single_nat_gateway" {
  type        = bool
  description = "One NAT gateway for all AZs (cheaper, not zone-redundant)."
  default     = false
}

variable "logs_kms_key_arn" {
  type        = string
  description = "KMS key for the flow-log group."
}

variable "tags" {
  type    = map(string)
  default = {}
}
