variable "region" {
  description = "AWS region."
  type        = string
  default     = "eu-west-1"
}

variable "name" {
  description = "Name prefix for all resources."
  type        = string
  default     = "payments-ledger"
}

variable "offline_plan" {
  description = "Plan without AWS credentials/API calls (policy checks in CI). Never apply with this set."
  type        = bool
  default     = false
}

variable "azs" {
  description = "Two availability zones."
  type        = list(string)
  default     = ["eu-west-1a", "eu-west-1b"]
  validation {
    condition     = length(var.azs) == 2
    error_message = "Exactly two AZs are expected."
  }
}

variable "vpc_cidr" {
  type    = string
  default = "10.20.0.0/16"
}

variable "image" {
  description = "Container image (by digest) to run. The deploy job replaces this with the signed, verified digest."
  type        = string
  default     = "public.ecr.aws/docker/library/busybox@sha256:0000000000000000000000000000000000000000000000000000000000000000"
}

variable "certificate_arn" {
  description = "ACM certificate for the HTTPS listener. Empty = generate a self-signed cert (demo only)."
  type        = string
  default     = ""
}

variable "db_instance_class" {
  type    = string
  default = "db.t4g.micro"
}

variable "db_multi_az" {
  description = "Run RDS Multi-AZ. Secure/available by default; the demo tfvars turn it off to halve cost."
  type        = bool
  default     = true
}

variable "deletion_protection" {
  description = "Protect the ALB and RDS from deletion. Set false for throwaway demo environments."
  type        = bool
  default     = true
}

variable "log_retention_days" {
  type    = number
  default = 365
}

variable "waf_rate_limit" {
  description = "Max requests per 5 minutes per client IP."
  type        = number
  default     = 1000
}
