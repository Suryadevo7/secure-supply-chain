variable "region" {
  description = "AWS region."
  type        = string
  default     = "eu-west-1"
}

variable "github_owner" {
  description = "GitHub user or organisation that owns the repository."
  type        = string
}

variable "github_repo" {
  description = "Repository name allowed to assume the deploy role."
  type        = string
  default     = "secure-supply-chain"
}

variable "github_branch" {
  description = "Only workflows running on this branch may assume the role."
  type        = string
  default     = "main"
}

variable "name" {
  description = "Name prefix for resources (must match the aws stack's var.name)."
  type        = string
  default     = "payments-ledger"
}

variable "create_oidc_provider" {
  description = "Create the GitHub OIDC provider. Set false if the account already has one."
  type        = bool
  default     = true
}
