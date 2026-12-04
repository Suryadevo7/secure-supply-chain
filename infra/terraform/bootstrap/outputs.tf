output "deploy_role_arn" {
  description = "Set as repository variable AWS_DEPLOY_ROLE_ARN (not a secret)."
  value       = aws_iam_role.deploy.arn
}

output "allowed_subject" {
  description = "The only OIDC subject allowed to assume the role."
  value       = local.subject
}
