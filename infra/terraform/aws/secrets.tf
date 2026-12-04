# ---------------------------------------------------------------- secrets
resource "aws_secretsmanager_secret" "api_key" {
  name_prefix = "${local.name}/api-key-"
  kms_key_id  = aws_kms_key.main.arn
  # Static bearer key for the demo; rotate by bumping api_key_version.
  #checkov:skip=CKV2_AWS_57:API key is rotated by re-applying with a new write-only version, not a Lambda rotator
}

# Ephemeral + write-only: the generated key never lands in plan or state files.
ephemeral "random_password" "api_key" {
  length  = 48
  special = false
}

resource "aws_secretsmanager_secret_version" "api_key" {
  secret_id                = aws_secretsmanager_secret.api_key.id
  secret_string_wo         = ephemeral.random_password.api_key.result
  secret_string_wo_version = 1
}
