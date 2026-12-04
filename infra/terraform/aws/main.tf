locals {
  name       = var.name
  account_id = var.offline_plan ? "123456789012" : data.aws_caller_identity.current[0].account_id
  partition  = "aws"
}

data "aws_caller_identity" "current" {
  count = var.offline_plan ? 0 : 1
}

# ---------------------------------------------------------------- KMS
# One customer-managed key for logs, ECR, RDS, Secrets Manager and SNS-free
# services. Rotation on; key policy grants the account plus CloudWatch Logs.
data "aws_iam_policy_document" "kms" {
  # Key policies are resource policies: "*" here means "this key", not all resources.
  #checkov:skip=CKV_AWS_109:Standard KMS key policy; access is delegated to IAM in this account
  #checkov:skip=CKV_AWS_111:Standard KMS key policy; access is delegated to IAM in this account
  #checkov:skip=CKV_AWS_356:Standard KMS key policy; resource "*" refers to the key itself
  statement {
    sid       = "AccountAdmin"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }

  statement {
    sid = "CloudWatchLogs"
    actions = [
      "kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*",
    ]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }
    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${var.region}:${local.account_id}:log-group:*"]
    }
  }
}

resource "aws_kms_key" "main" {
  description             = "${local.name} data encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.kms.json
}

resource "aws_kms_alias" "main" {
  name          = "alias/${local.name}"
  target_key_id = aws_kms_key.main.key_id
}
