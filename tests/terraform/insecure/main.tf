# DELIBERATELY INSECURE — used only by `make demo-attack` to prove the
# Conftest gate blocks it. Excluded from Checkov/tfsec (they would flag it too).
# Never apply this.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }
}

provider "aws" {
  region                      = "eu-west-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

# 1) Public S3 bucket: public-read ACL, no public access block.
resource "aws_s3_bucket" "exports" {
  bucket = "ledger-exports-public-demo"
}

resource "aws_s3_bucket_acl" "exports" {
  bucket = aws_s3_bucket.exports.id
  acl    = "public-read"
}

# 2) Unencrypted RDS instance.
resource "aws_db_instance" "legacy" {
  identifier                  = "legacy-ledger"
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "ledger"
  manage_master_user_password = true
  storage_encrypted           = false
  skip_final_snapshot         = true
}

# 3) SSH open to the world.
resource "aws_security_group" "bastion" {
  name        = "bastion"
  description = "Too permissive"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
