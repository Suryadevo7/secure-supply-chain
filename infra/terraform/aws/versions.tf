terraform {
  # >= 1.11 for write-only arguments / ephemeral resources (secrets stay out of state).
  required_version = ">= 1.11.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.9"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.4"
    }
  }

  # Real deployments should use a remote, encrypted, locked backend, e.g.:
  # backend "s3" {
  #   bucket       = "<state-bucket>"
  #   key          = "secure-supply-chain/aws.tfstate"
  #   region       = "eu-west-1"
  #   encrypt      = true
  #   use_lockfile = true
  # }
}

provider "aws" {
  region = var.region

  # Offline plans (CI policy checks, `make plan-offline`) never call AWS.
  skip_credentials_validation = var.offline_plan
  skip_requesting_account_id  = var.offline_plan
  skip_metadata_api_check     = var.offline_plan
  skip_region_validation      = var.offline_plan

  default_tags {
    tags = {
      Project   = "secure-supply-chain"
      ManagedBy = "terraform"
      Stack     = "aws"
    }
  }
}
