terraform {
  required_version = ">= 1.11.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project   = "secure-supply-chain"
      ManagedBy = "terraform"
      Stack     = "bootstrap"
    }
  }
}
