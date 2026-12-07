terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "registry.opentofu.org/hashicorp/aws"
      version = "~> 5.40"
    }
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = {
      Project     = "ServerFAT"
      Environment = var.environment
      ManagedBy   = "OpenTofu"
    }
  }
}

