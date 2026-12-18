terraform {
  required_version = ">= 1.17"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
  }

  # The state bucket is created before this stack, with a random suffix in its name (never the
  # account ID). CI reads its name from the TF_STATE_BUCKET repo variable; pass it at init:
  #   terraform init -backend-config="bucket=<state bucket name>"
  backend "s3" {
    key          = "cloud-health-check/remediation-aws/terraform.tfstate"
    region       = "us-east-1"
    use_lockfile = true
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = local.tags
  }
}
