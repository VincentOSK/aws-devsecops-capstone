# =============================================================================
# Runtime IaC Exploit-Validation Gate - root module (parameterised per corpus row)
#
# One module provisions the whole scenario; each corpus row is a -var-file in
# corpus/. The five controlled variables live in variables.tf; the logic that
# turns them into IAM/EC2 settings lives in locals.tf. See README.md.
# =============================================================================

terraform {
  required_version = ">= 1.11.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }

  # Remote state backend: survives GitHub runner crashes and provides native
  # S3 state locking (requires Terraform 1.11+). Unchanged from the baseline.
  backend "s3" {
    bucket       = "vincent-cp2-terraform-state-bucket"
    key          = "sandbox/terraform.tfstate"
    region       = "ap-southeast-2"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.region

  # Every resource is tagged for traceability and teardown safety.
  default_tags {
    tags = local.common_tags
  }
}

# Short random suffix so repeated runs never collide on globally/account-unique
# names (S3 buckets, IAM roles).
resource "random_id" "suffix" {
  byte_length = 4
}
