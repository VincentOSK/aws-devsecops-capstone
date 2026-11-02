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

  # Remote State Backend: Survives GitHub Runner crashes
  backend "s3" {
    bucket       = "vincent-cp2-terraform-state-bucket"
    key          = "sandbox/terraform.tfstate"
    region       = "ap-southeast-2"
    encrypt      = true
    use_lockfile = true # Native S3 state locking (requires Terraform 1.11+)
  }
}

provider "aws" {
  region = "ap-southeast-2"
}

resource "random_id" "suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "capstone_test" {
  bucket        = "capstone-test-${random_id.suffix.hex}"
  force_destroy = true
}