terraform {
  required_version = "~> 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project   = "cloud-hub-bucket-backup"
      ManagedBy = "opentofu"
    }
  }
}

locals {
  log_bucket_name = "${var.archive_bucket_name}-logs"

  # The cleanup role is created by Plan 2. Its ARN is deterministic from the
  # account ID, so the archive bucket policy can reference it before the role
  # exists. An IAM ARN in a bucket policy does not require the principal to
  # exist at apply time.
  cleanup_role_arn = "arn:aws:iam::${var.account_id}:role/cloud-hub-backup-cleanup"
}

module "log_bucket" {
  source = "../../modules/log-bucket"

  bucket_name        = local.log_bucket_name
  source_bucket_name = var.archive_bucket_name
  account_id         = var.account_id
}

module "archive_bucket" {
  source = "../../modules/archive-bucket"

  bucket_name      = var.archive_bucket_name
  log_bucket_id    = module.log_bucket.bucket_id
  log_prefix       = module.log_bucket.log_prefix
  cleanup_role_arn = local.cleanup_role_arn
}

module "observability" {
  source = "../../modules/observability"

  archive_bucket_id  = module.archive_bucket.bucket_id
  alert_email        = var.alert_email
  slack_workspace_id = var.slack_workspace_id
  slack_channel_id   = var.slack_channel_id
}
