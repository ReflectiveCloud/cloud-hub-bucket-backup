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

  # The Chatbot service role is created by bootstrap/, applied by an
  # administrator with enable_chatbot = true. It cannot be created from here:
  # the apply role holds no IAM write action, so CI would fail on
  # iam:CreateRole. Constructed from account_id for the same reason as
  # cleanup_role_arn above -- the name is fixed, so a cross-root data source
  # or remote state lookup would buy nothing and couple two roots at plan
  # time.
  #
  # Passed unconditionally. When the Slack IDs are empty the observability
  # module's own gate turns Chatbot off regardless, so a second condition here
  # would only add a place for the two to disagree.
  chatbot_role_arn = "arn:aws:iam::${var.account_id}:role/cloud-hub-backup-chatbot"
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
  chatbot_role_arn   = local.chatbot_role_arn
}

locals {
  # Constructed, not read: bootstrap/ and envs/prod do not share state, and an
  # IAM ARN does not need the principal to exist at plan time. Same pattern as
  # cleanup_role_arn above. Names confirmed against the resources bootstrap/
  # operational-roles.tf actually creates: aws_iam_instance_profile.runner
  # ("cloud-hub-backup-runner") and aws_iam_role.flow_logs
  # ("cloud-hub-backup-flow-logs").
  runner_instance_profile_arn = "arn:aws:iam::${var.account_id}:instance-profile/cloud-hub-backup-runner"
  flow_log_role_arn           = "arn:aws:iam::${var.account_id}:role/cloud-hub-backup-flow-logs"
}

module "copy_runner" {
  source = "../../modules/copy-runner"

  aws_region                     = var.aws_region
  runner_instance_profile_arn    = local.runner_instance_profile_arn
  flow_log_role_arn              = local.flow_log_role_arn
  archive_bucket_name            = var.archive_bucket_name
  source_credentials_secret_name = module.archive_bucket.source_credentials_secret_name
  instance_type                  = var.runner_instance_type
}
