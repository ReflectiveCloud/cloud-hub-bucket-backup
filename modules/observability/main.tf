terraform {
  required_version = "~> 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
}

locals {
  # The role ARN is part of the condition, not an afterthought. Chatbot cannot
  # be created without a role, and the role is created by bootstrap/, not
  # here -- so Slack IDs with no role ARN is an incomplete configuration, and
  # planning a Chatbot binding against an empty iam_role_arn would fail at
  # apply. Treating it as "Slack is not configured" makes the precondition
  # below catch it as a missing channel instead.
  chatbot_enabled = var.slack_workspace_id != "" && var.slack_channel_id != "" && var.chatbot_role_arn != ""
}

# trivy AVD-AWS-0095 ("Unencrypted SNS topic") wants kms_master_key_id set.
# Declined, and the reason is not only that alarm notifications carry no
# secrets -- an alarm name, a state transition and a threshold. SSE on SNS
# needs a customer-managed key, because the AWS-managed alias/aws/sns key has
# no policy hook for other services, and both publishers here are services:
# CloudWatch alarms and, downstream, Chatbot. Getting that key policy wrong
# makes SNS reject the publish silently, which for an ALERT topic means the
# failure mode is "no alert ever arrives" -- the exact silent state the
# precondition below exists to prevent. Adding the key is a design change for
# the owner to weigh, not a lint fix.
#trivy:ignore:AVD-AWS-0095
resource "aws_sns_topic" "alerts" {
  name = "cloud-hub-backup-alerts"
  tags = var.tags

  # An alert topic with no subscriber is worse than no topic: it looks
  # configured while every alarm goes nowhere. This precondition must live on
  # an unconditional resource -- on the count-gated email subscription it is
  # never evaluated in the one case that matters (count = 0 skips the
  # resource, and its lifecycle block, entirely).
  #
  # It tests local.chatbot_enabled rather than the Slack IDs alone, so that
  # Slack IDs supplied without a chatbot_role_arn are reported here as a
  # missing channel. Testing the IDs alone would let that configuration plan
  # and apply cleanly with zero delivery paths -- precisely the silent state
  # this precondition exists to prevent.
  lifecycle {
    precondition {
      condition     = var.alert_email != "" || local.chatbot_enabled
      error_message = "Configure at least one alert channel: alert_email, or all three of slack_workspace_id, slack_channel_id and chatbot_role_arn (the role comes from bootstrap/, applied with enable_chatbot = true)."
    }
  }
}

resource "aws_sns_topic_subscription" "email" {
  count = var.alert_email != "" ? 1 : 0

  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# An empty archive is the highest-severity failure. S3 daily storage metrics
# are free and require no pipeline to have run, so this alarm is meaningful
# from the moment the bucket exists.
resource "aws_cloudwatch_metric_alarm" "archive_empty" {
  alarm_name          = "cloud-hub-backup-archive-empty"
  alarm_description   = "The archive bucket holds fewer than one object. There may be no backup."
  namespace           = "AWS/S3"
  metric_name         = "NumberOfObjects"
  statistic           = "Average"
  period              = 86400
  evaluation_periods  = 1
  comparison_operator = "LessThanThreshold"
  threshold           = 1

  # Breaching, not missing: a bucket that stops reporting is also a problem.
  treat_missing_data = "breaching"

  dimensions = {
    BucketName  = var.archive_bucket_id
    StorageType = "AllStorageTypes"
  }

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]

  tags = var.tags
}

# Requires a one-time Slack OAuth authorization in the AWS console. Both IDs
# are identifiers, not credentials, so they are safe in a public repo.
#
# The IAM role this passes to Chatbot is NOT created here. It used to be, and
# that was a defect: the apply role holds no IAM write action at all
# (bootstrap owns all IAM), so a CI-driven apply of a root using this module
# with Slack enabled failed with AccessDenied on iam:CreateRole. The role is
# declared in bootstrap/main.tf and its ARN is passed in.
resource "aws_chatbot_slack_channel_configuration" "alerts" {
  count = local.chatbot_enabled ? 1 : 0

  configuration_name = "cloud-hub-backup-alerts"
  slack_team_id      = var.slack_workspace_id
  slack_channel_id   = var.slack_channel_id
  iam_role_arn       = var.chatbot_role_arn
  sns_topic_arns     = [aws_sns_topic.alerts.arn]

  tags = var.tags
}
