terraform {
  required_version = "~> 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
}

resource "aws_sns_topic" "alerts" {
  name = "cloud-hub-backup-alerts"
  tags = var.tags

  # An alert topic with no subscriber is worse than no topic: it looks
  # configured while every alarm goes nowhere. This precondition must live on
  # an unconditional resource -- on the count-gated email subscription it is
  # never evaluated in the one case that matters (count = 0 skips the
  # resource, and its lifecycle block, entirely).
  lifecycle {
    precondition {
      condition     = var.alert_email != "" || (var.slack_workspace_id != "" && var.slack_channel_id != "")
      error_message = "Configure at least one alert channel: alert_email, or both slack_workspace_id and slack_channel_id."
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

locals {
  chatbot_enabled = var.slack_workspace_id != "" && var.slack_channel_id != ""
}

# Requires a one-time Slack OAuth authorization in the AWS console. Both IDs
# are identifiers, not credentials, so they are safe in a public repo.
resource "aws_chatbot_slack_channel_configuration" "alerts" {
  count = local.chatbot_enabled ? 1 : 0

  configuration_name = "cloud-hub-backup-alerts"
  slack_team_id      = var.slack_workspace_id
  slack_channel_id   = var.slack_channel_id
  iam_role_arn       = aws_iam_role.chatbot[0].arn
  sns_topic_arns     = [aws_sns_topic.alerts.arn]

  tags = var.tags
}

data "aws_iam_policy_document" "chatbot_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["chatbot.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "chatbot" {
  count              = local.chatbot_enabled ? 1 : 0
  name               = "cloud-hub-backup-chatbot"
  assume_role_policy = data.aws_iam_policy_document.chatbot_assume.json
  tags               = var.tags
}

# Read-only: Chatbot needs to render alarm context, never to change anything.
resource "aws_iam_role_policy_attachment" "chatbot_readonly" {
  count      = local.chatbot_enabled ? 1 : 0
  role       = aws_iam_role.chatbot[0].name
  policy_arn = "arn:aws:iam::aws:policy/CloudWatchReadOnlyAccess"
}
