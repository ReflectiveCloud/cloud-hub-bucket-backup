# Real provider, deliberately not mock_provider.
#
# mock_provider fakes data-source outputs: a policy document's `json` comes
# back as a random string like "rFE6Ce1A", so every policy assertion fails.
# A real provider computes aws_iam_policy_document client-side with no API
# call, so the JSON is genuine. Static dummy keys plus the three skips stop
# the provider contacting AWS at configure time.
#
# Verified: passes with an empty HOME and no AWS_* environment variables.
provider "aws" {
  region                      = "us-west-2"
  access_key                  = "testonly"
  secret_key                  = "testonly"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variables {
  archive_bucket_id = "example-cloud-hub-archive"
  alert_email       = "alerts@example.org"
}

run "empty_archive_alarm_is_correct" {
  command = plan

  assert {
    condition     = aws_cloudwatch_metric_alarm.archive_empty.metric_name == "NumberOfObjects"
    error_message = "empty-archive alarm must watch NumberOfObjects"
  }

  assert {
    condition     = aws_cloudwatch_metric_alarm.archive_empty.comparison_operator == "LessThanThreshold"
    error_message = "alarm must fire when the object count falls below the threshold"
  }

  assert {
    condition     = aws_cloudwatch_metric_alarm.archive_empty.threshold == 1
    error_message = "an archive with fewer than 1 object is empty"
  }

  # S3 daily storage metrics arrive once per day, so the period must be a day.
  assert {
    condition     = aws_cloudwatch_metric_alarm.archive_empty.period == 86400
    error_message = "S3 storage metrics are daily; period must be 86400"
  }

  # Missing data must alarm. Treating it as ignore would hide a bucket that
  # has stopped reporting entirely.
  assert {
    condition     = aws_cloudwatch_metric_alarm.archive_empty.treat_missing_data == "breaching"
    error_message = "missing data must be treated as breaching, not ignored"
  }
}

run "alarm_notifies_the_topic" {
  command = plan

  # aws_sns_topic.alerts.arn cannot be known until apply. The AWS provider
  # SDK marks a whole TypeSet attribute (alarm_actions here) as unknown the
  # instant any one element is unknown, so length() has nothing to evaluate
  # against a real, un-applied topic. override_resource (not mock_provider)
  # supplies a concrete ARN for this one resource so the assertion is
  # evaluable, while the alarm itself and every other resource in the plan
  # still go through the real, un-mocked provider.
  override_resource {
    target = aws_sns_topic.alerts
    values = {
      arn = "arn:aws:sns:us-west-2:123456789012:cloud-hub-backup-alerts"
    }
  }

  assert {
    condition     = length(aws_cloudwatch_metric_alarm.archive_empty.alarm_actions) == 1
    error_message = "alarm must publish to the alert topic"
  }

  assert {
    condition     = aws_sns_topic_subscription.email[0].protocol == "email"
    error_message = "an email subscription is the credential-free notification path"
  }
}

run "chatbot_is_optional" {
  command = plan

  # Slack IDs are unset here, so no Chatbot resource should be planned.
  assert {
    condition     = length(aws_chatbot_slack_channel_configuration.alerts) == 0
    error_message = "Chatbot must only be created when Slack IDs are supplied"
  }
}

run "slack_channel_is_planned_when_configured" {
  command = plan

  variables {
    archive_bucket_id  = "example-cloud-hub-archive"
    alert_email        = ""
    slack_workspace_id = "T0123456"
    slack_channel_id   = "C0123456"
    chatbot_role_arn   = "arn:aws:iam::123456789012:role/cloud-hub-backup-chatbot"
  }

  # Slack alone satisfies the channel precondition, so the plan succeeds and
  # Chatbot is planned even though no email address was supplied.
  assert {
    condition     = length(aws_chatbot_slack_channel_configuration.alerts) == 1
    error_message = "Chatbot must be planned when both Slack IDs are supplied"
  }

  # The role is created by bootstrap/ and passed in. This module must use the
  # ARN it was given -- it used to create the role itself, which CI can never
  # do, since the apply role holds no IAM write action.
  assert {
    condition     = aws_chatbot_slack_channel_configuration.alerts[0].iam_role_arn == "arn:aws:iam::123456789012:role/cloud-hub-backup-chatbot"
    error_message = "the Chatbot configuration must use the role ARN supplied by the caller, not one this module creates"
  }

  assert {
    condition     = length(aws_sns_topic_subscription.email) == 0
    error_message = "no email subscription should be planned without alert_email"
  }
}

# Slack IDs alone are not a working Slack channel. The IAM role Chatbot
# assumes is created by bootstrap/ (enable_chatbot = true), because ci_apply
# holds no IAM write action and so can never create a role. If an operator
# sets the Slack IDs but bootstrap was applied without enable_chatbot, this
# module must NOT plan a Chatbot binding: iam_role_arn would be empty, and the
# apply would fail partway through on a configuration that planned cleanly.
run "chatbot_is_not_planned_without_a_role_arn" {
  command = plan

  variables {
    archive_bucket_id  = "example-cloud-hub-archive"
    alert_email        = "alerts@example.org"
    slack_workspace_id = "T0123456"
    slack_channel_id   = "C0123456"
    chatbot_role_arn   = ""
  }

  assert {
    condition     = length(aws_chatbot_slack_channel_configuration.alerts) == 0
    error_message = "Slack IDs without a chatbot_role_arn must not plan a Chatbot configuration; the role comes from bootstrap/, which CI cannot create"
  }

  # The email channel is unaffected -- this is a Chatbot gate, not a
  # module-wide one. Without this the assertion above would also pass if the
  # whole plan had quietly collapsed to nothing.
  assert {
    condition     = length(aws_sns_topic_subscription.email) == 1
    error_message = "the email subscription must still be planned; only Chatbot is gated on the role ARN"
  }
}

# The same configuration with no email is a topic with zero delivery paths --
# the exact state the alert-channel precondition exists to prevent. It is
# caught only because the precondition tests local.chatbot_enabled (which
# includes the role ARN) rather than the two Slack IDs on their own.
run "slack_without_a_role_arn_is_not_a_configured_channel" {
  command = plan

  variables {
    archive_bucket_id  = "example-cloud-hub-archive"
    alert_email        = ""
    slack_workspace_id = "T0123456"
    slack_channel_id   = "C0123456"
    chatbot_role_arn   = ""
  }

  expect_failures = [aws_sns_topic.alerts]
}

# The precondition lives on aws_sns_topic.alerts (an unconditional resource)
# precisely so it is evaluated even when the email subscription's count is 0.
# Placing it on the count-gated subscription instead would make it inert in
# exactly this case, letting a no-channel configuration ship silently.
run "no_channel_configured_fails_the_plan" {
  command = plan

  variables {
    archive_bucket_id  = "example-cloud-hub-archive"
    alert_email        = ""
    slack_workspace_id = ""
    slack_channel_id   = ""
  }

  expect_failures = [aws_sns_topic.alerts]
}
