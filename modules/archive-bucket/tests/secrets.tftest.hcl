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
  bucket_name      = "example-cloud-hub-archive"
  log_bucket_id    = "example-archive-logs"
  log_prefix       = "archive-access-logs/"
  cleanup_role_arn = "arn:aws:iam::123456789012:role/cloud-hub-backup-cleanup"
}

run "secret_container_exists_without_a_value" {
  command = plan

  assert {
    condition     = aws_secretsmanager_secret.source_credentials.name == "cloud-hub-backup/source-credentials"
    error_message = "secret must use the agreed name so the runbook stays accurate"
  }

  # Recovery window of zero would make an accidental delete unrecoverable;
  # a long window means a recreate fails with "already scheduled for deletion".
  assert {
    condition     = aws_secretsmanager_secret.source_credentials.recovery_window_in_days == 7
    error_message = "recovery window should be 7 days"
  }
}
