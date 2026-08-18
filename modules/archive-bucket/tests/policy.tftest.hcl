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

run "exactly_three_denies_with_expected_sids" {
  command = plan

  assert {
    condition = length([
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement : s
      if s.Effect == "Deny"
    ]) == 3
    error_message = "expected exactly three deny statements and no more"
  }

  assert {
    condition = toset([
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement : s.Sid
      ]) == toset([
      "DenyExcessiveRetention",
      "DenyDeleteExceptCleanupRole",
      "DenyInsecureTransport",
    ])
    error_message = "deny statement SIDs do not match the three expected"
  }
}

run "retention_cap_is_exactly_the_configured_ceiling" {
  command = plan

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement :
      s.Condition.NumericGreaterThan["s3:object-lock-remaining-retention-days"]
      if s.Sid == "DenyExcessiveRetention"
    ][0] == "200"
    error_message = "retention cap must be exactly max_retention_days"
  }

  # A single-action statement renders Action as a string, not a list.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement :
      s.Action if s.Sid == "DenyExcessiveRetention"
    ][0] == "s3:PutObjectRetention"
    error_message = "the retention cap must deny s3:PutObjectRetention"
  }
}

run "deletes_denied_except_cleanup_role" {
  command = plan

  # Two actions, so Action renders as a list here.
  assert {
    condition = toset([
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement :
      s.Action if s.Sid == "DenyDeleteExceptCleanupRole"
    ][0]) == toset(["s3:DeleteObject", "s3:DeleteObjectVersion"])
    error_message = "both delete actions must be denied"
  }

  # ArnNotEquals on aws:PrincipalArn, rather than NotPrincipal, which is
  # notoriously easy to get wrong.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement :
      s.Condition.ArnNotEquals["aws:PrincipalArn"]
      if s.Sid == "DenyDeleteExceptCleanupRole"
    ][0] == "arn:aws:iam::123456789012:role/cloud-hub-backup-cleanup"
    error_message = "the cleanup role must be the only exempted principal"
  }
}

run "insecure_transport_denied" {
  command = plan

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement :
      tostring(s.Condition.Bool["aws:SecureTransport"])
      if s.Sid == "DenyInsecureTransport"
    ][0] == "false"
    error_message = "non-TLS access must be denied"
  }
}
