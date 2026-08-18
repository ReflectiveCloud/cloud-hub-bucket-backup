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
  bucket_name        = "example-archive-logs"
  source_bucket_name = "example-archive"
  account_id         = "123456789012"
}

run "log_bucket_must_not_have_object_lock" {
  command = plan

  # S3 refuses to deliver server access logs to an Object Lock bucket.
  assert {
    condition     = aws_s3_bucket.logs.object_lock_enabled == false
    error_message = "log bucket must not enable Object Lock or log delivery will fail"
  }
}

run "log_bucket_is_private_and_encrypted" {
  command = plan

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.logs.block_public_acls,
      aws_s3_bucket_public_access_block.logs.block_public_policy,
      aws_s3_bucket_public_access_block.logs.ignore_public_acls,
      aws_s3_bucket_public_access_block.logs.restrict_public_buckets,
    ])
    error_message = "all four public access block settings must be enabled"
  }

  assert {
    # aws_s3_bucket_server_side_encryption_configuration's `rule` block is a
    # set (unlike aws_s3_bucket_lifecycle_configuration's `rule`, which is a
    # list), so it cannot be indexed by number -- hence the `for` expression
    # rather than `.rule[0]`.
    condition = anytrue([
      for r in aws_s3_bucket_server_side_encryption_configuration.logs.rule :
      r.apply_server_side_encryption_by_default[0].sse_algorithm == "AES256"
    ])
    error_message = "log bucket must use SSE-S3"
  }
}

run "logging_service_grant_is_scoped" {
  command = plan

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.logs.json).Statement :
      s.Principal.Service if s.Sid == "AllowS3LogDelivery"
    ][0] == "logging.s3.amazonaws.com"
    error_message = "policy must grant exactly the S3 logging service principal"
  }

  # Without SourceAccount, another account's bucket of the same name could
  # deliver logs here. Both conditions are load-bearing.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.logs.json).Statement :
      s.Condition.StringEquals["aws:SourceAccount"] if s.Sid == "AllowS3LogDelivery"
    ][0] == "123456789012"
    error_message = "logging grant must be scoped to this account by aws:SourceAccount"
  }
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.logs.json).Statement :
      s.Condition.ArnLike["aws:SourceArn"] if s.Sid == "AllowS3LogDelivery"
    ][0] == "arn:aws:s3:::example-archive"
    error_message = "logging grant must be scoped to the source bucket by aws:SourceArn"
  }
}

run "logs_expire_so_they_do_not_accrue_forever" {
  command = plan

  assert {
    condition     = aws_s3_bucket_lifecycle_configuration.logs.rule[0].expiration[0].days == 90
    error_message = "access logs should expire after the configured retention"
  }
}
