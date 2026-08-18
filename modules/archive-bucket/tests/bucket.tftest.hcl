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

run "object_lock_enabled_at_creation" {
  command = plan

  assert {
    condition     = aws_s3_bucket.archive.object_lock_enabled == true
    error_message = "Object Lock must be enabled on the bucket"
  }

  assert {
    condition     = aws_s3_bucket_versioning.archive.versioning_configuration[0].status == "Enabled"
    error_message = "Object Lock requires versioning to be Enabled"
  }
}

run "no_default_retention_configuration" {
  command = plan

  # Spec 4.2: retention is applied after verification, never at upload.
  # A default retention rule would lock failed partial snapshots for 180
  # days and would require a checksum header on every upload.
  assert {
    condition     = length(aws_s3_bucket_object_lock_configuration.archive) == 0
    error_message = "the archive must NOT set a bucket default retention rule"
  }
}

run "no_lifecycle_rules_at_all" {
  command = plan

  # Spec 2.3: lifecycle expiration cannot reclaim storage in an Object Lock
  # bucket. It only adds delete markers while billing continues.
  assert {
    condition     = length(aws_s3_bucket_lifecycle_configuration.archive) == 0
    error_message = "the archive bucket must have no lifecycle configuration"
  }
}

run "private_encrypted_and_owner_enforced" {
  command = plan

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.archive.block_public_acls,
      aws_s3_bucket_public_access_block.archive.block_public_policy,
      aws_s3_bucket_public_access_block.archive.ignore_public_acls,
      aws_s3_bucket_public_access_block.archive.restrict_public_buckets,
    ])
    error_message = "all four public access block settings must be enabled"
  }

  assert {
    # `rule` on this resource is a SET, not a list, so it cannot be indexed
    # with `.rule[0]`. Confirmed against `tofu providers schema -json` while
    # implementing the log-bucket module, where the indexed form failed.
    condition = anytrue([
      for r in aws_s3_bucket_server_side_encryption_configuration.archive.rule :
      r.apply_server_side_encryption_by_default[0].sse_algorithm == "AES256"
    ])
    error_message = "archive must use SSE-S3, not KMS (spec 4)"
  }

  assert {
    condition = anytrue([
      for r in aws_s3_bucket_server_side_encryption_configuration.archive.rule :
      r.bucket_key_enabled == true
    ])
    error_message = "bucket keys must be enabled to reduce per-request cost"
  }

  assert {
    condition     = aws_s3_bucket_ownership_controls.archive.rule[0].object_ownership == "BucketOwnerEnforced"
    error_message = "object ownership must be bucket-owner-enforced so we own every replica"
  }
}

run "access_logs_go_to_the_separate_log_bucket" {
  command = plan

  assert {
    condition     = aws_s3_bucket_logging.archive.target_bucket == "example-archive-logs"
    error_message = "archive must log to the dedicated log bucket"
  }
  assert {
    condition     = aws_s3_bucket_logging.archive.target_prefix == "archive-access-logs/"
    error_message = "archive logs must land under the agreed prefix"
  }
}
