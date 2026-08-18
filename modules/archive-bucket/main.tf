terraform {
  required_version = "~> 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
}

# Object Lock is enabled here and can never be disabled afterward.
resource "aws_s3_bucket" "archive" {
  bucket              = var.bucket_name
  object_lock_enabled = true
  tags                = var.tags
}

resource "aws_s3_bucket_versioning" "archive" {
  bucket = aws_s3_bucket.archive.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Deliberately declared with count = 0.
#
# Spec 4.2: setting a bucket default retention would (a) require a
# Content-MD5 or checksum header on every upload, and (b) lock failed
# partial snapshots for 180 days as unremovable garbage. Retention is
# instead applied by the pipeline after verification succeeds.
#
# The resource is declared so the test suite can assert its absence, and so
# that a future engineer adding a rule has to delete this comment first.
resource "aws_s3_bucket_object_lock_configuration" "archive" {
  count  = 0
  bucket = aws_s3_bucket.archive.id
}

# Also declared with count = 0.
#
# Spec 2.3: in an Object Lock bucket, an Expiration action adds a delete
# marker rather than freeing storage, and S3 takes no action on noncurrent
# versions that have Object Lock applied. A lifecycle rule here would hide
# snapshots while billing for every byte, indefinitely. Cleanup is done by
# explicit DeleteObjectVersion behind a three-condition gate.
resource "aws_s3_bucket_lifecycle_configuration" "archive" {
  count  = 0
  bucket = aws_s3_bucket.archive.id
}

resource "aws_s3_bucket_public_access_block" "archive" {
  bucket                  = aws_s3_bucket.archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "archive" {
  bucket = aws_s3_bucket.archive.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# SSE-S3 rather than KMS: Object Lock does not protect against losing a KMS
# key, and a CMK would add per-request cost across ~51 TB in exchange for
# control this archive does not need.
#
# trivy AVD-AWS-0132 ("S3 encryption should use Customer Managed Keys") is the
# generic form of the advice this comment deliberately declines. Suppressed
# rather than silenced globally, so the exception is visible at the resource
# it applies to and a NEW unencrypted bucket elsewhere would still fail.
#trivy:ignore:AVD-AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "archive" {
  bucket = aws_s3_bucket.archive.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_logging" "archive" {
  bucket        = aws_s3_bucket.archive.id
  target_bucket = var.log_bucket_id
  target_prefix = var.log_prefix
}

locals {
  snapshot_prefix = "snapshots/"

  # Constructed from the name rather than read from the resource, so the
  # bucket policy in policy.tf renders to fully-known JSON at plan time and
  # its deny statements can be asserted without applying anything.
  bucket_arn = "arn:aws:s3:::${var.bucket_name}"
}
