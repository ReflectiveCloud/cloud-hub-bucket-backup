terraform {
  required_version = "~> 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
}

# Object Lock is deliberately absent: S3 will not deliver server access logs
# to a bucket with Object Lock enabled.
resource "aws_s3_bucket" "logs" {
  bucket              = var.bucket_name
  object_lock_enabled = false
  tags                = var.tags
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

# Unlike the archive bucket, lifecycle expiry is correct here: there is no
# Object Lock, so expiration genuinely reclaims storage.
resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    id     = "expire-access-logs"
    status = "Enabled"

    filter {
      prefix = local.log_prefix
    }

    expiration {
      days = var.log_retention_days
    }
  }
}

locals {
  log_prefix = "archive-access-logs/"

  # Both ARNs are constructed from names so the rendered policy JSON is fully
  # known at plan time and therefore assertable. Referencing
  # aws_s3_bucket.logs.arn would make the whole document unknown.
  log_bucket_arn    = "arn:aws:s3:::${var.bucket_name}"
  source_bucket_arn = "arn:aws:s3:::${var.source_bucket_name}"
}
