data "aws_iam_policy_document" "archive" {
  # Guard rail against irreversible misconfiguration. COMPLIANCE retention
  # cannot be shortened or removed by anyone, including the root user, so a
  # typo turning 180 into 1800 would lock ~51 TB for five years. This deny
  # makes such a request fail rather than succeed permanently.
  statement {
    sid    = "DenyExcessiveRetention"
    effect = "Deny"

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    actions   = ["s3:PutObjectRetention"]
    resources = ["${local.bucket_arn}/*"]

    condition {
      test     = "NumericGreaterThan"
      variable = "s3:object-lock-remaining-retention-days"
      values   = [tostring(var.max_retention_days)]
    }
  }

  # Only the cleanup role may remove versions. aws:PrincipalArn resolves to
  # the role ARN for assumed-role sessions, so this covers every session of
  # that role without enumerating them.
  statement {
    sid    = "DenyDeleteExceptCleanupRole"
    effect = "Deny"

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    actions = [
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
    ]

    resources = ["${local.bucket_arn}/*"]

    condition {
      test     = "ArnNotEquals"
      variable = "aws:PrincipalArn"
      values   = [var.cleanup_role_arn]
    }
  }

  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    actions   = ["s3:*"]
    resources = [local.bucket_arn, "${local.bucket_arn}/*"]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "archive" {
  bucket = aws_s3_bucket.archive.id
  policy = data.aws_iam_policy_document.archive.json

  # Attach only once the bucket is closed to the public.
  depends_on = [aws_s3_bucket_public_access_block.archive]
}
