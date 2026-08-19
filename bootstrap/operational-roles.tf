# Operational roles for the snapshot pipeline.
#
# These live in bootstrap rather than in the module that uses them because
# ci_apply holds no IAM write action at all -- a deliberate decision that
# closed a privilege-escalation path. A role declared in a CI-applied module
# fails at apply time with AccessDenied on iam:CreateRole.
#
# ARNs are constructed from names rather than read from resources so the
# policy documents render to fully-known JSON at plan time and stay testable.

locals {
  archive_arn       = "arn:aws:s3:::${var.archive_bucket_name}"
  source_secret_arn = "arn:aws:secretsmanager:${var.aws_region}:${var.account_id}:secret:${var.source_credentials_secret_name}-*"
  snapshot_objects  = "${local.archive_arn}/snapshots/*"
}

# --- runner: the EC2 instance that streams objects into the archive ---------

data "aws_iam_policy_document" "runner_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "runner" {
  # The 2i2c credentials. The runner reads them at run time; they are written
  # out-of-band by an operator and never pass through OpenTofu.
  statement {
    sid       = "ReadSourceCredentials"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [local.source_secret_arn]
  }

  # Write-only, and confined to the snapshot prefix. Deliberately no delete of
  # any kind: only the cleanup role may remove anything, so a bug in the copy
  # driver cannot destroy a prior snapshot.
  statement {
    sid    = "WriteSnapshotObjects"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:AbortMultipartUpload",
      "s3:ListMultipartUploadParts",
    ]
    resources = [local.snapshot_objects]
  }

  # rclone lists the destination to decide what to skip on a resumed run.
  statement {
    sid    = "ListArchiveBucket"
    effect = "Allow"
    actions = [
      "s3:ListBucket",
      "s3:ListBucketMultipartUploads",
    ]
    resources = [local.archive_arn]
  }
}

resource "aws_iam_role" "runner" {
  name               = "cloud-hub-backup-runner"
  description        = "EC2 instance role for the snapshot copy runner"
  assume_role_policy = data.aws_iam_policy_document.runner_assume.json
}

resource "aws_iam_role_policy" "runner" {
  name   = "snapshot-copy"
  role   = aws_iam_role.runner.id
  policy = data.aws_iam_policy_document.runner.json
}

# Lets Systems Manager manage the instance, so an operator can attach to a
# running copy instead of watching an opaque 12-hour job.
resource "aws_iam_role_policy_attachment" "runner_ssm" {
  role       = aws_iam_role.runner.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# --- cleanup: the only principal the archive bucket policy lets delete ------

data "aws_iam_policy_document" "cleanup_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.account_id}:root"]
    }
  }
}

data "aws_iam_policy_document" "cleanup" {
  # DeleteObjectVersion, not DeleteObject. In a versioned bucket the latter
  # only writes a delete marker, which reclaims nothing and keeps billing.
  statement {
    sid    = "DeleteSnapshotVersions"
    effect = "Allow"
    actions = [
      "s3:DeleteObjectVersion",
      "s3:ListBucketVersions",
    ]
    resources = [local.archive_arn, local.snapshot_objects]
  }
}

resource "aws_iam_role" "cleanup" {
  name               = "cloud-hub-backup-cleanup"
  description        = "The only principal the archive bucket policy permits to delete object versions"
  assume_role_policy = data.aws_iam_policy_document.cleanup_assume.json
}

resource "aws_iam_role_policy" "cleanup" {
  name   = "delete-expired-snapshots"
  role   = aws_iam_role.cleanup.id
  policy = data.aws_iam_policy_document.cleanup.json
}
