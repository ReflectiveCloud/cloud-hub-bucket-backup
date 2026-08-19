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

  # NAME AGREEMENT ACROSS TWO ROOTS. Keep in step with
  # modules/copy-runner/network.tf's local.flow_log_group_name, which is what
  # actually creates this log group; nothing here can read it, because the two
  # roots do not share state. Three things are scoped to this exact name: the
  # delivery role's policy below, ci_apply's logs grant in main.tf, and the
  # module's aws_cloudwatch_log_group. A rename in one place and not the others
  # produces a role that can write nowhere and a flow log whose delivery status
  # goes to FAILED -- visible only in the flow log's own status field, long
  # after a clean apply.
  #
  # The module builds it as "/aws/vpc/flow-logs/${var.name_prefix}-runner" and
  # name_prefix defaults to cloud-hub-backup, so the two agree at the default.
  flow_log_group_name = "/aws/vpc/flow-logs/cloud-hub-backup-runner"

  # CreateLogStream and PutLogEvents both authorise against the LOG-STREAM
  # resource type, not the log group (verified against AWS's service
  # authorization reference for CloudWatch Logs, where log-stream's ARN format
  # is log-group:${LogGroupName}:log-stream:${LogStreamName}). Naming the bare
  # log-group ARN here would grant the delivery role nothing it can use.
  flow_log_streams_arn = "arn:aws:logs:${var.aws_region}:${var.account_id}:log-group:${local.flow_log_group_name}:log-stream:*"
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

# An instance profile is an IAM resource, so it lives here rather than in
# modules/copy-runner: ci_apply holds no IAM write action, and granting
# iam:CreateInstanceProfile would contradict the rule that bootstrap owns all
# IAM (see the IAM read-only statement in main.tf). ci_apply already holds
# iam:GetInstanceProfile on instance-profile/cloud-hub-backup-* so it can
# refresh this resource in state without being able to create it.
#
# No `tags` argument: unlike modules/copy-runner (applied by ci_apply, whose
# EC2/logs/SSM grants are conditioned on the Project tag), bootstrap is
# applied directly by an administrator and none of its sibling resources in
# this file -- aws_iam_role.runner, aws_iam_role.cleanup, aws_iam_role.flow_logs
# -- carry a tags argument either. There is no local.tags in this root to
# reference.
resource "aws_iam_instance_profile" "runner" {
  name = "cloud-hub-backup-runner"
  role = aws_iam_role.runner.name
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

# --- flow-log delivery: the runner VPC's audit trail ------------------------
#
# WHY THIS ROLE EXISTS. modules/copy-runner carried a
# #trivy:ignore:AVD-AWS-0178 suppression whose justification was factually
# wrong: it claimed the 51 TB never crossed an ENI a flow log would observe.
# An S3 Gateway Endpoint has no ENI of its own -- the prefix-list route only
# changes which route entry sends the traffic, not which interface it leaves
# from -- so every byte is recorded on the runner instance's own ENI, and Flow
# Logs record ENI traffic regardless of route. The real state of affairs was
# that a VPC holding credentials to 51 TB of production data, with egress open
# to 0.0.0.0/0 on 443, had no audit trail at all during exactly the window it
# held them. This role, plus the log group and aws_flow_log in the module,
# closes that; the suppression is gone.
#
# WHY IT IS HERE AND NOT IN THE MODULE. Same reason as the two roles above:
# ci_apply holds no IAM write action, so an aws_iam_role declared in a
# CI-applied module fails at apply time with AccessDenied on iam:CreateRole.
# The module receives only the constructed ARN through a variable, exactly the
# way modules/archive-bucket receives cleanup_role_arn.
#
# COST, since "enable flow logs" reads like it should be expensive on a 51 TB
# transfer and is not: CloudWatch Logs bills flow logs per GB of log data
# INGESTED, and a flow log record is emitted once per flow per aggregation
# window (the module sets the 10-minute window), not once per byte or packet.
# rclone moves the bulk over a small number of long-lived HTTPS connections,
# so a ~12-hour run produces on the order of hundreds to low thousands of
# records -- megabytes of log data. The module's 30-day retention bounds
# storage. This is cheap because of the record count of an almost-always-idle
# VPC, NOT because endpoint traffic escapes logging.
data "aws_iam_policy_document" "flow_logs_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }

    # NO aws:SourceAccount / aws:SourceArn CONDITION, and unlike the Chatbot
    # role's the reason is not that AWS fails to populate the keys -- AWS does
    # document them for flow-log delivery roles. It is left off deliberately
    # and recorded here as a minor to revisit, rather than added blind:
    #
    #   * the confused-deputy vector barely exists for this role. To make VPC
    #     Flow Logs assume it, a caller must CREATE a flow log naming it, and
    #     ec2:CreateFlowLogs plus iam:PassRole on cloud-hub-backup-* are both
    #     needed in THIS account to do that -- there is no cross-account
    #     caller to confuse;
    #   * what the role can do if assumed is one log group's log streams,
    #     nothing else;
    #   * and a condition on a key the service does not populate the way the
    #     policy expects denies delivery SILENTLY -- flow logs report it in
    #     their own LogDeliveryStatus field, not as an apply error. This repo
    #     has been bitten twice by conditions that passed every structural
    #     test and denied a real call.
    #
    # Add it with aws:SourceAccount = this account and ArnLike aws:SourceArn =
    # arn:aws:ec2:<region>:<account>:vpc-flow-log/*, and then verify against a
    # live flow log that records actually arrive. A passing plan proves nothing.
  }
}

data "aws_iam_policy_document" "flow_logs" {
  # Exactly what delivery needs to write, and nothing that lets the delivery
  # role choose where it writes.
  #
  # AWS's own example policy for this role also lists logs:CreateLogGroup,
  # logs:DescribeLogGroups and logs:DescribeLogStreams, on "*". All three are
  # deliberately absent:
  #
  #   * CreateLogGroup would let the delivery role create log groups anywhere
  #     in the account. The group is created by the module, as a resource under
  #     OpenTofu's management with a retention policy attached -- a group
  #     conjured by the delivery service would have neither.
  #   * The two Describes are enumeration, which delivery into a group it was
  #     handed by ARN does not need.
  #
  # If a flow log ever reports an access error in its LogDeliveryStatus, add
  # logs:DescribeLogStreams on local.flow_log_streams_arn first -- do NOT
  # widen this to "*", and do not add CreateLogGroup.
  statement {
    sid    = "DeliverRunnerFlowLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = [local.flow_log_streams_arn]
  }
}

resource "aws_iam_role" "flow_logs" {
  name               = "cloud-hub-backup-flow-logs"
  description        = "Assumed by VPC Flow Logs to deliver the runner VPC's records to CloudWatch Logs"
  assume_role_policy = data.aws_iam_policy_document.flow_logs_assume.json
}

resource "aws_iam_role_policy" "flow_logs" {
  name   = "deliver-flow-logs"
  role   = aws_iam_role.flow_logs.id
  policy = data.aws_iam_policy_document.flow_logs.json
}
