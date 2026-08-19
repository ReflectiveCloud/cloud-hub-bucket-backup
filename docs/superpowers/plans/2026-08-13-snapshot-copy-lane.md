# Snapshot Copy Lane Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build everything needed to copy ~51 TB from the 2i2c source buckets into the archive bucket by hand, correctly and resumably, so that a later plan can wrap it in verification and orchestration.

**Architecture:** Two operational IAM roles in `bootstrap/` (admin-applied, because CI holds no IAM write action), a minimal VPC whose only purpose is to give an EC2 runner an S3 Gateway Endpoint, a launch template and SSM document for that runner, and a Python copy driver that generates an `rclone` config from a Secrets Manager value and streams source objects into a dated snapshot prefix.

**Tech Stack:** OpenTofu 1.11.4, AWS provider `~> 5.90`, `tofu test` with a credential-skipping real provider, Python 3.13 + pytest 9.x, `rclone`, AWS Systems Manager.

**Source spec:** [`../specs/2026-08-13-glacier-deep-archive-backup-design.md`](../specs/2026-08-13-glacier-deep-archive-backup-design.md)
**Predecessor:** [`2026-08-13-archive-foundation.md`](2026-08-13-archive-foundation.md) — complete, 9 tasks, final review passed.

**Scope boundary.** This plan delivers a copy you can run and re-run by hand. It does **not** build verification, the Object Lock retention pass, the cleanup gate, Step Functions orchestration, the remaining alarms, S3 Inventory, the EventBridge reminder, or the restore drill. Those are Plan 2b. Two roles this plan does not create — `cloud-hub-backup-batch-ops` and `cloud-hub-backup-states` — belong to 2b, where they are first used; creating them here would mean inventing permissions for callers that do not exist yet.

## Global Constraints

Every task's requirements implicitly include this section.

- **This repository is PUBLIC.** No credential and no AWS account ID in any tracked file. `123456789012` is AWS's documentation placeholder and the only allowlisted 12-digit value.
- **Nothing secret may enter OpenTofu state.** `aws_secretsmanager_secret_version` is a forbidden resource type, enforced by `tests/test_repo_safety.py`.
- **Region:** `us-west-2`. **Archive bucket:** admin-created; CI can never create it.
- **`bootstrap/` owns all IAM.** `ci_apply` holds no IAM write action whatsoever. Any role declared in a CI-applied module fails at apply time with `AccessDenied` on `iam:CreateRole`. New roles go in `bootstrap/`.
- **Tests must pass with no AWS credentials.** Every `.tftest.hcl` declares a real `provider "aws"` with static dummy keys and `skip_credentials_validation`, `skip_requesting_account_id`, `skip_metadata_api_check` all `true`. **Never `mock_provider`** — it fakes data-source outputs, so a policy document's `json` returns a random string and every policy assertion fails.
- **Policy documents derive ARNs from names, never resource attributes.** One unknown value renders the whole document unassertable at plan time.
- **Assert on policy structure, not substrings.** Use `jsondecode()` and compare operator and value together.
- **The binary is `tofu`, not `terraform`.** `terraform` is not installed.
- **Never run a bare `tofu plan` or bare `tofu init` in `bootstrap/` or `envs/prod/`.** Both reach AWS on the target machine. Use `tofu init -backend=false` for validation.
- **Never run `git checkout` on `docs/superpowers/plans/**` or anything under `.superpowers/`.** The controller edits those between dispatches and the edits may be uncommitted.
- **Commit provider lock files.** `.terraform.lock.hcl` is tracked deliberately; the account-ID scanner skips it.
- **`trivy` is installed** and `pre-commit run --all-files` must pass with no `SKIP=`.
- **Snapshot prefix format:** `snapshots/<YYYY-MM>/<source-bucket>/<original-key>`. A retry **must reuse the same prefix** — objects already written incur Deep Archive's 180-day minimum whether kept or not, so retrying into a fresh prefix orphans them and bills ~6 months for nothing.

---

## File Structure

| Path | Responsibility |
| --- | --- |
| `bootstrap/operational-roles.tf` | The runner and cleanup roles. Separate file from `main.tf`, which is already ~700 lines of CI-role policy. |
| `bootstrap/tests/operational_roles.tftest.hcl` | Asserts the two roles' trust and permission boundaries |
| `modules/copy-runner/network.tf` | VPC, public subnet, IGW, route table, **S3 Gateway Endpoint**, security group |
| `modules/copy-runner/compute.tf` | Launch template, instance profile |
| `modules/copy-runner/ssm.tf` | SSM document that runs the copy driver |
| `modules/copy-runner/variables.tf`, `outputs.tf` | Module interface |
| `modules/copy-runner/tests/network.tftest.hcl` | Asserts the Gateway Endpoint is routed, **no NAT gateway exists**, and the runner accepts no inbound traffic |
| `modules/copy-runner/tests/compute.tftest.hcl` | Asserts IMDSv2 is required, the instance profile carries the runner role, and the SSM document targets the right bucket |
| `scripts/__init__.py` | Empty. Makes `scripts` importable as a package so pytest can `from scripts.x import y`. |
| `scripts/rclone_config.py` | Builds an `rclone.conf` from the secret payload. Pure function, no I/O. |
| `scripts/copy_driver.py` | Fetches the secret, writes the config, invokes `rclone`, reports |
| `tests/test_rclone_config.py` | Config generation, including the two-remote shape |
| `tests/test_copy_driver.py` | Argument construction, prefix discipline, resumability |
| `docs/runbook-snapshot.md` | How a human performs a snapshot end to end |

---

## Task 1: Operational IAM roles

**Files:**
- Create: `bootstrap/operational-roles.tf`
- Create: `bootstrap/tests/operational_roles.tftest.hcl`
- Modify: `bootstrap/variables.tf` (add `source_credentials_secret_name`)
- Modify: `bootstrap/outputs.tf` (add two role ARNs)
- Modify: `bootstrap/main.tf` (TODO block: 3 of 5 done)

**Interfaces:**
- Consumes: `var.account_id`, `var.archive_bucket_name` from `bootstrap/variables.tf`.
- Produces: outputs `runner_role_arn` and `cleanup_role_arn` (both `string`). Role names are exactly `cloud-hub-backup-runner` and `cloud-hub-backup-cleanup`. Task 5 and `envs/prod` consume the runner ARN; the archive bucket policy already names the cleanup ARN by construction.

Why these two and not four: the cleanup role is the **only** principal the archive bucket policy permits to delete an object version, so until it exists nothing can be removed from the archive at all — including the probe object the foundation plan warns about. The runner role is what actually writes the snapshot. `batch-ops` and `states` have no caller until Plan 2b.

- [ ] **Step 1: Write the failing test**

Create `bootstrap/tests/operational_roles.tftest.hcl`:

```hcl
# Real provider, deliberately not mock_provider: mock_provider fakes
# data-source outputs, so a policy document's `json` comes back as a random
# string and every assertion below fails.
provider "aws" {
  region                      = "us-west-2"
  access_key                  = "testonly"
  secret_key                  = "testonly"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variables {
  github_repository              = "ReflectiveCloud/cloud-hub-bucket-backup"
  account_id                     = "123456789012"
  archive_bucket_name            = "example-cloud-hub-archive"
  source_credentials_secret_name = "cloud-hub-backup/source-credentials"
}

run "runner_can_write_snapshots_but_not_delete_them" {
  command = plan

  assert {
    condition = toset([
      for s in jsondecode(data.aws_iam_policy_document.runner.json).Statement :
      s.Sid
    ]) == toset(["ReadSourceCredentials", "WriteSnapshotObjects", "ListArchiveBucket"])
    error_message = "runner policy must contain exactly those three statements"
  }

  # The runner writes; only the cleanup role may delete. If the runner could
  # delete, a bug in the copy driver could destroy a prior snapshot.
  assert {
    condition     = !can(regex("s3:Delete", data.aws_iam_policy_document.runner.json))
    error_message = "the runner must hold no delete permission of any kind"
  }

  # Scoped to the snapshot prefix, so the runner cannot write elsewhere in the
  # bucket -- notably not over the manifest or a report a later plan adds.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.runner.json).Statement :
      s.Resource if s.Sid == "WriteSnapshotObjects"
    ][0] == "arn:aws:s3:::example-cloud-hub-archive/snapshots/*"
    error_message = "runner writes must be confined to the snapshots/ prefix"
  }

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.runner.json).Statement :
      s.Resource if s.Sid == "ReadSourceCredentials"
    ][0] == "arn:aws:secretsmanager:us-west-2:123456789012:secret:cloud-hub-backup/source-credentials-*"
    error_message = "runner may read only this project's credential secret"
  }
}

run "runner_is_assumable_only_by_ec2" {
  command = plan

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.runner_assume.json).Statement :
      s.Principal.Service
    ][0] == "ec2.amazonaws.com"
    error_message = "the runner role is an instance role and nothing else may assume it"
  }
}

# The flow-log delivery role. It exists because modules/copy-runner's
# AVD-AWS-0178 suppression rested on a false claim -- a Gateway Endpoint has no
# ENI, so the 51 TB is recorded on the runner's own interface and flow logs
# were never exempt -- and the VPC therefore had no audit trail at all while an
# instance held credentials to the whole archive.
run "flow_log_role_is_assumable_only_by_the_flow_logs_service" {
  command = plan

  # A service principal, not an account and not a wildcard. This role can write
  # into the audit trail, so anything else able to assume it could also forge
  # or flood the record that is supposed to describe them.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.flow_logs_assume.json).Statement :
      s.Principal.Service
    ][0] == "vpc-flow-logs.amazonaws.com"
    error_message = "only the VPC Flow Logs service principal may assume the delivery role"
  }

  # ci_apply's iam:PassRole is scoped to cloud-hub-backup-*, and envs/prod
  # constructs this ARN by name rather than reading bootstrap's state. Renaming
  # the role without renaming it there hands the flow-logs service a role that
  # does not exist -- an apply that succeeds and a log group that stays empty.
  assert {
    condition     = aws_iam_role.flow_logs.name == "cloud-hub-backup-flow-logs"
    error_message = "the delivery role name must stay cloud-hub-backup-flow-logs: the PassRole scope and the ARN envs/prod constructs both depend on it"
  }
}

run "flow_log_role_can_only_write_this_project_s_log_streams" {
  command = plan

  # Set equality, not containment. logs:CreateLogGroup in particular must never
  # appear: the group is an OpenTofu-managed resource with a retention policy,
  # and a delivery role able to create groups could make untracked ones
  # anywhere in the account.
  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.flow_logs.json).Statement :
      s.Action if try(s.Sid, "") == "DeliverRunnerFlowLogs"
      ][0]])) == toset([
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ])
    error_message = "the delivery role holds exactly CreateLogStream and PutLogEvents; CreateLogGroup and the Describes AWS's example policy adds are deliberately absent"
  }

  # CreateLogStream and PutLogEvents authorise against the LOG-STREAM resource
  # type, whose ARN is the group ARN plus :log-stream:. Naming the bare log
  # group here would grant the role nothing usable, and the failure would show
  # up only as an empty log group after a run.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.flow_logs.json).Statement :
      s.Resource if try(s.Sid, "") == "DeliverRunnerFlowLogs"
    ][0] == "arn:aws:logs:us-west-2:123456789012:log-group:/aws/vpc/flow-logs/cloud-hub-backup-runner:log-stream:*"
    error_message = "the delivery role must be scoped to the log streams of this project's own flow-log group, by the same literal name modules/copy-runner creates"
  }
}

# Task 5 of the snapshot-copy-lane plan: the instance profile has to live
# here, beside the role it wraps, because ci_apply holds no IAM write action
# and iam:CreateInstanceProfile would reopen the escalation path that removing
# every other IAM write closed. modules/copy-runner only ever reads its ARN.
run "runner_instance_profile_wraps_the_runner_role" {
  command = plan

  assert {
    condition     = aws_iam_instance_profile.runner.name == "cloud-hub-backup-runner"
    error_message = "the instance profile name must stay cloud-hub-backup-runner: ci_apply's iam:GetInstanceProfile grant and the ARN modules/copy-runner is handed both depend on it"
  }

  assert {
    condition     = aws_iam_instance_profile.runner.role == aws_iam_role.runner.name
    error_message = "the instance profile must wrap the runner role, not some other role"
  }
}

run "cleanup_can_delete_versions_and_nothing_else" {
  command = plan

  assert {
    condition = toset([
      for s in jsondecode(data.aws_iam_policy_document.cleanup.json).Statement :
      s.Action if s.Sid == "DeleteSnapshotVersions"
    ][0]) == toset(["s3:DeleteObjectVersion", "s3:ListBucketVersions"])
    error_message = "cleanup holds exactly the two actions it needs"
  }

  # s3:DeleteObject (without Version) only adds a delete marker, which in a
  # versioned bucket reclaims nothing while continuing to bill.
  assert {
    condition     = !can(regex("\"s3:DeleteObject\"", data.aws_iam_policy_document.cleanup.json))
    error_message = "cleanup must delete versions, not create delete markers"
  }
}
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
cd bootstrap && tofu test
```

Expected: FAIL — `data.aws_iam_policy_document.runner` and friends do not exist, and `source_credentials_secret_name` is an undeclared variable.

- [ ] **Step 3: Add the variable**

Append to `bootstrap/variables.tf`:

```hcl
variable "source_credentials_secret_name" {
  type        = string
  description = <<-EOT
    Name of the Secrets Manager secret holding the 2i2c read credentials. The
    runner role is granted read on exactly this secret. Must match the value
    created by the archive-bucket module, which is
    cloud-hub-backup/source-credentials.
  EOT
  default     = "cloud-hub-backup/source-credentials"
}
```

- [ ] **Step 4: Write the roles**

Create `bootstrap/operational-roles.tf`:

```hcl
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
```

- [ ] **Step 5: Add the outputs**

Append to `bootstrap/outputs.tf`:

```hcl
output "runner_role_arn" {
  value       = aws_iam_role.runner.arn
  description = "Instance role for the copy runner. Passed to the copy-runner module."
}

output "cleanup_role_arn" {
  value       = aws_iam_role.cleanup.arn
  description = <<-EOT
    The only principal the archive bucket policy permits to delete object
    versions. envs/prod constructs this same ARN from the account ID rather
    than reading it here, because the two roots do not share state.
  EOT
}
```

- [ ] **Step 6: Update the TODO block in `bootstrap/main.tf`**

Find the block headed `The operational roles belong HERE, in bootstrap. 1 of 5 done, 4 TODO.` Change the count to `3 of 5 done, 2 TODO`, mark the runner and cleanup roles as implemented in `operational-roles.tf`, and leave `cloud-hub-backup-batch-ops` and `cloud-hub-backup-states` listed as pending with a note that they belong to the plan that first uses them.

- [ ] **Step 7: Run the tests to verify they pass**

```bash
cd bootstrap && tofu init -backend=false && tofu test
```

Expected: the three new runs pass alongside the existing ones. Report the new total.

- [ ] **Step 8: Prove the delete guard is not vacuous**

```bash
cd bootstrap && sed -i.bak 's/"s3:AbortMultipartUpload",/"s3:AbortMultipartUpload", "s3:DeleteObject",/' operational-roles.tf && tofu test; mv operational-roles.tf.bak operational-roles.tf
```

Expected: FAIL on `the runner must hold no delete permission of any kind`. Then restore and confirm green:

```bash
cd bootstrap && tofu test && git diff --stat bootstrap/operational-roles.tf
```

Expected: tests pass and `git diff` reports no change.

- [ ] **Step 9: Commit**

```bash
tofu fmt -recursive && git add bootstrap/ && git commit -m "feat: add runner and cleanup operational roles

Both live in bootstrap because ci_apply holds no IAM write action, so a
role declared in a CI-applied module fails with AccessDenied.

The runner writes only under snapshots/ and holds no delete permission of
any kind, so a bug in the copy driver cannot destroy a prior snapshot. The
cleanup role holds DeleteObjectVersion rather than DeleteObject, because in
a versioned bucket the latter only writes a delete marker that reclaims
nothing while continuing to bill.

Until now the cleanup role did not exist, which meant the archive bucket
policy permitted deletion by nobody at all."
```

---

## Task 2: Runner network

**Files:**
- Create: `modules/copy-runner/network.tf`
- Create: `modules/copy-runner/variables.tf`
- Create: `modules/copy-runner/outputs.tf`
- Create: `modules/copy-runner/tests/network.tftest.hcl`

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: outputs `subnet_id` (`string`), `security_group_id` (`string`), `vpc_id` (`string`). Task 5 consumes all three.
- Input variables: `name_prefix` (`string`, default `"cloud-hub-backup"`), `vpc_cidr` (`string`, default `"10.60.0.0/24"`), `aws_region` (`string`), `tags` (`map(string)`, default `{}`).

**The Gateway Endpoint is the single most consequential resource in this plan.** Routing 51 TB through a NAT Gateway instead would cost roughly $2,304 per run in data processing charges. With the endpoint it is $0. The test asserts a NAT gateway does not exist, because "we didn't add one" is not a property anyone can see later.

- [ ] **Step 1: Write the failing test**

Create `modules/copy-runner/tests/network.tftest.hcl`:

```hcl
provider "aws" {
  region                      = "us-west-2"
  access_key                  = "testonly"
  secret_key                  = "testonly"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variables {
  aws_region = "us-west-2"

  # 123456789012 is AWS's documentation placeholder. This repo is public and a
  # pytest guard fails the build on any other 12-digit run in a tracked file.
  flow_log_role_arn = "arn:aws:iam::123456789012:role/cloud-hub-backup-flow-logs"

  # Required by Task 5's compute.tf and ssm.tf, which this file's runs also
  # plan through (every resource in the module, not just network.tf's). Not
  # exercised by any assertion below -- just needed for the plan to succeed.
  runner_instance_profile_arn    = "arn:aws:iam::123456789012:instance-profile/cloud-hub-backup-runner"
  archive_bucket_name            = "example-cloud-hub-archive"
  source_credentials_secret_name = "cloud-hub-backup/source-credentials"
}

# Task 5 added compute.tf's data "aws_ssm_parameter" "al2023_arm64", which
# every plan in this root now evaluates, including the runs below that only
# assert on network.tf resources. It is a genuine SSM GetParameter call, so
# without this override every run here fails with UnrecognizedClientException
# instead of the assertions actually being exercised.
override_data {
  target = data.aws_ssm_parameter.al2023_arm64
  values = {
    value = "ami-000000000000000ff"
  }
}

run "s3_gateway_endpoint_exists_and_is_routed" {
  command = plan

  # Both aws_route_table.runner.id and aws_vpc_endpoint.s3.id are
  # provider-assigned and therefore unknown at plan time -- and OpenTofu
  # 1.11.4 never resolves an `unknown == unknown` comparison to a concrete
  # true, even when both sides are literally the same expression (verified:
  # `aws_route_table.runner.id == aws_route_table.runner.id` alone still
  # errors "Unknown condition run"). Without overriding them to known
  # literals here, the wiring assertions below could not be evaluated at
  # all, for a correctly-wired config or a misdirected one alike.
  override_resource {
    target = aws_route_table.runner
    values = {
      id = "rtb-0000000000000aaaa"
    }
  }

  override_resource {
    target = aws_vpc_endpoint.s3
    values = {
      id = "vpce-0000000000000aaaa"
    }
  }

  assert {
    condition     = aws_vpc_endpoint.s3.vpc_endpoint_type == "Gateway"
    error_message = "the S3 endpoint must be a Gateway endpoint; an Interface endpoint bills per GB"
  }

  assert {
    condition     = aws_vpc_endpoint.s3.service_name == "com.amazonaws.us-west-2.s3"
    error_message = "endpoint must target S3 in the runner's region"
  }

  # An endpoint that exists but is not associated with the subnet's route
  # table does nothing, and the traffic silently takes the default route.
  #
  # Asserted against the actual wiring (which route table, which endpoint),
  # not against length(). Without count/for_each this resource reference is
  # a singleton object, and length() of an object counts its *attributes*
  # (3, matching this resource type's own schema), not instances -- it can
  # never be made to fail this way. A hard-coded count = 1 would "fix" the
  # symptom but make the assertion tautologically true on the resource's
  # mere presence, so a route_table_id typo pointing at the wrong route
  # table -- the actual $2,304-per-run failure mode -- would still pass.
  assert {
    condition     = aws_vpc_endpoint_route_table_association.s3.route_table_id == aws_route_table.runner.id
    error_message = "the S3 endpoint must be associated with the route table the runner's subnet actually uses"
  }

  assert {
    condition     = aws_vpc_endpoint_route_table_association.s3.vpc_endpoint_id == aws_vpc_endpoint.s3.id
    error_message = "the association must target the S3 gateway endpoint"
  }
}

run "no_nat_gateway_anywhere" {
  command = plan

  # 51 TB through a NAT Gateway is about $2,304 per run in processing charges.
  # This assertion is the guard against someone adding one to "fix" networking.
  assert {
    condition     = length(aws_nat_gateway.this) == 0
    error_message = "there must be no NAT gateway: 51 TB through one costs ~$2,304 per run"
  }
}

run "flow_log_group_is_retained_rather_than_kept_forever" {
  command = plan

  # No override_resource in this run, deliberately: both values below are
  # literals in the configuration, so they are known at plan time. Overriding
  # the resource to make them "known" would be asserting against the override.
  assert {
    condition     = aws_cloudwatch_log_group.flow_logs.retention_in_days == 30
    error_message = "the flow-log group must set a retention: the CloudWatch default is Never Expire, which bills for an idle VPC's records forever"
  }

  # The delivery role's policy in bootstrap and ci_apply's logs grant are both
  # scoped to this literal path, in a root that does not share state with this
  # one. A rename here alone produces a flow log that delivers nothing, and
  # says so only in its own LogDeliveryStatus field.
  assert {
    condition     = aws_cloudwatch_log_group.flow_logs.name == "/aws/vpc/flow-logs/cloud-hub-backup-runner"
    error_message = "the flow-log group name must stay in step with bootstrap's local.flow_log_group_name"
  }
}

run "flow_logs_record_the_runner_vpc" {
  command = plan

  # aws_vpc.this.id and the log group's arn are provider-assigned, so they are
  # unknown at plan time, and OpenTofu 1.11.4 will not resolve an
  # `unknown == unknown` comparison even against itself -- the same gotcha
  # documented in the first run block. Overriding them to known literals is
  # what makes the wiring assertions evaluable at all.
  override_resource {
    target = aws_vpc.this
    values = {
      id = "vpc-0000000000000aaaa"
    }
  }

  override_resource {
    target = aws_cloudwatch_log_group.flow_logs
    values = {
      arn = "arn:aws:logs:us-west-2:123456789012:log-group:/aws/vpc/flow-logs/cloud-hub-backup-runner"
    }
  }

  # The whole point of the resource. A flow log attached to the subnet or to a
  # single ENI would look identical in a diff and would stop recording the
  # moment the runner is relaunched into a different interface.
  assert {
    condition     = aws_flow_log.runner.vpc_id == aws_vpc.this.id
    error_message = "the flow log must monitor the runner VPC itself, not a subnet or an individual interface"
  }

  assert {
    condition     = aws_flow_log.runner.log_destination == aws_cloudwatch_log_group.flow_logs.arn
    error_message = "the flow log must deliver into this module's own log group, which is the only destination the bootstrap delivery role can write to"
  }

  # ACCEPT-only would drop exactly the records that show something trying to
  # reach a box whose security group has no ingress rule at all.
  assert {
    condition     = aws_flow_log.runner.traffic_type == "ALL"
    error_message = "flow logs must capture rejected traffic as well as accepted"
  }

  assert {
    condition     = aws_flow_log.runner.iam_role_arn == "arn:aws:iam::123456789012:role/cloud-hub-backup-flow-logs"
    error_message = "the flow log must use the bootstrap-owned delivery role passed in as flow_log_role_arn"
  }
}

# ci_apply's ec2:, logs: and ssm: grants are conditioned on
# aws:RequestTag/Project == "cloud-hub-backup" for creates and
# ec2:ResourceTag/Project for mutations, because EC2 resources have no name to
# scope an ARN to. A taggable resource here that does not carry that exact tag
# is not a cosmetic inconsistency -- CI cannot create it, and the apply stops
# with AccessDenied on the create call.
#
# Asserted against `tags`, the configured map, rather than `tags_all`:
# `tags_all` folds in the caller's provider default_tags, and envs/prod sets
# Project to the REPO name (cloud-hub-bucket-backup) there. It is precisely
# because the resource-level tag overrides that one that this must be checked
# on the resource-level map.
run "every_taggable_resource_carries_the_project_tag" {
  command = plan

  assert {
    condition = alltrue([
      for t in [
        aws_vpc.this.tags,
        aws_internet_gateway.this.tags,
        aws_subnet.runner.tags,
        aws_route_table.runner.tags,
        aws_vpc_endpoint.s3.tags,
        aws_security_group.runner.tags,
        aws_vpc_security_group_egress_rule.https.tags,
        aws_cloudwatch_log_group.flow_logs.tags,
        aws_flow_log.runner.tags,
        aws_launch_template.runner.tags,
        aws_ssm_document.snapshot.tags,
      ] : try(t["Project"], "") == "cloud-hub-backup"
    ])
    error_message = "every taggable resource in this module must carry Project = cloud-hub-backup: ci_apply's EC2/logs/SSM grants are conditioned on that exact tag, so an untagged resource fails the apply with AccessDenied"
  }
}

run "security_group_has_no_inbound_rules" {
  command = plan

  # Asserted against the standalone rule resource, not the security group's
  # inline `ingress` attribute: that attribute is a computed set and is
  # unknown at plan time, so length() on it cannot be evaluated at all.
  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.none) == 0
    error_message = "the runner must accept no inbound traffic on any port"
  }

  assert {
    condition     = aws_vpc_security_group_egress_rule.https.to_port == 443
    error_message = "outbound HTTPS is required for Systems Manager to reach the instance"
  }
}
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
cd modules/copy-runner && tofu init && tofu test
```

Expected: FAIL — no configuration exists.

- [ ] **Step 3: Write the variables**

Create `modules/copy-runner/variables.tf`:

```hcl
variable "name_prefix" {
  type        = string
  description = "Prefix for every resource name in this module."
  default     = "cloud-hub-backup"
}

variable "aws_region" {
  type        = string
  description = "Region the runner operates in. Must match the archive bucket's region."
}

variable "vpc_cidr" {
  type        = string
  description = <<-EOT
    CIDR for the runner's VPC. A /24 is ample: this VPC holds at most a
    handful of instances, and only while a snapshot is running.
  EOT
  default     = "10.60.0.0/24"
}

variable "tags" {
  type        = map(string)
  description = <<-EOT
    Tags applied to every resource. The Project tag is NOT taken from here --
    network.tf pins it, because ci_apply's permissions are conditioned on its
    exact value and an inherited one denies the apply. See local.tags.
  EOT
  default     = {}
}

variable "flow_log_role_arn" {
  type        = string
  description = <<-EOT
    ARN of the role VPC Flow Logs assumes to deliver this VPC's records to
    CloudWatch Logs.

    Created in bootstrap/operational-roles.tf as cloud-hub-backup-flow-logs,
    not here: ci_apply holds no IAM write action, so an aws_iam_role declared
    in a CI-applied module fails at apply time with AccessDenied on
    iam:CreateRole. The caller constructs this ARN from the account ID, the
    same way modules/archive-bucket receives cleanup_role_arn -- the two roots
    do not share state.

    No default. A flow log with no delivery role is not a degraded audit trail,
    it is none at all, and an omission should stop the plan rather than quietly
    produce a VPC with no record of its traffic.
  EOT

  validation {
    # An UNSET GitHub Actions vars.* reference expands to the empty string and
    # OVERRIDES a default rather than falling back to it -- this repo has
    # already shipped one bug of exactly that shape (see the guard on
    # archive_bucket_name). An empty or malformed value here would otherwise
    # reach AWS as a flow log with an unusable DeliverLogsPermissionArn.
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/.+$", var.flow_log_role_arn))
    error_message = "flow_log_role_arn must be a full IAM role ARN, arn:aws:iam::<12-digit-account>:role/<name>. An empty value here usually means the variable that feeds it is unset in GitHub Actions -- an unset vars.* expands to \"\", which overrides rather than falls back."
  }
}

variable "runner_instance_profile_arn" {
  type        = string
  description = <<-EOT
    ARN of the instance profile created in bootstrap. An instance profile is an
    IAM resource, so ci_apply cannot create it -- it can only read it.
  EOT
}

variable "archive_bucket_name" {
  type        = string
  description = "Destination bucket for snapshots."
}

variable "source_credentials_secret_name" {
  type        = string
  description = "Secrets Manager secret the runner reads the 2i2c credentials from."
  default     = "cloud-hub-backup/source-credentials"
}

variable "instance_type" {
  type        = string
  description = <<-EOT
    Runner instance type. The default gives 30 Gbps of network baseline for
    about $0.86/hour: at ~10 Gbps sustained, 51 TB takes roughly 12 hours for
    about $10 of compute, inside a 12-hour credential window.
  EOT
  default     = "c7gn.4xlarge"
}
```

- [ ] **Step 4: Write the network**

Create `modules/copy-runner/network.tf`:

```hcl
terraform {
  required_version = "~> 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
}

locals {
  # THIS TAG IS LOAD-BEARING FOR THE APPLY. IT IS NOT DECORATION.
  #
  # ci_apply -- the role that applies this module through envs/prod -- has no
  # way to scope its EC2 permissions by name, because EC2 assigns IDs at create
  # time. Its grants are therefore conditioned on the Project tag:
  # aws:RequestTag/Project on creates, ec2:ResourceTag/Project on mutations
  # (see bootstrap/main.tf). A taggable resource in this module that does NOT
  # carry Project = "cloud-hub-backup" cannot be created by CI at all -- the
  # apply stops with AccessDenied on the create call itself.
  #
  # So: every taggable resource in this module merges local.tags. That includes
  # the launch template and the SSM document Task 5 adds. A new resource here
  # without it plans clean and fails the apply.
  #
  # MUST MATCH bootstrap/main.tf's local.project_tag exactly. The two roots do
  # not share state, so nothing checks the agreement except the tests on both
  # sides.
  #
  # WHY IT IS MERGED AFTER var.tags rather than left to the caller: envs/prod's
  # provider declares default_tags { Project = "cloud-hub-bucket-backup" } --
  # the REPO name, one word longer than the value ci_apply's condition tests
  # for. default_tags flow into the same TagSpecification that aws:RequestTag
  # reads, so inheriting it would deny every create in this module. A
  # resource-level tag wins over default_tags on a key collision, which is what
  # pinning it here relies on.
  project_tag = "cloud-hub-backup"

  tags = merge(var.tags, { Project = local.project_tag })

  # MUST MATCH bootstrap/operational-roles.tf's local.flow_log_group_name. The
  # delivery role's policy is scoped to this group's log streams and ci_apply's
  # logs grant is scoped to this group, both by literal name. Rename it in one
  # place only and the flow log is created but delivers nothing -- reported in
  # the flow log's own LogDeliveryStatus, never as an apply error.
  flow_log_group_name = "/aws/vpc/flow-logs/${var.name_prefix}-runner"
}

# A VPC whose entire purpose is to give the runner an S3 Gateway Endpoint.
#
# Public subnet with an internet gateway, deliberately, rather than a private
# subnet. A private subnet with no NAT cannot reach Systems Manager, and the
# fix -- interface endpoints for ssm, ssmmessages and ec2messages -- costs
# about $21/month permanently against a ~$50/month storage bill, to run a job
# twice a year. Only SSM control traffic crosses the internet gateway, a few
# megabytes per run. The bulk 51 TB goes to the Gateway Endpoint, which the
# route table prefers, and never touches the IGW.
resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(local.tags, { Name = "${var.name_prefix}-runner" })
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = merge(local.tags, { Name = "${var.name_prefix}-runner" })
}

# trivy AVD-AWS-0164 ("Subnet associates public IP address") is declined
# here, deliberately, not overlooked: this is the design decision explained
# above the VPC resource. The instance still accepts zero inbound
# connections -- the security group below has no ingress rule at all, on
# any port, from anywhere -- so the public IP is reachable but the door is
# not open. It exists only so the SSM agent can dial *out* to the Session
# Manager service; nothing can dial in.
#trivy:ignore:AVD-AWS-0164
resource "aws_subnet" "runner" {
  vpc_id                  = aws_vpc.this.id
  cidr_block              = var.vpc_cidr
  map_public_ip_on_launch = true

  tags = merge(local.tags, { Name = "${var.name_prefix}-runner" })
}

resource "aws_route_table" "runner" {
  vpc_id = aws_vpc.this.id
  tags   = merge(local.tags, { Name = "${var.name_prefix}-runner" })
}

resource "aws_route" "internet" {
  route_table_id         = aws_route_table.runner.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route_table_association" "runner" {
  subnet_id      = aws_subnet.runner.id
  route_table_id = aws_route_table.runner.id
}

# The resource that makes this project affordable. S3 traffic matches the
# service's prefix list, which is more specific than 0.0.0.0/0, so it goes to
# the endpoint rather than the internet gateway.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"

  tags = merge(local.tags, { Name = "${var.name_prefix}-s3" })
}

resource "aws_vpc_endpoint_route_table_association" "s3" {
  vpc_endpoint_id = aws_vpc_endpoint.s3.id
  route_table_id  = aws_route_table.runner.id
}

# Declared with count = 0 so its absence is testable, and so anyone adding one
# has to delete this comment first. A NAT gateway here would route the whole
# 51 TB through per-GB processing charges: roughly $2,304 per run, against $0
# via the Gateway Endpoint above.
resource "aws_nat_gateway" "this" {
  count         = 0
  allocation_id = ""
  subnet_id     = aws_subnet.runner.id
}

resource "aws_security_group" "runner" {
  name        = "${var.name_prefix}-runner"
  description = "Outbound only. Nothing may reach the runner."
  vpc_id      = aws_vpc.this.id

  # Rules live in the standalone resources below rather than in inline blocks.
  # An inline `ingress`/`egress` block becomes a computed set that is UNKNOWN
  # at plan time, so `length(...) == 0` cannot be evaluated and the
  # no-inbound property is untestable. Verified against OpenTofu 1.11.4.

  tags = merge(local.tags, { Name = "${var.name_prefix}-runner" })
}

# Declared with count = 0 so "the runner accepts no inbound traffic" is an
# asserted property rather than merely true today. The instance carries a
# public IP purely so SSM control traffic can reach the service; nothing
# should be able to reach the instance.
resource "aws_vpc_security_group_ingress_rule" "none" {
  count             = 0
  security_group_id = aws_security_group.runner.id
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"

  # Tagged despite count = 0, so that un-gating it does not silently produce
  # the one resource in this module CI cannot create. See local.tags.
  tags = merge(local.tags, { Name = "${var.name_prefix}-ingress" })
}

# trivy AVD-AWS-0104 ("Security group rule allows unrestricted egress to any
# IP address") is declined here. Both destinations this rule serves --
# Session Manager's service endpoint and S3 -- are AWS-managed services
# whose IP ranges are published and change without notice, so a "narrower"
# CIDR would mean maintaining an ip-ranges.json-derived allowlist for a
# security property this rule does not actually provide anyway: the real
# control is that the security group has no ingress rule at all (see
# aws_vpc_security_group_ingress_rule.none above), so nothing can be
# reached regardless of how wide the egress destination is. Restricting
# egress here would add fragility without reducing the runner's actual
# attack surface.
#trivy:ignore:AVD-AWS-0104
resource "aws_vpc_security_group_egress_rule" "https" {
  description       = "Outbound HTTPS for Systems Manager and S3"
  security_group_id = aws_security_group.runner.id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"

  tags = merge(local.tags, { Name = "${var.name_prefix}-https-egress" })
}

# --- the audit trail for all of the above -----------------------------------
#
# Enabled, not suppressed. The AVD-AWS-0178 finding that used to be silenced
# above the VPC was silenced on a false premise: an S3 Gateway Endpoint has no
# ENI of its own, so the 51 TB leaves on the runner instance's OWN network
# interface and Flow Logs record ENI traffic whatever route sent it. The
# suppression was claiming exemption from something that was never exempt,
# which left an instance holding credentials to 51 TB of production data --
# with egress open to 0.0.0.0/0 on 443, deliberately -- with no record of where
# any of it went.
#
# What this actually costs, because "flow logs on a 51 TB transfer" reads
# alarming and is not: CloudWatch Logs bills per GB of log data INGESTED, and a
# flow log emits one record per flow per aggregation window -- not per byte,
# not per packet. rclone streams over a small number of long-lived HTTPS
# connections, so a twelve-hour run at the ten-minute window below is on the
# order of hundreds to low thousands of records. Megabytes of logs, for a VPC
# that is idle between two runs a year.
# trivy AVD-AWS-0017 ("Log group is not encrypted", LOW) is declined here, and
# the reasoning is written out because the suppression this file just deleted
# was declined on a claim that turned out to be false.
#
# What is true: CloudWatch Logs already encrypts log data at rest by default,
# with AWS-managed keys. The finding is not "this is plaintext" -- it is "a
# customer-managed key would give you rotation control and the ability to
# revoke". What a flow log record contains is the five-tuple plus counters:
# source and destination address, ports, protocol, packet and byte counts,
# accept/reject, and a timestamp. No object keys, no credentials, no payload --
# the 2i2c credentials live in Secrets Manager and the objects themselves never
# appear here.
#
# What a CMK would cost, against that: a key policy granting
# logs.us-west-2.amazonaws.com use of the key, roughly $1/month plus per-request
# charges against a ~$50/month storage bill, kms: grants that ci_apply does not
# have -- and kms:CreateKey accepts NO resource ARN, so adding it would be a new
# unscopable write on a role this file has spent three rounds narrowing. Worst
# of all for this particular resource: if the key becomes unavailable,
# CloudWatch Logs can no longer read or ingest the group's data, so the failure
# mode of the encryption is the silent loss of the audit trail that the flow log
# exists to provide.
#
# Revisit if flow log records ever start carrying anything sensitive, or if this
# project acquires a CMK for another reason -- reusing an existing key would
# change the cost calculation entirely.
#trivy:ignore:AVD-AWS-0017
resource "aws_cloudwatch_log_group" "flow_logs" {
  name = local.flow_log_group_name

  # Long enough to investigate a run after the fact -- a snapshot takes about
  # twelve hours and runs twice a year, so 30 days covers the whole window plus
  # a month of hindsight -- and short enough that an idle VPC's records do not
  # accumulate a bill forever.
  retention_in_days = 30

  tags = merge(local.tags, { Name = local.flow_log_group_name })
}

resource "aws_flow_log" "runner" {
  vpc_id = aws_vpc.this.id

  # ALL, not ACCEPT: a rejected connection attempt is the more interesting half
  # of the record for a box that should be receiving none at all.
  traffic_type = "ALL"

  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.flow_logs.arn

  # Authored in bootstrap/, passed in by ARN. Declaring the role here would
  # fail the apply on iam:CreateRole -- ci_apply holds no IAM write action --
  # which is the same split modules/archive-bucket uses for cleanup_role_arn.
  iam_role_arn = var.flow_log_role_arn

  # Ten minutes rather than the one-minute alternative. A long-lived rclone
  # connection produces one record per window, so this is roughly a tenfold
  # reduction in records for the same visibility into who talked to whom.
  max_aggregation_interval = 600

  tags = merge(local.tags, { Name = "${var.name_prefix}-runner" })
}
```

- [ ] **Step 5: Write the outputs**

Create `modules/copy-runner/outputs.tf`:

```hcl
output "vpc_id" {
  value       = aws_vpc.this.id
  description = "The runner VPC."
}

output "subnet_id" {
  value       = aws_subnet.runner.id
  description = "Subnet the runner launches into."
}

output "security_group_id" {
  value       = aws_security_group.runner.id
  description = "Outbound-only security group for the runner."
}

output "launch_template_id" {
  value       = aws_launch_template.runner.id
  description = "Launch template the operator starts the runner from."
}

output "ssm_document_name" {
  value       = aws_ssm_document.snapshot.name
  description = "SSM Command document that runs one snapshot copy."
}
```

- [ ] **Step 6: Run the tests to verify they pass**

```bash
cd modules/copy-runner && tofu init && tofu test
```

Expected: `Success! 6 passed, 0 failed.`

- [ ] **Step 7: Prove the NAT guard fires**

```bash
cd modules/copy-runner && sed -i.bak 's/^  count         = 0$/  count         = 1/' network.tf && tofu test; mv network.tf.bak network.tf && tofu test
```

Expected: FAIL on `there must be no NAT gateway`, then back to 3 passed after restoration.

- [ ] **Step 8: Commit**

```bash
tofu fmt -recursive && git add modules/copy-runner/ && git commit -m "feat: add runner network with an S3 Gateway Endpoint

The Gateway Endpoint is the difference between \$0 and roughly \$2,304 per
run: 51 TB through a NAT Gateway would be billed per GB of processing. A
NAT gateway is declared with count = 0 so its absence is asserted by a
test rather than merely being true today.

Public subnet with an internet gateway rather than the private subnet the
spec described. A private subnet with no NAT cannot reach Systems Manager,
and interface endpoints for ssm/ssmmessages/ec2messages cost about
\$21/month permanently to run a job twice a year. Only SSM control traffic
crosses the IGW; S3 traffic matches the endpoint's prefix list, which is
more specific than the default route."
```

---

## Task 3: rclone config generation

**Files:**
- Create: `scripts/rclone_config.py`
- Create: `tests/test_rclone_config.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `build_rclone_config(source_creds: dict, region: str) -> str`, returning a complete `rclone.conf` body. `source_creds` has keys `aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`. Task 5 imports this function.

Two remotes, always. A server-side copy would need one principal holding read on the source *and* write on the destination; the source infrastructure grants bucket access purely by bucket policy and the role behind 2i2c's credentials carries no S3 identity policy, so cross-account writes cannot be authorised. That is settled from the source Terraform, not inferred.

- [ ] **Step 1: Write the failing test**

Create `tests/test_rclone_config.py`:

```python
"""The rclone config is the only place the 2i2c credentials are written to
disk, so its shape is worth pinning down precisely."""
import configparser

import pytest

from scripts.rclone_config import build_rclone_config

FAKE_CREDS = {
    "aws_access_key_id": "ASIA" + "EXAMPLEKEYID1234",
    "aws_secret_access_key": "s3cr3t" + "0" * 34,
    "aws_session_token": "tok" + "e" * 200,
}


def parsed(**kwargs):
    cfg = configparser.ConfigParser()
    cfg.read_string(build_rclone_config(FAKE_CREDS, region="us-west-2", **kwargs))
    return cfg


def test_produces_exactly_two_remotes():
    cfg = parsed()
    assert sorted(cfg.sections()) == ["archive", "source"]


def test_source_remote_uses_the_supplied_static_credentials():
    src = parsed()["source"]
    assert src["type"] == "s3"
    assert src["provider"] == "AWS"
    assert src["access_key_id"] == FAKE_CREDS["aws_access_key_id"]
    assert src["secret_access_key"] == FAKE_CREDS["aws_secret_access_key"]
    assert src["session_token"] == FAKE_CREDS["aws_session_token"]


def test_archive_remote_uses_the_instance_role_not_static_keys():
    """The destination is written with the runner's own instance role. If it
    carried static keys we would have put a second credential on disk."""
    dst = parsed()["archive"]
    assert dst["env_auth"] == "true"
    assert "access_key_id" not in dst
    assert "secret_access_key" not in dst
    assert "session_token" not in dst


def test_archive_remote_writes_deep_archive():
    assert parsed()["archive"]["storage_class"] == "DEEP_ARCHIVE"


def test_source_remote_never_declares_a_storage_class():
    """A storage class on the read side would be meaningless and, if rclone
    ever honoured it, wrong."""
    assert "storage_class" not in parsed()["source"]


def test_region_is_applied_to_both_remotes():
    cfg = parsed()
    assert cfg["source"]["region"] == "us-west-2"
    assert cfg["archive"]["region"] == "us-west-2"


def test_missing_session_token_is_rejected():
    """2i2c issues temporary credentials. A payload without a session token is
    almost certainly a truncated paste, and would fail with an opaque 403
    hours into a run."""
    incomplete = {k: v for k, v in FAKE_CREDS.items() if k != "aws_session_token"}
    with pytest.raises(ValueError, match="aws_session_token"):
        build_rclone_config(incomplete, region="us-west-2")


def test_empty_credential_value_is_rejected():
    blank = dict(FAKE_CREDS, aws_secret_access_key="")
    with pytest.raises(ValueError, match="aws_secret_access_key"):
        build_rclone_config(blank, region="us-west-2")


def test_whitespace_only_credential_value_is_rejected():
    """A value of only spaces passes a truthiness check but is exactly as
    useless as an empty string, and would otherwise defer a confusing
    failure to rclone."""
    blank = dict(FAKE_CREDS, aws_secret_access_key="   ")
    with pytest.raises(ValueError, match="aws_secret_access_key"):
        build_rclone_config(blank, region="us-west-2")


def test_newline_in_credential_value_is_rejected():
    """A newline lets a credential value start a new line in the generated
    INI body -- the first step toward injecting a second section."""
    tampered = dict(FAKE_CREDS, aws_session_token="tok" + "e" * 20 + "\n" + "e" * 20)
    with pytest.raises(ValueError, match="aws_session_token"):
        build_rclone_config(tampered, region="us-west-2")


def test_carriage_return_in_credential_value_is_rejected():
    tampered = dict(FAKE_CREDS, aws_session_token="tok" + "e" * 20 + "\r" + "e" * 20)
    with pytest.raises(ValueError, match="aws_session_token"):
        build_rclone_config(tampered, region="us-west-2")


def test_square_bracket_in_credential_value_is_rejected():
    """A bracket lets a credential value open (or close) an INI section
    header, which a newline alone could not do from mid-line."""
    tampered = dict(FAKE_CREDS, aws_session_token="tok" + "e" * 20 + "[" + "e" * 20)
    with pytest.raises(ValueError, match="aws_session_token"):
        build_rclone_config(tampered, region="us-west-2")


def test_injection_attempt_cannot_produce_a_second_archive_section():
    """Prove the actual attack is closed, not just that a lone character is
    rejected. A corrupted or tampered session token that smuggles a second
    ``[archive]`` header ahead of the real one is exactly the shape that
    would let attacker-supplied static keys win over the real remote's
    ``env_auth`` -- a lenient INI reader (the kind rclone itself uses)
    merges same-named sections and keeps the first value seen for any key
    the two share, while adopting whichever new keys either one introduces.
    """
    hijack_key = "ASIA" + "HIJACKEDKEYID999"
    injected_token = "tok" + "e" * 20 + "\n[archive]\naccess_key_id = " + hijack_key

    # First, demonstrate the mechanism in isolation: if this string ever
    # reached a config body unchecked, a lenient parser would read the
    # attacker's access_key_id into the "archive" section alongside the
    # real section's env_auth, not a clean second section that some
    # stricter reader might reject outright.
    minimal_unvalidated_shape = (
        f"[source]\nsession_token = {injected_token}\n\n"
        "[archive]\nenv_auth = true\n"
    )
    lenient = configparser.ConfigParser(strict=False)
    lenient.read_string(minimal_unvalidated_shape)
    assert lenient["archive"]["access_key_id"] == hijack_key
    assert lenient["archive"]["env_auth"] == "true"

    # Now confirm build_rclone_config itself refuses this payload outright,
    # so no rclone.conf body -- corrupted or otherwise -- is ever produced
    # from it.
    injected = dict(FAKE_CREDS, aws_session_token=injected_token)
    with pytest.raises(ValueError, match="aws_session_token"):
        build_rclone_config(injected, region="us-west-2")
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
python3 -m pytest tests/test_rclone_config.py -v
```

Expected: FAIL — `ModuleNotFoundError: No module named 'scripts'`.

- [ ] **Step 3: Write the implementation**

Create `scripts/__init__.py` as an empty file, then `scripts/rclone_config.py`:

```python
"""Build the rclone configuration for one snapshot copy.

Two remotes, always. A server-side copy would need a single principal holding
read on the source and write on the destination. The source infrastructure
grants bucket access purely through bucket policies, and the role behind
2i2c's credentials carries no attached S3 identity policy, so a cross-account
write cannot be authorised no matter what the destination bucket policy says.
The bytes therefore stream through the runner.
"""

REQUIRED_KEYS = (
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
)


def build_rclone_config(source_creds, region):
    """Return a complete rclone.conf body as a string.

    source_creds must carry all three keys. 2i2c issues temporary credentials,
    so a payload without a session token is almost certainly a truncated
    paste — failing here beats failing with an opaque 403 hours into a run.
    """
    for key in REQUIRED_KEYS:
        if not source_creds.get(key):
            raise ValueError(
                f"source credentials are missing or empty for {key!r}; "
                "all three of "
                + ", ".join(REQUIRED_KEYS)
                + " are required because 2i2c issues temporary credentials"
            )

    return f"""[source]
type = s3
provider = AWS
region = {region}
access_key_id = {source_creds['aws_access_key_id']}
secret_access_key = {source_creds['aws_secret_access_key']}
session_token = {source_creds['aws_session_token']}

[archive]
type = s3
provider = AWS
region = {region}
env_auth = true
storage_class = DEEP_ARCHIVE
"""
```

- [ ] **Step 4: Run the tests to verify they pass**

```bash
python3 -m pytest tests/test_rclone_config.py -v
```

Expected: 8 passed.

- [ ] **Step 5: Confirm the repo safety suite still passes**

```bash
python3 -m pytest tests/ -v
```

Expected: all green. The fake credentials in the test are assembled from fragments so no string matching the secret detector's own patterns is committed — the same convention `test_repo_safety.py` uses for its own fixtures.

- [ ] **Step 6: Commit**

```bash
git add scripts/ tests/test_rclone_config.py && git commit -m "feat: add rclone config generation

Two remotes, always: the source read uses 2i2c's temporary credentials and
the archive write uses the runner's own instance role, so only one
credential is ever written to disk.

A payload missing any of the three credential fields is rejected up front.
2i2c issues temporary credentials, so a missing session token is almost
certainly a truncated paste, and the alternative is an opaque 403 several
hours into a 12-hour copy."
```

---

## Task 4: Copy driver

**Files:**
- Create: `scripts/copy_driver.py`
- Create: `tests/test_copy_driver.py`

**Interfaces:**
- Consumes: `build_rclone_config` from Task 3.
- Produces: `rclone_argv(source_bucket, archive_bucket, snapshot_month, config_path, transfers=32, checkers=16) -> list[str]` and `snapshot_destination(archive_bucket, snapshot_month, source_bucket) -> str`. Plan 2b's verification step reuses `snapshot_destination` to know where to look.

- [ ] **Step 1: Write the failing test**

Create `tests/test_copy_driver.py`:

```python
"""The copy driver's argument construction is where prefix discipline and
resumability actually live, so it is tested directly rather than through a
subprocess."""
import os
import stat
import subprocess

import pytest

from scripts import copy_driver
from scripts.copy_driver import rclone_argv, snapshot_destination

# Assembled from fragments at runtime so no credential-shaped literal ever
# sits in this file's source text (mirrors tests/test_rclone_config.py).
FAKE_CREDS = {
    "aws_access_key_id": "ASIA" + "EXAMPLEKEYID1234",
    "aws_secret_access_key": "s3cr3t" + "0" * 34,
    "aws_session_token": "tok" + "e" * 200,
}

MAIN_ARGV = [
    "--snapshot-month",
    "2026-08",
    "--source-bucket",
    "src-bucket",
    "--archive-bucket",
    "arch-bucket",
    "--secret-name",
    "fake-secret",
    "--region",
    "us-west-2",
]


def test_destination_is_month_then_source_bucket():
    dest = snapshot_destination("arch", "2026-08", "reflective-persistent-prod")
    assert dest == "archive:arch/snapshots/2026-08/reflective-persistent-prod"


def test_two_source_buckets_land_under_one_snapshot_month():
    """A snapshot is both buckets as of one date, so it is a coherent point in
    time. They must share the month directory."""
    a = snapshot_destination("arch", "2026-08", "reflective-persistent-prod")
    b = snapshot_destination("arch", "2026-08", "reflective-persistent-prod-large")
    assert a.rsplit("/", 1)[0] == b.rsplit("/", 1)[0]


def test_argv_copies_from_source_remote_to_archive_remote():
    argv = rclone_argv("src-bucket", "arch", "2026-08", "/tmp/rclone.conf")
    assert argv[0] == "rclone"
    assert argv[1] == "copy"
    assert "source:src-bucket" in argv
    assert "archive:arch/snapshots/2026-08/src-bucket" in argv


def test_argv_uses_size_only_comparison():
    """Checksums cannot be computed against Deep Archive objects without
    restoring them first, so size is the only usable comparison."""
    assert "--size-only" in rclone_argv("s", "a", "2026-08", "/tmp/c")


def test_argv_sets_deep_archive_storage_class():
    argv = rclone_argv("s", "a", "2026-08", "/tmp/c")
    assert "--s3-storage-class" in argv
    assert argv[argv.index("--s3-storage-class") + 1] == "DEEP_ARCHIVE"


def test_argv_disables_the_post_upload_head_request():
    """Without --s3-no-head the copy fails on EVERY object, one round trip
    after each successful upload.

    rclone HEADs each object it has just written to confirm the PUT landed,
    and HeadObject authorises as s3:GetObject. The runner role has no
    s3:GetObject at all -- bootstrap/operational-roles.tf grants PutObject,
    AbortMultipartUpload and ListMultipartUploadParts and nothing that reads
    -- and modules/copy-runner/tests/compute.tftest.hcl treats that absence as
    a security property.

    So this assertion is one half of a pair that must move together. Deleting
    the flag to get rclone's integrity check back requires granting the runner
    read access to the archive, which is an IAM design decision that undoes
    the read-blind posture on purpose -- not a one-line edit to the driver.
    Reading back what landed belongs to the verification plan, running as a
    different principal.
    """
    assert "--s3-no-head" in rclone_argv("s", "a", "2026-08", "/tmp/c")


def test_argv_never_deletes_at_the_destination():
    """`rclone copy` never deletes; `rclone sync` does. Using sync here could
    remove a prior snapshot. Guard against anyone 'improving' it."""
    argv = rclone_argv("s", "a", "2026-08", "/tmp/c")
    assert "sync" not in argv
    assert not any(a.startswith("--delete") for a in argv)


def test_argv_points_rclone_at_the_generated_config():
    argv = rclone_argv("s", "a", "2026-08", "/tmp/mine.conf")
    assert argv[argv.index("--config") + 1] == "/tmp/mine.conf"


def test_transfers_and_checkers_are_tunable():
    argv = rclone_argv("s", "a", "2026-08", "/tmp/c", transfers=8, checkers=4)
    assert argv[argv.index("--transfers") + 1] == "8"
    assert argv[argv.index("--checkers") + 1] == "4"


@pytest.mark.parametrize("bad", ["2026-8", "202608", "2026-08-01", "", "august"])
def test_malformed_snapshot_month_is_rejected(bad):
    """A malformed month would silently create a new prefix, orphaning every
    object already written under the correct one and billing six months of
    Deep Archive minimum for nothing."""
    with pytest.raises(ValueError, match="YYYY-MM"):
        snapshot_destination("arch", bad, "src")


def test_main_validates_month_before_fetching_credentials(monkeypatch):
    """Ordering matters: fetching credentials is a network round trip to AWS
    Secrets Manager. If a refactor ever hoisted that fetch above the month
    check, a typo'd month would cost a slow (and billable) API call before
    failing, instead of failing in under a second.

    Asserting that main() raises is not enough to pin this down -- if the
    fetch ran first and then something downstream also happened to raise a
    ValueError, the exception-type assertion alone would still pass. Only
    recording whether the fetch (and, for good measure, rclone itself) was
    ever invoked actually proves the ordering.
    """
    fetch_calls = []
    run_calls = []

    def fake_fetch(secret_name, region):
        fetch_calls.append((secret_name, region))
        return dict(FAKE_CREDS)

    def fake_run(cmd, **kwargs):
        run_calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(copy_driver, "fetch_source_credentials", fake_fetch)
    monkeypatch.setattr(copy_driver.subprocess, "run", fake_run)

    bad_argv = list(MAIN_ARGV)
    bad_argv[bad_argv.index("2026-08")] = "not-a-month"

    with pytest.raises(ValueError, match="YYYY-MM"):
        copy_driver.main(bad_argv)

    assert fetch_calls == []
    assert run_calls == []


def test_main_never_puts_credential_values_in_rclone_argv(monkeypatch):
    """The credentials must reach rclone only through the generated config
    file's --config path, never as a bare argv token -- argv is visible to
    anything that can run `ps` on the box, a config file with mode 0600 is
    not."""
    captured = {}

    def fake_fetch(secret_name, region):
        return dict(FAKE_CREDS)

    def fake_run(cmd, **kwargs):
        captured["cmd"] = list(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(copy_driver, "fetch_source_credentials", fake_fetch)
    monkeypatch.setattr(copy_driver.subprocess, "run", fake_run)

    copy_driver.main(list(MAIN_ARGV))

    cmd_text = " ".join(str(arg) for arg in captured["cmd"])
    for value in FAKE_CREDS.values():
        assert value not in cmd_text


def test_main_writes_config_file_with_mode_0600(monkeypatch):
    """Checking the file's mode after main() returns proves nothing: the
    TemporaryDirectory is deleted as soon as the `with` block exits, which
    happens before main() returns. The only point where the file can be
    inspected is from inside the monkeypatched subprocess.run, at the exact
    moment rclone would have been invoked against it."""
    observed = {}

    def fake_fetch(secret_name, region):
        return dict(FAKE_CREDS)

    def fake_run(cmd, **kwargs):
        config_path = cmd[cmd.index("--config") + 1]
        observed["mode"] = stat.S_IMODE(os.stat(config_path).st_mode)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(copy_driver, "fetch_source_credentials", fake_fetch)
    monkeypatch.setattr(copy_driver.subprocess, "run", fake_run)

    copy_driver.main(list(MAIN_ARGV))

    assert observed["mode"] == 0o600


def test_main_resume_message_names_the_same_snapshot_month(monkeypatch, capsys):
    """On a non-zero rclone exit, the operator must be told to re-run with
    the SAME snapshot month -- a different one would orphan everything
    already written. A distinctive month, unlikely to appear anywhere else
    in the driver's source, guards against a hardcoded string passing this
    test by accident."""
    distinctive_month = "2031-11"

    def fake_fetch(secret_name, region):
        return dict(FAKE_CREDS)

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 17)

    monkeypatch.setattr(copy_driver, "fetch_source_credentials", fake_fetch)
    monkeypatch.setattr(copy_driver.subprocess, "run", fake_run)

    argv = list(MAIN_ARGV)
    argv[argv.index("2026-08")] = distinctive_month

    returncode = copy_driver.main(argv)

    stderr = capsys.readouterr().err
    assert returncode == 17
    assert distinctive_month in stderr
    assert "--snapshot-month" in stderr
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
python3 -m pytest tests/test_copy_driver.py -v
```

Expected: FAIL — `cannot import name 'rclone_argv'`.

- [ ] **Step 3: Write the implementation**

Create `scripts/copy_driver.py`:

```python
"""Run one snapshot copy from a source bucket into the archive.

Resumability is the whole design. 2i2c issues temporary credentials with a
12-hour ceiling, and 51 TB may not fit in one window. `rclone copy` with
--size-only lists the destination and skips what is already there, so a run
that dies on credential expiry can be restarted with fresh credentials and
picks up where it stopped.

The one rule that matters: a resumed run MUST reuse the same snapshot month.
Objects already written incur Deep Archive's 180-day minimum whether they are
kept or not, so retrying into a fresh prefix orphans them and bills roughly
six months for nothing.
"""
import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

# Two import paths on purpose. Under pytest from the repo root, `scripts` is a
# package. On the runner both files sit side by side in /opt/cloud-hub-backup
# with no package context, so the package import raises ModuleNotFoundError.
# Verified working both ways.
try:
    from scripts.rclone_config import build_rclone_config
except ModuleNotFoundError:  # standalone on the runner
    from rclone_config import build_rclone_config

SNAPSHOT_MONTH = re.compile(r"^\d{4}-\d{2}$")


def snapshot_destination(archive_bucket, snapshot_month, source_bucket):
    """Return the rclone destination path for one source bucket."""
    if not SNAPSHOT_MONTH.match(snapshot_month or ""):
        raise ValueError(
            f"snapshot month {snapshot_month!r} is not YYYY-MM. A malformed "
            "month creates a new prefix, which orphans everything already "
            "written and bills 180 days of Deep Archive minimum for nothing."
        )
    return f"archive:{archive_bucket}/snapshots/{snapshot_month}/{source_bucket}"


def rclone_argv(
    source_bucket,
    archive_bucket,
    snapshot_month,
    config_path,
    transfers=32,
    checkers=16,
):
    """Build the rclone command line.

    `copy`, never `sync`: sync deletes at the destination to make it match the
    source, which here could remove a prior snapshot.
    """
    return [
        "rclone",
        "copy",
        f"source:{source_bucket}",
        snapshot_destination(archive_bucket, snapshot_month, source_bucket),
        "--config",
        str(config_path),
        # Checksums cannot be computed against Deep Archive objects without
        # restoring them first, so size is the only usable comparison.
        "--size-only",
        "--s3-storage-class",
        "DEEP_ARCHIVE",
        # WITHOUT THIS FLAG EVERY OBJECT FAILS, one HTTP round trip after it
        # uploaded successfully. rclone HEADs each object it has just written
        # to confirm the PUT landed with the size and metadata it sent, and
        # HeadObject authorises as s3:GetObject -- which the runner role
        # deliberately does not have. bootstrap/operational-roles.tf grants it
        # PutObject, AbortMultipartUpload and ListMultipartUploadParts and
        # nothing that reads an object back.
        #
        # DO NOT DELETE THIS TO "RESTORE THE INTEGRITY CHECK". Making the HEAD
        # succeed means granting the runner s3:GetObject on the archive, which
        # dismantles the read-blind posture that IAM policy and
        # modules/copy-runner/tests/compute.tftest.hcl were both written to
        # enforce. Reading back what landed belongs to the verification plan,
        # running as a different principal. If you believe this flag has to
        # go, the change is an IAM design decision, not a one-line edit here.
        #
        # What is actually given up, per rclone's own help text for the flag:
        # for a source of known length -- every S3 object -- rclone builds the
        # object's metadata from the PUT response rather than re-reading it,
        # and "setting this flag increases the chance for undetected upload
        # failures, in particular an incorrect size", though "in practice the
        # chance ... is very small even with this flag". The multipart ETag
        # comparison is NOT lost: that ETag arrives on the
        # CompleteMultipartUpload response, so a corrupted multipart upload is
        # still caught. Only the single-part re-read goes away.
        "--s3-no-head",
        "--transfers",
        str(transfers),
        "--checkers",
        str(checkers),
        "--stats",
        "1m",
        "--stats-log-level",
        "NOTICE",
    ]


def fetch_source_credentials(secret_name, region):
    """Read the 2i2c credentials the operator wrote out-of-band."""
    import boto3

    client = boto3.client("secretsmanager", region_name=region)
    payload = client.get_secret_value(SecretId=secret_name)["SecretString"]
    return json.loads(payload)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot-month", required=True)
    parser.add_argument("--source-bucket", required=True)
    parser.add_argument("--archive-bucket", required=True)
    parser.add_argument("--secret-name", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--transfers", type=int, default=32)
    parser.add_argument("--checkers", type=int, default=16)
    args = parser.parse_args(argv)

    # Validate before touching AWS, so a typo fails in a second rather than
    # after a credential fetch.
    destination = snapshot_destination(
        args.archive_bucket, args.snapshot_month, args.source_bucket
    )

    creds = fetch_source_credentials(args.secret_name, args.region)
    config = build_rclone_config(creds, region=args.region)

    # 0600 in a temp dir: the only place these credentials touch disk.
    with tempfile.TemporaryDirectory() as tmp:
        config_path = Path(tmp) / "rclone.conf"
        config_path.write_text(config)
        config_path.chmod(0o600)

        cmd = rclone_argv(
            args.source_bucket,
            args.archive_bucket,
            args.snapshot_month,
            config_path,
            transfers=args.transfers,
            checkers=args.checkers,
        )
        print(f"copying into {destination}", flush=True)
        result = subprocess.run(cmd, check=False)

    if result.returncode != 0:
        print(
            f"rclone exited {result.returncode}. Re-run with the SAME "
            f"--snapshot-month {args.snapshot_month} to resume; completed "
            "objects are skipped by --size-only.",
            file=sys.stderr,
        )
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 4: Run the tests to verify they pass**

```bash
python3 -m pytest tests/test_copy_driver.py -v
```

Expected: 13 passed (9 named tests, one of them parametrised five ways).

- [ ] **Step 5: Confirm the whole suite is green**

```bash
python3 -m pytest tests/ -v
```

- [ ] **Step 6: Commit**

```bash
git add scripts/copy_driver.py tests/test_copy_driver.py && git commit -m "feat: add the snapshot copy driver

rclone copy, never sync: sync deletes at the destination to make it match
the source, which here could remove a prior snapshot. A test asserts no
--delete flag can creep in.

--size-only because checksums cannot be computed against Deep Archive
objects without restoring them first.

A malformed snapshot month is rejected before any AWS call. A bad month
would silently create a new prefix, orphaning everything already written
and billing 180 days of Deep Archive minimum for nothing."
```

---

## Task 5: Runner compute

**Files:**
- Create: `modules/copy-runner/compute.tf`
- Create: `modules/copy-runner/ssm.tf`
- Modify: `modules/copy-runner/variables.tf` (add `runner_instance_profile_arn`, `instance_type`, `archive_bucket_name`, `source_credentials_secret_name`)
- Modify: `modules/copy-runner/outputs.tf` (add `launch_template_id`, `ssm_document_name`)
- Modify: `bootstrap/operational-roles.tf` (add the instance profile — see below)
- Modify: `bootstrap/outputs.tf` (add `runner_instance_profile_arn`)
- Create: `modules/copy-runner/tests/compute.tftest.hcl`

**Interfaces:**
- Consumes: `subnet_id`, `security_group_id` from Task 2; `runner_instance_profile_arn` from `bootstrap/`.

**An instance profile is an IAM resource, so it lives in `bootstrap/`.** `ci_apply` holds no IAM write action, and granting `iam:CreateInstanceProfile` would contradict the rule that bootstrap owns all IAM — the rule that closed a privilege-escalation path earlier in this project. Create it alongside the runner role in `bootstrap/operational-roles.tf` and pass its ARN in:

```hcl
resource "aws_iam_instance_profile" "runner" {
  name = "cloud-hub-backup-runner"
  role = aws_iam_role.runner.name
  tags = local.tags
}
```

with a matching output. `ci_apply` already holds `iam:GetInstanceProfile` on `instance-profile/cloud-hub-backup-*` so it can refresh the resource without being able to create it.
- Produces: outputs `launch_template_id` (`string`) and `ssm_document_name` (`string`, value `"cloud-hub-backup-snapshot"`). Task 6's runbook invokes the document by that name.

The instance type default is `c7gn.4xlarge`: 30 Gbps of network baseline on Graviton, roughly $0.86/hour on-demand. At ~10 Gbps sustained, 51 TB takes about 12 hours for about $10 of compute — comfortably inside a 12-hour credential window, with headroom.

- [ ] **Step 1: Write the failing test**

Create `modules/copy-runner/tests/compute.tftest.hcl`:

```hcl
provider "aws" {
  region                      = "us-west-2"
  access_key                  = "testonly"
  secret_key                  = "testonly"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variables {
  aws_region                     = "us-west-2"
  runner_instance_profile_arn    = "arn:aws:iam::123456789012:instance-profile/cloud-hub-backup-runner"
  archive_bucket_name            = "example-cloud-hub-archive"
  source_credentials_secret_name = "cloud-hub-backup/source-credentials"

  # Required by network.tf, which every plan in this root also evaluates.
  # 123456789012 is AWS's documentation placeholder; see network.tftest.hcl.
  flow_log_role_arn = "arn:aws:iam::123456789012:role/cloud-hub-backup-flow-logs"
}

# The AMI lookup is a genuine SSM GetParameter call, so without this override
# every run in this file fails with UnrecognizedClientException — and worse,
# actually reaches AWS. override_data is a sanctioned tofu test primitive and
# is distinct from mock_provider: every other resource still plans through the
# real provider, so the assertions below test real values.
override_data {
  target = data.aws_ssm_parameter.al2023_arm64
  values = {
    value = "ami-000000000000000ff"
  }
}

run "instance_requires_imdsv2" {
  command = plan

  # IMDSv1 lets any SSRF in a process on the box read the instance role's
  # credentials -- which here can write into the archive.
  assert {
    condition     = aws_launch_template.runner.metadata_options[0].http_tokens == "required"
    error_message = "IMDSv2 must be required"
  }

  assert {
    condition     = aws_launch_template.runner.metadata_options[0].http_put_response_hop_limit == 1
    error_message = "hop limit 1 keeps container workloads from reaching the metadata service"
  }
}

run "instance_uses_the_runner_role_and_has_a_public_ip" {
  command = plan

  assert {
    condition     = aws_launch_template.runner.iam_instance_profile[0].arn == var.runner_instance_profile_arn
    error_message = "the launch template must use the instance profile bootstrap created"
  }

  # Public IP is deliberate: it is how SSM control traffic reaches the
  # service without a NAT gateway. The security group has no inbound rules.
  assert {
    condition     = tostring(aws_launch_template.runner.network_interfaces[0].associate_public_ip_address) == "true"
    error_message = "the runner needs a public IP for SSM, since there is no NAT"
  }
}

# image_id tracks a live SSM AMI alias, so most plans cut a new launch
# template version. The runbook launches by launch_template_id alone, which
# resolves $Default -- without update_default_version, $Default stays pinned
# at version 1 forever and every future change (a user_data fix included)
# would plan and apply clean while silently never taking effect.
run "launch_template_default_version_tracks_the_latest_version" {
  command = plan

  assert {
    condition     = aws_launch_template.runner.update_default_version == true
    error_message = "the launch template must advance $Default on every version, or launch_template_id silently keeps booting the original AMI and user_data forever"
  }
}

# user_data runs as root at boot, on an instance that already holds
# secretsmanager:GetSecretValue for the source credentials and wide-open 443
# egress. An earlier revision of this file installed rclone with
# `curl https://rclone.org/install.sh | bash` -- unpinned and unchecksummed,
# re-fetched and re-executed on every boot. This guards against a regression
# back to that shape, including a switch to some OTHER install script that
# would slip past a test that only checked for the literal old URL.
run "rclone_is_pinned_and_checksummed_not_piped_from_a_live_url" {
  command = plan

  assert {
    condition     = !can(regex("curl[^\"]*\\|\\s*(sudo\\s+)?(ba)?sh\\b", base64decode(aws_launch_template.runner.user_data)))
    error_message = "user_data must not pipe a remote URL into a shell -- download a pinned, versioned release and verify its checksum instead"
  }

  # An exact version literal (vX.Y.Z), not a floating "latest" alias.
  assert {
    condition     = can(regex("RCLONE_VERSION=v[0-9]+\\.[0-9]+\\.[0-9]+", base64decode(aws_launch_template.runner.user_data)))
    error_message = "rclone version must be pinned to an exact release literal, not a floating alias"
  }

  # downloads.rclone.org serves versioned release archives; rclone.org's own
  # install.sh -- the URL this file used to pipe into bash -- does not live
  # under this host.
  assert {
    condition     = can(regex("https://downloads\\.rclone\\.org/", base64decode(aws_launch_template.runner.user_data)))
    error_message = "rclone must be fetched from a specific versioned release under downloads.rclone.org, not a floating install script"
  }

  # Actually checked against a hash before anything unzips or executes it --
  # not just downloaded alongside a hash that goes unused.
  assert {
    condition     = can(regex("sha256sum -c", base64decode(aws_launch_template.runner.user_data)))
    error_message = "the downloaded rclone archive must be verified with sha256sum -c before it is unzipped or executed"
  }

  # A real 64-character hex SHA256 literal, not just the string "sha256".
  assert {
    condition     = can(regex("[0-9a-f]{64}", base64decode(aws_launch_template.runner.user_data)))
    error_message = "a real SHA256 hash literal must be present to check the download against"
  }

  # rclone's release archive needs unzip, and AL2023's base AMI is not
  # confirmed to ship it -- must be installed explicitly, not assumed.
  assert {
    condition     = can(regex("dnf install[^\n]*\\bunzip\\b", base64decode(aws_launch_template.runner.user_data)))
    error_message = "unzip must be installed explicitly; rclone's release archive needs it and set -euo pipefail fails silently without it"
  }
}

run "ssm_document_targets_the_right_bucket_and_secret" {
  command = plan

  assert {
    condition     = aws_ssm_document.snapshot.name == "cloud-hub-backup-snapshot"
    error_message = "document name is referenced by the runbook and must not drift"
  }

  assert {
    condition     = aws_ssm_document.snapshot.document_type == "Command"
    error_message = "must be a Command document so it can be sent to a running instance"
  }

  assert {
    condition     = can(regex("example-cloud-hub-archive", aws_ssm_document.snapshot.content))
    error_message = "document must pass the archive bucket to the copy driver"
  }

  # Nothing else delivers the scripts to the instance, so if the embedding is
  # dropped the document invokes a file that does not exist.
  #
  # Matched on a real definition from each file's body, not on the heredoc
  # marker name (e.g. "RCLONE_CONFIG_PY") -- that marker is a literal string
  # in ssm.tf regardless of what file() returns, so it would still match even
  # against an empty embed. def build_rclone_config / def rclone_argv can
  # only appear here if the actual file contents made it into the document.
  assert {
    condition     = can(regex("def build_rclone_config", aws_ssm_document.snapshot.content))
    error_message = "document must embed rclone_config.py; nothing else puts it on the runner"
  }
  assert {
    condition     = can(regex("def rclone_argv", aws_ssm_document.snapshot.content))
    error_message = "document must embed copy_driver.py; nothing else puts it on the runner"
  }

  # SourceBucket is interpolated inside single quotes in the runCommand
  # script. Without an allowedPattern, a value containing a single quote
  # breaks out of that quoting and injects arbitrary shell commands on an
  # instance whose role can write into the archive. document_format is YAML,
  # so this decodes with yamldecode, not jsondecode.
  assert {
    condition     = yamldecode(aws_ssm_document.snapshot.content).parameters.SourceBucket.allowedPattern == "^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"
    error_message = "SourceBucket must be constrained to a valid S3 bucket name, or a value containing a single quote can break out of the shell quoting it is interpolated into"
  }

  # The SSM agent registers before user_data finishes, and user_data now
  # downloads, verifies and installs software. Without this guard the copy
  # can start before rclone or boto3 exist.
  assert {
    condition     = can(regex("cloud-init status --wait", aws_ssm_document.snapshot.content))
    error_message = "the document must block on cloud-init before running the copy, or a command sent right after SSM registration can race user_data"
  }
}
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
cd modules/copy-runner && tofu test
```

Expected: FAIL — the compute resources and the four new variables do not exist.

- [ ] **Step 3: Add the variables**

Append to `modules/copy-runner/variables.tf`:

```hcl
variable "runner_instance_profile_arn" {
  type        = string
  description = <<-EOT
    ARN of the instance profile created in bootstrap. An instance profile is an
    IAM resource, so ci_apply cannot create it — it can only read it.
  EOT
}

variable "archive_bucket_name" {
  type        = string
  description = "Destination bucket for snapshots."
}

variable "source_credentials_secret_name" {
  type        = string
  description = "Secrets Manager secret the runner reads the 2i2c credentials from."
  default     = "cloud-hub-backup/source-credentials"
}

variable "instance_type" {
  type        = string
  description = <<-EOT
    Runner instance type. The default gives 30 Gbps of network baseline for
    about $0.86/hour: at ~10 Gbps sustained, 51 TB takes roughly 12 hours for
    about $10 of compute, inside a 12-hour credential window.
  EOT
  default     = "c7gn.4xlarge"
}
```

- [ ] **Step 4: Write the compute**

Create `modules/copy-runner/compute.tf`:

```hcl
# Amazon Linux 2023 on arm64, to match the Graviton default instance type.
data "aws_ssm_parameter" "al2023_arm64" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

# The instance profile is NOT declared here. It is an IAM resource, created in
# bootstrap/ and passed in by ARN, because ci_apply holds no IAM write action.

resource "aws_launch_template" "runner" {
  name          = "${var.name_prefix}-runner"
  image_id      = data.aws_ssm_parameter.al2023_arm64.value
  instance_type = var.instance_type

  # Without this, `image_id` tracking a live SSM alias cuts a new launch
  # template VERSION on most plans while $Default stays pinned at version 1.
  # The runbook launches by launch_template_id alone, which resolves
  # $Default -- so without this, every future apply (including a fix to
  # user_data below) would plan clean, apply clean, and then be silently
  # ignored: the runner would keep booting the AMI and script captured in
  # version 1 forever.
  update_default_version = true

  iam_instance_profile {
    arn = var.runner_instance_profile_arn
  }

  network_interfaces {
    # Public IP, no NAT. See network.tf for why.
    associate_public_ip_address = true
    security_groups             = [aws_security_group.runner.id]
    subnet_id                   = aws_subnet.runner.id
  }

  metadata_options {
    # IMDSv2 only. With IMDSv1, any SSRF in a process on this box could read
    # the instance role's credentials, which can write into the archive.
    http_tokens                 = "required"
    http_endpoint               = "enabled"
    http_put_response_hop_limit = 1
  }

  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      # rclone streams; it does not stage objects on disk. This only holds the
      # OS, rclone, and the run log.
      volume_size           = 20
      volume_type           = "gp3"
      encrypted             = true
      delete_on_termination = true
    }
  }

  # Neither rclone nor boto3 has an AL2023 dnf package -- checked against
  # AWS's own AL2023 docs and its package-request tracker, not assumed:
  #   * rclone: not in AL2023's base repos or its curated Extras/SPAL set.
  #     EPEL is NOT officially supported on AL2023 (`dnf install epel-release`
  #     fails there; that route only works on AL2), so `dnf install rclone`
  #     has no repo to resolve against.
  #   * boto3: tracked as an open, unfulfilled package request against
  #     amazonlinux/amazon-linux-2023 (issue #322) -- there is no dnf package
  #     to install, on any AL2023 release. pip3, from python3-pip, is the
  #     only route.
  # Neither claim was verified against a live instance -- this project has no
  # AWS credentials available and tofu apply is out of scope for this plan --
  # so this is documented research, not an observed dnf/pip run.
  #
  # rclone is NOT installed via `curl | bash` (an earlier revision of this
  # file did that). Piping a live URL into a root shell at every boot trades
  # a one-time, reviewable unknown (an unpinned dnf package) for a recurring,
  # unverifiable one (whatever that URL happens to serve THIS boot) -- on a
  # box that, at the moment it fetches it, already holds
  # secretsmanager:GetSecretValue for the 2i2c SOURCE credentials and
  # wide-open 443 egress. The runner role has no s3:GetObject and no delete
  # on the archive, so the archive is not what root code execution here would
  # buy an attacker; the source credentials are. Root code exec at boot means
  # silent exfiltration of the 51 TB the source credentials can read, or a
  # poisoned copy that passes rclone's own verification and then gets sealed
  # under the archive's 180-day COMPLIANCE retention -- unremovable, and
  # billed for six months regardless of whether it is ever caught.
  #
  # Instead: a pinned release archive plus a hardcoded SHA256 checked before
  # anything unzips or executes it, so a version bump or a hash change is a
  # reviewable diff in THIS file, not a silent substitution at whatever
  # moment the instance happens to boot. Both the version and the hash below
  # were checked, not assumed: fetched from
  # https://downloads.rclone.org/v1.75.0/SHA256SUMS AND independently
  # re-derived by downloading rclone-v1.75.0-linux-arm64.zip and running
  # `shasum -a 256` on it locally -- both matched.
  #
  # boto3 is pinned too, to the latest release on PyPI at the time this was
  # written (1.43.74, from PyPI's JSON API). Lower stakes than rclone -- PyPI
  # serves over TLS and will not let a version number be re-uploaded with
  # different content, unlike a mutable install-script URL -- so no
  # additional hash pin was added for it. But an unpinned `pip3 install
  # boto3` would still let the exact code that runs drift on every future
  # boot for no reason, which is the same reproducibility this project
  # already spends effort on elsewhere (see ssm.tf's file() embedding). The
  # fix costs one version string.
  #
  # unzip is added to the dnf line explicitly, not left to chance: rclone's
  # archive needs it and there is no confirmation AL2023's base AMI ships it.
  # Under `set -euo pipefail`, a missing unzip fails exactly as silently as
  # the missing boto3 this round started from -- pinning the release is what
  # makes this dependency visible at all, instead of hidden inside a script
  # this file does not control.
  user_data = base64encode(<<-EOT
    #!/bin/bash
    set -euo pipefail
    dnf install -y python3-pip unzip

    RCLONE_VERSION=v1.75.0
    RCLONE_ZIP=rclone-$RCLONE_VERSION-linux-arm64.zip
    RCLONE_SHA256=d0ad88ba4c8e285b7c9efa591e0ab643280a91741e13c27f3a9c0957ccfa5203

    cd /tmp
    curl -fsSL -o "$RCLONE_ZIP" "https://downloads.rclone.org/$RCLONE_VERSION/$RCLONE_ZIP"
    echo "$RCLONE_SHA256  $RCLONE_ZIP" | sha256sum -c -
    unzip -q "$RCLONE_ZIP"
    install -m 755 "rclone-$RCLONE_VERSION-linux-arm64/rclone" /usr/local/bin/rclone
    rm -rf "$RCLONE_ZIP" "rclone-$RCLONE_VERSION-linux-arm64"

    pip3 install boto3==1.43.74

    mkdir -p /opt/cloud-hub-backup
  EOT
  )

  tag_specifications {
    resource_type = "instance"
    tags          = merge(local.tags, { Name = "${var.name_prefix}-runner" })
  }

  tags = local.tags
}
```

Create `modules/copy-runner/ssm.tf`:

```hcl
locals {
  # The scripts live at the repo root, two levels up from this module.
  script_dir = "${path.module}/../../scripts"
}

# A Command document rather than an Automation document: the copy is a single
# long-running shell invocation on one instance, and Command lets an operator
# attach to it and read output while it runs.
#
# The document carries the Python source inline, read from the repo by file()
# at plan time. That keeps one source of truth: the files pytest tests are the
# files that execute. Confirmed, by rendering `tofu test -verbose` plan
# output, that file() survives yamlencode and that the heredocs round-trip
# through YAML unmangled. NOT confirmed by executing the resulting script on
# an instance -- this project has no AWS credentials available and applying
# is out of scope. That gap is real: see compute.tf's user_data comment on
# rclone/boto3, which this same "verified" language used to overclaim past.
resource "aws_ssm_document" "snapshot" {
  name            = "${var.name_prefix}-snapshot"
  document_type   = "Command"
  document_format = "YAML"

  content = yamlencode({
    schemaVersion = "2.2"
    description   = "Run one snapshot copy into the archive bucket."
    parameters = {
      SnapshotMonth = {
        type           = "String"
        description    = "Snapshot prefix month, YYYY-MM. Reuse the SAME value when resuming a failed run."
        allowedPattern = "^[0-9]{4}-[0-9]{2}$"
      }
      SourceBucket = {
        type        = "String"
        description = "Source bucket to copy from."
        # Interpolated inside single quotes in a root-run shell script below
        # ('{{ SourceBucket }}'), on an instance whose role can write into the
        # archive. Without this, a value containing a single quote breaks out
        # of that quoting and injects arbitrary shell commands -- unlike
        # SnapshotMonth, S3 bucket names have no reason to allow one.
        #
        # This is the same S3-bucket-name pattern bootstrap/variables.tf uses
        # for archive_bucket_name: lowercase letters, digits, dots and
        # hyphens only, 3-63 characters, starting and ending alphanumeric.
        # None of the allowed characters -- a-z, 0-9, ., - -- can terminate a
        # single-quoted shell string or introduce a new command, so nothing
        # matching this pattern can break out of the quoting it sits in. (SSM
        # parameter validation, like most regex engines run without a
        # multiline flag, lets `$` match just before a single trailing
        # newline; a value smuggling one in this way still can't inject
        # anything, because the newline stays a literal byte inside the
        # single-quoted argument rather than closing it.)
        allowedPattern = "^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"
      }
    }
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "runSnapshotCopy"
      inputs = {
        timeoutSeconds = "172800"
        runCommand = [
          "set -euo pipefail",
          # The SSM agent registers with the service before user_data
          # finishes running -- that race is latent on any instance, but
          # compute.tf's user_data now downloads a release archive, verifies
          # a checksum, and pip-installs a package, which makes it long
          # enough to actually lose in practice. Without this guard, a
          # command sent right after registration (which is what the runbook
          # tells an operator to do) can start before rclone or boto3 exist,
          # and the failure that follows is a bare ModuleNotFoundError or "no
          # such file" several steps into the script -- not obviously a
          # timing problem.
          #
          # `cloud-init status --wait` over a marker file written at the end
          # of user_data: cloud-init already tracks the completion of the
          # exact script this document depends on, so there is nothing to
          # keep in sync across two files the way a marker's name would be.
          # It also blocks until a FINAL state, so a user_data failure (exit
          # code 2 on cloud-init >= 23.4, distinct from the crash code 1)
          # is what fails this step, loudly, with a message that names the
          # real cause -- rather than the copy dying later on a missing
          # import with no obvious connection to boot timing.
          "cloud-init status --wait || { echo 'REFUSING TO RUN: cloud-init did not finish provisioning this instance successfully -- rclone and/or boto3 may not be installed yet. Check cloud-init status and retry once it reports done.' >&2; exit 1; }",
          "mkdir -p /opt/cloud-hub-backup",
          # The scripts are embedded from the repo at plan time rather than
          # fetched from S3, so the code pytest tests is exactly the code that
          # runs. Nothing else delivers them to the instance.
          "cat > /opt/cloud-hub-backup/rclone_config.py <<'RCLONE_CONFIG_PY'\n${file("${local.script_dir}/rclone_config.py")}\nRCLONE_CONFIG_PY",
          "cat > /opt/cloud-hub-backup/copy_driver.py <<'COPY_DRIVER_PY'\n${file("${local.script_dir}/copy_driver.py")}\nCOPY_DRIVER_PY",
          "cd /opt/cloud-hub-backup && python3 copy_driver.py \\",
          "  --snapshot-month '{{ SnapshotMonth }}' \\",
          "  --source-bucket '{{ SourceBucket }}' \\",
          "  --archive-bucket '${var.archive_bucket_name}' \\",
          "  --secret-name '${var.source_credentials_secret_name}' \\",
          "  --region '${var.aws_region}'",
        ]
      }
    }]
  })

  tags = local.tags
}
```

- [ ] **Step 5: Add the outputs**

Append to `modules/copy-runner/outputs.tf`:

```hcl
output "launch_template_id" {
  value       = aws_launch_template.runner.id
  description = "Launch template the operator starts the runner from."
}

output "ssm_document_name" {
  value       = aws_ssm_document.snapshot.name
  description = "SSM Command document that runs one snapshot copy."
}
```

- [ ] **Step 6: Run the tests to verify they pass**

```bash
cd modules/copy-runner && tofu init && tofu test
```

Expected: `Success! 6 passed, 0 failed.` (3 from `network.tftest.hcl`, 3 from `compute.tftest.hcl`.)

- [ ] **Step 7: Commit**

```bash
tofu fmt -recursive && git add modules/copy-runner/ && git commit -m "feat: add runner launch template and SSM command document

IMDSv2 is required with a hop limit of 1: under IMDSv1 any SSRF on the box
could read the instance role's credentials, which can write into the
archive.

The SSM document takes SnapshotMonth as a parameter and the runbook says to
reuse the same value when resuming. Objects already written incur Deep
Archive's 180-day minimum whether kept or not, so retrying into a fresh
prefix orphans them and bills six months for nothing."
```

---

## Task 6: Wire the module and write the runbook

**Files:**
- Modify: `envs/prod/main.tf` (add the `copy_runner` module block)
- Modify: `envs/prod/variables.tf` (add `runner_instance_type`)
- Modify: `envs/prod/outputs.tf` (add runner outputs)
- Create: `docs/runbook-snapshot.md`

**Interfaces:**
- Consumes: every output from Tasks 1–3.
- Produces: `envs/prod` outputs `runner_launch_template_id` and `runner_ssm_document_name`, which the runbook references.

- [ ] **Step 1: Wire the module**

Add to `envs/prod/main.tf`, after the existing `observability` module block:

```hcl
locals {
  # Constructed, not read: bootstrap/ and envs/prod do not share state, and an
  # IAM ARN does not need the principal to exist at plan time. Same pattern as
  # cleanup_role_arn above.
  runner_instance_profile_arn = "arn:aws:iam::${var.account_id}:instance-profile/cloud-hub-backup-runner"
  flow_log_role_arn           = "arn:aws:iam::${var.account_id}:role/cloud-hub-backup-flow-logs"
}

module "copy_runner" {
  source = "../../modules/copy-runner"

  aws_region                     = var.aws_region
  runner_instance_profile_arn    = local.runner_instance_profile_arn
  flow_log_role_arn              = local.flow_log_role_arn
  archive_bucket_name            = var.archive_bucket_name
  source_credentials_secret_name = module.archive_bucket.source_credentials_secret_name
  instance_type                  = var.runner_instance_type
}
```

Both ARNs are constructed rather than read, for the same reason `cleanup_role_arn` already is: `bootstrap/` and `envs/prod` do not share state, and an IAM ARN does not need the principal to exist at plan time.

**Confirm the flow-log role's actual name before wiring it.** Task 2 created it in `bootstrap/operational-roles.tf`; read the resource rather than trusting the string above, because a mismatched constructed ARN fails at apply with a confusing IAM error rather than at plan.

- [ ] **Step 2: Add the variable and outputs**

Append to `envs/prod/variables.tf`:

```hcl
variable "runner_instance_type" {
  type        = string
  description = "Copy runner instance type. The default sustains ~30 Gbps for about $0.86/hour."
  default     = "c7gn.4xlarge"
}
```

Append to `envs/prod/outputs.tf`:

```hcl
output "runner_launch_template_id" {
  value       = module.copy_runner.launch_template_id
  description = "Launch template the operator starts the copy runner from."
}

output "runner_ssm_document_name" {
  value       = module.copy_runner.ssm_document_name
  description = "SSM document that runs one snapshot copy."
}
```

- [ ] **Step 3: Validate**

```bash
tofu fmt -recursive -check && cd envs/prod && tofu init -backend=false && tofu validate
```

Expected: `Success! The configuration is valid.`

- [ ] **Step 4: Write the runbook**

Create `docs/runbook-snapshot.md`:

````markdown
# Runbook: taking a snapshot

A snapshot copies both source buckets into the archive under one dated
prefix. It is started by a person, because 2i2c issues temporary credentials
that no scheduled job can hold.

> ## What this run commits you to, before you run anything
>
> **The first object that lands starts a 180-day charge that nothing cancels.**
> Deep Archive bills a 180-day minimum storage duration *per object*: deleting
> an object sooner does not refund the remainder, it bills it immediately. At
> us-west-2 list price (~$0.00099 per GB-month), 51 TB is about **$52 a month
> — so roughly $300 committed the moment the copy starts writing**, whether
> the run finishes, whether the data turns out to be correct, and whether you
> delete it ten minutes later. Deep Archive also bills a per-object metadata
> overhead, so a very large object count pushes this figure up rather than
> down.
>
> That is the decision, and it is made *before* you send the first command,
> not at the end. Be sure of the source buckets and the snapshot month first.
>
> The rest is cheap or reversible: about **$10 of compute** for a ~12-hour run
> on a runner you terminate afterwards, and **no Object Lock retention is
> applied by this runbook** — a later plan does that, and only after
> verification. Until then the objects are deletable (by the cleanup role) and
> the only thing you cannot undo is the money.

## Before you start

**Use an administrator identity. CI credentials cannot run this runbook.**
Every AWS command below is outside `ci_apply`'s permissions, on purpose.
`ec2:RunInstances` is deliberately absent — `bootstrap/main.tf` says why:
granting it would complete the create-a-role / pass-it / run-something-with-it
triad that this project's IAM design exists to break. `ssm:SendCommand` and
`ec2:TerminateInstances` are absent for the same reason, and
`secretsmanager:PutSecretValue` because a third party's credentials must never
be something CI can write. CI *builds and manages* the launch template and the
SSM document; **using** them is an administrator action. If something here
returns `AccessDenied`, check which identity you are holding before you change
any policy.

1. **Get fresh credentials from 2i2c.** Ask for all three parts — access key
   id, secret access key, **and session token**. Temporary credentials are
   useless without the token, and it is the part people forget to paste. Ask
   how long the session lasts; the source infrastructure sets a 12-hour
   ceiling, but the issuer may grant less.

2. **Write them into Secrets Manager.** They never pass through OpenTofu, so
   this is out-of-band and deliberate.

   **Do not pass them as `--secret-string '{...}'`.** A command's arguments
   are world-readable in `ps` for as long as it runs, and the whole line is
   appended to your shell history file, where a third party's live session
   token then sits in plaintext long after it expires. Go through a
   short-lived file instead:

   ```bash
   umask 077                     # so the file is created 0600, not 0644
   CREDS_FILE="$(mktemp)"
   ```

   Now open `$CREDS_FILE` in an editor and paste this shape into it, filling
   in the three values 2i2c gave you:

   ```json
   {"aws_access_key_id":"...","aws_secret_access_key":"...","aws_session_token":"..."}
   ```

   ```bash
   "${EDITOR:-vi}" "$CREDS_FILE"
   ```

   Use an editor rather than `echo` or a heredoc: anything you type at the
   prompt is recorded in history, and a heredoc body is recorded along with
   the command that opened it. Then hand the CLI the *path*, which is all
   that reaches argv, and delete the file:

   ```bash
   aws secretsmanager put-secret-value \
     --secret-id cloud-hub-backup/source-credentials \
     --region us-west-2 \
     --secret-string "file://$CREDS_FILE"

   rm -f "$CREDS_FILE"
   ```

   Do the `rm` now, not after the copy. The runner fetches the value from
   Secrets Manager, never from this file.

3. **Choose the snapshot month** in `YYYY-MM` form, for example `2026-08`.
   **Write it down.** If this run fails and you resume, you must use the same
   value — see Resuming below.

## Running it

Start a runner from the launch template:

```bash
aws ec2 run-instances \
  --launch-template "LaunchTemplateId=$(cd envs/prod && tofu output -raw runner_launch_template_id)" \
  --instance-initiated-shutdown-behavior terminate \
  --region us-west-2
```

(`--instance-initiated-shutdown-behavior terminate` is what makes the deadman
timer under "Don't leave the runner running" below actually terminate rather
than merely stop. Set it here; it cannot be changed by the timer later.)

> ### If this fails with "not supported in your requested Availability Zone"
>
> `modules/copy-runner/network.tf` sets no `availability_zone` on
> `aws_subnet.runner`, so AWS chose one when the subnet was first created —
> and `c7gn.4xlarge` is not offered in every us-west-2 AZ. When the two do not
> line up, `run-instances` fails immediately with `Unsupported: Your requested
> instance type (c7gn.4xlarge) is not supported in your requested Availability
> Zone`.
>
> **This is not a runbook step to retry.** A subnet's AZ is immutable, so the
> real fix is infrastructure work: set `availability_zone` on
> `aws_subnet.runner` to one that does offer the type and re-apply, which
> **replaces the subnet** and everything anchored to it (the route-table
> association, the VPC endpoint association's effect on it, the flow log).
> Raise it as a change, do not improvise it mid-run. To see which AZ you have
> and which ones would work:
>
> ```bash
> aws ec2 describe-instance-type-offerings \
>   --location-type availability-zone \
>   --filters Name=instance-type,Values=c7gn.4xlarge \
>   --region us-west-2 \
>   --query 'InstanceTypeOfferings[].Location' --output text
>
> aws ec2 describe-subnets --region us-west-2 \
>   --filters Name=tag:Name,Values=cloud-hub-backup-runner \
>   --query 'Subnets[0].AvailabilityZone' --output text
> ```
>
> **Stopgap for a single run**, if you need to copy today: override the type
> at launch with `--instance-type <type>` — RunInstances parameters win over
> the launch template. It **must stay Graviton/arm64**: the AMI is the arm64
> AL2023 alias and `user_data` installs the `linux-arm64` rclone build, so an
> x86 type boots and then fails on `Exec format error`. Expect a longer run at
> lower network throughput, and note that a longer run is more likely to
> outlast the 12-hour credential window — which is survivable, because the
> copy resumes (see below).

**Wait for the instance to register with Systems Manager** before you send it
anything — a brand-new instance ID is not yet a valid SSM target, and a
command sent before registration does not run at all; it sits unreachable
until SSM eventually marks it undeliverable, which wastes real clock time
without telling you why. Poll until this returns `Online`:

```bash
aws ssm describe-instance-information \
  --filters "Key=InstanceIds,Values=<instance-id>" \
  --region us-west-2 \
  --query 'InstanceInformationList[0].PingStatus' --output text
```

Once it's `Online`, send the copy — you do **not** need to separately wait for
rclone and boto3 to finish installing. The command document's first step
blocks on `cloud-init status --wait` and only proceeds once the instance's
boot script has reached a final state, so a command sent the moment the
instance registers just waits in place until setup completes. If setup
*failed*, that same first step fails loudly with:

```
REFUSING TO RUN: cloud-init did not finish provisioning this instance
successfully -- rclone and/or boto3 may not be installed yet. Check
cloud-init status and retry once it reports done.
```

That message means something broke during boot (check `/var/log/cloud-init-output.log`
on the instance via SSM Session Manager) — it does not mean you sent the
command too early. Sending early relative to SSM registration (the poll
above) and sending early relative to boot completion (handled by the
document itself) are two different failure modes; only the first one is
yours to avoid.

Send the copy for each source bucket. Run them one at a time unless you have
deliberately sized the instance for both — this repo backs up
`reflective-persistent-prod` and `reflective-persistent-prod-large`:

```bash
aws ssm send-command \
  --document-name "$(cd envs/prod && tofu output -raw runner_ssm_document_name)" \
  --instance-ids "<instance-id>" \
  --region us-west-2 \
  --parameters 'SnapshotMonth=2026-08,SourceBucket=reflective-persistent-prod'
```

```bash
aws ssm send-command \
  --document-name "$(cd envs/prod && tofu output -raw runner_ssm_document_name)" \
  --instance-ids "<instance-id>" \
  --region us-west-2 \
  --parameters 'SnapshotMonth=2026-08,SourceBucket=reflective-persistent-prod-large'
```

## Watching it run

rclone logs statistics every minute, but **`aws ssm get-command-invocation`
will not show them to you.** Three documented reasons:

- `StandardOutputContent` is *empty* until the invocation reaches a terminal
  state. AWS's API reference is explicit: "If the command hasn't finished
  running, if `ExecutionStatus` is neither Succeeded nor Failed, then this
  string is empty." For a 12-hour copy that means it returns nothing for
  12 hours, and then everything at once.
- When it does return, it is capped at the **first 24,000 characters** of
  stdout, and `StandardErrorContent` at the first **8,000** of stderr.
- rclone logs to **stderr** by default, so the `--stats 1m` blocks land in the
  8,000-character field — roughly the first half-hour of a twelve-hour run.

There is no durable copy elsewhere, and adding one is not a runbook change.
`aws_ssm_document` has no output-configuration attribute at all — S3 and
CloudWatch destinations are `send-command` parameters, not document
properties — and each needs a permission the runner does not have.
`AmazonSSMManagedInstanceCore`, the only managed policy on
`cloud-hub-backup-runner`, grants **no `logs:` action whatsoever**, so
`--cloud-watch-output-config` would be accepted and then silently deliver
nothing; `--output-s3-bucket-name` would need an `s3:PutObject` the runner
holds only under the archive's `snapshots/*` prefix, which would file run logs
into Deep Archive under the same 180-day minimum as the data. Both are IAM
changes in `bootstrap/`, deliberately out of scope for this plan.

**Watch it from the instance instead.** Open a shell with Session Manager
(this needs the `session-manager-plugin` installed locally):

```bash
aws ssm start-session --target "<instance-id>" --region us-west-2
```

SSM Agent writes each invocation's `stdout` and `stderr` to files under
`/var/lib/amazon/ssm/`. Locate this command's, then follow it:

```bash
sudo find /var/lib/amazon/ssm -path "*<command-id>*" -name stderr
sudo tail -f <the path that printed>
```

`stderr` is the one to watch — that is where rclone's per-minute statistics
go. `stdout` holds only the driver's single `copying into ...` line.

**Telling a stalled run from a slow one.** A healthy run appends a stats block
every minute. If the file stops growing for several minutes, that is a stall
rather than slowness, and it is worth checking the invocation's own status:

```bash
aws ssm list-command-invocations \
  --command-id "<command-id>" --details --region us-west-2 \
  --query 'CommandInvocations[0].[Status,StatusDetails]' --output text
```

If `find` turns up nothing at all, the copy never started. Check
`sudo tail -100 /var/log/cloud-init-output.log` for a boot failure and
`/var/log/amazon/ssm/` for the agent's own logs.

## Resuming after a failure

The most likely failure is credential expiry partway through. To resume:

1. Get fresh credentials and repeat the `put-secret-value` above.
2. Re-send the command **with the same `SnapshotMonth`**.

`rclone copy --size-only` lists the destination and skips objects already
there, so a resumed run continues rather than restarting.

> **Never resume into a different month.** Objects already written incur Deep
> Archive's 180-day minimum charge whether you keep them or not. A new prefix
> orphans everything copied so far and bills roughly six months of storage for
> data you will not use. Whatever `SnapshotMonth` you wrote down in step 3 is
> the one you use for every resend, no matter how many days this takes or how
> many times credentials expire in between.

## Don't leave the runner running

Set this up **when you launch**, not when you finish. At about $0.86/hour a
forgotten runner costs roughly **$620 a month** — more than the 51 TB it
copied costs to store — and "terminate it when you're done" is an intention,
not a control. Nothing in this repository watches instance runtime; the
observability module alarms on the archive bucket, not on EC2.

**A deadman timer on the instance itself** is the one that survives you
closing your laptop. Arm it as soon as the copy is running:

```bash
aws ssm send-command \
  --document-name AWS-RunShellScript \
  --instance-ids "<instance-id>" \
  --region us-west-2 \
  --parameters 'commands=["shutdown -h +1440"]'
```

1440 minutes is 24 hours — twice the expected run. Because you launched with
`--instance-initiated-shutdown-behavior terminate`, that shutdown terminates
the instance rather than merely stopping it, so the bill actually ends. If you
launched without that flag it will only *stop*, which still ends the hourly
compute charge and leaves about $1.60/month of EBS.

Yes, this can kill a copy that is still running. That is the right trade: the
copy is resumable by design, so the cost of being cut off is the compute
already spent, while the cost of not being cut off is $620 a month. If a run
genuinely needs longer, re-arm it deliberately rather than disarming it:

```bash
aws ssm send-command --document-name AWS-RunShellScript \
  --instance-ids "<instance-id>" --region us-west-2 \
  --parameters 'commands=["shutdown -c; shutdown -h +1440"]'
```

**A backstop that catches the common case** — copy finished, operator moved on
— if you want belt and braces. A CloudWatch alarm that terminates the instance
after three hours of idle network, which is what a finished-and-forgotten
runner looks like:

```bash
aws cloudwatch put-metric-alarm \
  --alarm-name cloud-hub-backup-runner-idle \
  --namespace AWS/EC2 --metric-name NetworkOut --statistic Average \
  --dimensions Name=InstanceId,Value="<instance-id>" \
  --period 3600 --evaluation-periods 3 --threshold 10000000 \
  --comparison-operator LessThanThreshold --treat-missing-data notBreaching \
  --alarm-actions arn:aws:automate:us-west-2:ec2:terminate \
  --region us-west-2
```

**Create this only after you have confirmed the copy is actually moving
bytes**, not at launch. Two details are load-bearing and both are easy to get
wrong:

- `notBreaching`, not `breaching`. A *running but idle* instance still
  publishes `NetworkOut` datapoints — low ones — so the alarm fires on real
  data. The metric only goes missing once the instance is already gone, which
  is precisely when you do not want an action. Setting `breaching` instead
  would arm a timer that can fire during boot, before any datapoint exists.
- The threshold is bytes per datapoint, and EC2 publishes `NetworkOut` as a
  5-minute total. 10 MB per five minutes is deep idle; a runner uploading at
  even 1 Gbps is four orders of magnitude above it.

Delete the alarm along with the instance — it is scoped to one instance ID and
becomes dead weight the moment that ID is gone.

## When it finishes

Terminate the runner — it costs about $0.86/hour and has nothing left to do:

```bash
aws ec2 terminate-instances --instance-ids "<instance-id>" --region us-west-2

aws cloudwatch delete-alarms --alarm-names cloud-hub-backup-runner-idle \
  --region us-west-2   # only if you created it above
```

Verification, Object Lock retention, and cleanup of the previous snapshot are
**not** part of this runbook. Until the plan that adds them lands, the objects
you just wrote are unverified and unlocked. Do not delete a previous snapshot
by hand on the strength of this run alone.
````

- [ ] **Step 5: Full verification**

```bash
python3 -m pytest tests/ -v
```

then each module:

```bash
for m in bootstrap modules/log-bucket modules/archive-bucket modules/observability modules/copy-runner; do
  echo "== $m"; (cd "$m" && tofu init -backend=false >/dev/null && tofu test)
done
```

then:

```bash
pre-commit run --all-files
```

Expected: everything green, no `SKIP=` needed.

- [ ] **Step 6: Commit**

```bash
git add envs/prod/ docs/runbook-snapshot.md && git commit -m "feat: wire the copy runner and add the snapshot runbook

The runbook is written for someone who has not read the design. It leads
with getting all three credential parts from 2i2c, because a missing
session token is the most likely first failure, and it repeats the
same-month rule at the point of resuming rather than only in the design
doc.

It also says plainly what this plan does not yet do: the objects are
unverified and unlocked until the next plan lands, so a previous snapshot
must not be deleted on the strength of a copy alone."
```

---

## Self-Review

**Spec coverage.** Against the spec's sections:

| Spec section | Covered by |
| --- | --- |
| §5.1 snapshot layout | Task 4, `snapshot_destination` |
| §5.2 retry rule (same prefix) | Task 4 validation + Task 6 runbook |
| §6 copy lane, two remotes | Tasks 3 and 4 |
| §6 S3 Gateway Endpoint | Task 2, with a NAT guard test |
| §6.2 flags (`--size-only`, `DEEP_ARCHIVE`) | Task 4 |
| §5.3 cleanup gate | **Plan 2b** |
| §7 verification | **Plan 2b** |
| §9 remaining alarms, S3 Inventory | **Plan 2b** |
| §10 orchestration | **Plan 2b** |
| §13 object count measurement | **Plan 2b** Preflight |

Every gap is named in the scope boundary. The cleanup **role** is created here even though the cleanup **gate** is 2b's, because until that role exists the archive bucket policy permits deletion by nobody at all.

**Placeholder scan.** No `TBD`, `TODO`, "add error handling", or "similar to Task N". Two steps deliberately provoke a guard into failing and restore afterwards: Task 1 Step 8 adds `s3:DeleteObject` to the runner, and Task 2 Step 7 flips the NAT gateway count.

**Type consistency.** `build_rclone_config(source_creds, region)` is defined in Task 3 and imported under that name in Task 4. `snapshot_destination(archive_bucket, snapshot_month, source_bucket)` and `rclone_argv(...)` are defined in Task 4 and named identically in its tests. Role names `cloud-hub-backup-runner` and `cloud-hub-backup-cleanup` are identical in Task 1's resources, Task 1's outputs, Task 5's test fixture, and Task 6's constructed ARN. The SSM document name `cloud-hub-backup-snapshot` is `"${var.name_prefix}-snapshot"` with `name_prefix` defaulting to `cloud-hub-backup`, matching Task 5's assertion and Task 6's runbook.

**Constructs verified empirically before handover**, against OpenTofu 1.11.4:

| Assumption | Result |
| --- | --- |
| `length(aws_security_group.x.ingress) == 0` asserts "no inbound" | **Refuted.** The inline `ingress` attribute is a computed set, unknown at plan time — "Condition expression could not be evaluated". Plan corrected to standalone `aws_vpc_security_group_ingress_rule` with `count = 0`. |
| `count = 0` on `aws_nat_gateway` validates and its absence is assertable | Confirmed |
| `aws_launch_template.metadata_options[0].http_tokens` is readable at plan time | Confirmed |
| `associate_public_ip_address` compares as a string | Confirmed, wrapped in `tostring()` for safety |
| Standalone egress rule attributes are readable at plan time | Confirmed |
| The `aws_ssm_parameter` AMI lookup works in a credential-free test | **Refuted.** It is a real `GetParameter` call and fails with `UnrecognizedClientException`, having actually contacted AWS. Task 5's test now carries an `override_data` block. |
| `override_data` keeps the suite credential-free while the rest plans for real | Confirmed with an empty `HOME` and no `AWS_*` variables |
| `aws_iam_instance_profile.role` derived by splitting an ARN is readable at plan time | Confirmed |
| `aws_ssm_document.content` built by `yamlencode` is regex-assertable at plan time | Confirmed |
| `file()` embedding of Python source survives `yamlencode`, and the heredocs round-trip through YAML into runnable shell | Confirmed — rendered the document, executed the generated script in a sandbox, and the fallback import resolved standalone |

**Two risks worth stating plainly.**

First, `aws_iam_instance_profile.runner.role` is derived by splitting `var.runner_role_arn`. I verified the derivation resolves correctly at plan time, and Task 5's test asserts it — but it remains fragile to an ARN carrying a path, which `reverse(split("/", ...))[0]` would silently mishandle by returning the role name while discarding the path. This project's roles have no paths, so it is correct today; a reviewer should decide whether to accept that or take the role *name* as a separate variable instead of parsing it out of an ARN.

Second, none of this is exercised against real AWS. Every test asserts configuration shape; the first real run is the first time the Gateway Endpoint routing, the SSM document, and the runner's permissions are tested together. Treat the first snapshot as the verification pass, run it against the smaller source bucket first, and watch for `AccessDenied` — the same lesson the foundation plan recorded when two Deny statements passed every structural test and still blocked legitimate calls.
