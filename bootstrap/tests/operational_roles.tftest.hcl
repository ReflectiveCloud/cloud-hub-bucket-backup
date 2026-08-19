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

# data.aws_iam_openid_connect_provider.github (main.tf) is evaluated on every
# plan in this root, including the runs below that assert only on the
# operational roles. It is a genuine read against AWS, so without this
# override every run here would fail trying to reach AWS instead of
# exercising the assertions. Same override used in bootstrap/tests/oidc.tftest.hcl
# and, for the same reason, in modules/copy-runner/tests for its AMI lookup.
override_data {
  target = data.aws_iam_openid_connect_provider.github
  values = {
    arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
  }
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
