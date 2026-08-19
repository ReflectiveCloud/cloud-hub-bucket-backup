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
