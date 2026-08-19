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
}
