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
