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
  #     has no repo to resolve against. rclone.org's own install script
  #     autodetects the architecture (aarch64 here, for the Graviton default)
  #     and is what its docs recommend for exactly this situation.
  #   * boto3: tracked as an open, unfulfilled package request against
  #     amazonlinux/amazon-linux-2023 (issue #322) -- there is no dnf package
  #     to install, on any AL2023 release. pip3, from python3-pip, is the
  #     only route.
  # Neither claim was verified against a live instance -- this project has no
  # AWS credentials available and tofu apply is out of scope for this plan --
  # so this is documented research, not an observed dnf/pip run. If either
  # assumption is wrong, `set -euo pipefail` means user_data aborts silently
  # here and the runner never gets rclone or boto3.
  user_data = base64encode(<<-EOT
    #!/bin/bash
    set -euo pipefail
    dnf install -y python3-pip
    curl -fsS https://rclone.org/install.sh | bash
    pip3 install boto3
    mkdir -p /opt/cloud-hub-backup
  EOT
  )

  tag_specifications {
    resource_type = "instance"
    tags          = merge(local.tags, { Name = "${var.name_prefix}-runner" })
  }

  tags = local.tags
}
