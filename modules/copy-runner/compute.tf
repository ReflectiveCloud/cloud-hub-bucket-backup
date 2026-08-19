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

  user_data = base64encode(<<-EOT
    #!/bin/bash
    set -euo pipefail
    dnf install -y rclone python3-pip
    mkdir -p /opt/cloud-hub-backup
  EOT
  )

  tag_specifications {
    resource_type = "instance"
    tags          = merge(local.tags, { Name = "${var.name_prefix}-runner" })
  }

  tags = local.tags
}
