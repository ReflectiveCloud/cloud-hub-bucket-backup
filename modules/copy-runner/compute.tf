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

  # rclone has no AL2023 dnf package -- checked against AWS's own AL2023
  # docs and its package-request tracker, not assumed: it is not in AL2023's
  # base repos or its curated Extras/SPAL set, and EPEL is NOT officially
  # supported on AL2023 (`dnf install epel-release` fails there; that route
  # only works on AL2), so `dnf install rclone` has no repo to resolve
  # against. That claim was not verified against a live instance -- this
  # project has no AWS credentials available and tofu apply is out of scope
  # for this plan -- so this is documented research, not an observed dnf run.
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
  # There is no boto3 install here, on purpose. The first real run of this
  # system failed at boot on exactly that line: it pinned boto3==1.43.74,
  # which needs a newer Python than AL2023's system python3 (measured on the
  # instance at 3.9.25) can satisfy -- the highest version installable there
  # is 1.42.97. AWS CLI v2 is preinstalled on this AMI (also measured on the
  # instance, at /usr/bin/aws, v2.33.15), and scripts/copy_driver.py now
  # shells out to it for the one Secrets Manager call this runner makes.
  # That drops the pip install, the version pin that would rot against a
  # moving platform floor, a network fetch at every boot, and a
  # supply-chain dependency -- not just a version bump to patch this one
  # mismatch. python3-pip is dropped from the dnf line below for the same
  # reason: nothing on this box is pip-installed anymore.
  #
  # unzip is added to the dnf line explicitly, not left to chance: rclone's
  # archive needs it, and the instance log from the boto3 failure above
  # showed unzip already present -- but treating "it happened to be there"
  # as reliable is the exact assumption that caused that failure. An
  # explicit install is a no-op when a package is already satisfied, so it
  # costs nothing to keep here even though this AMI apparently ships it.
  user_data = base64encode(<<-EOT
    #!/bin/bash
    set -euo pipefail
    dnf install -y unzip

    RCLONE_VERSION=v1.75.0
    RCLONE_ZIP=rclone-$RCLONE_VERSION-linux-arm64.zip
    RCLONE_SHA256=d0ad88ba4c8e285b7c9efa591e0ab643280a91741e13c27f3a9c0957ccfa5203

    cd /tmp
    curl -fsSL -o "$RCLONE_ZIP" "https://downloads.rclone.org/$RCLONE_VERSION/$RCLONE_ZIP"
    echo "$RCLONE_SHA256  $RCLONE_ZIP" | sha256sum -c -
    unzip -q "$RCLONE_ZIP"
    install -m 755 "rclone-$RCLONE_VERSION-linux-arm64/rclone" /usr/local/bin/rclone
    rm -rf "$RCLONE_ZIP" "rclone-$RCLONE_VERSION-linux-arm64"

    mkdir -p /opt/cloud-hub-backup
  EOT
  )

  tag_specifications {
    resource_type = "instance"
    tags          = merge(local.tags, { Name = "${var.name_prefix}-runner" })
  }

  tags = local.tags
}
