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
# files that execute. Verified that file() survives yamlencode, that the
# heredocs round-trip through YAML, and that the resulting shell runs.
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
      }
    }
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "runSnapshotCopy"
      inputs = {
        timeoutSeconds = "172800"
        runCommand = [
          "set -euo pipefail",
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
