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
          "cloud-init status --wait || { echo 'REFUSING TO RUN: cloud-init has not finished provisioning this instance successfully, so rclone may be missing. Run `cloud-init status --long`: if it says running, wait and re-send. If it says error, this instance is broken -- read /var/log/cloud-init-output.log, terminate it, and launch a fresh one rather than retrying.' >&2; exit 1; }",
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
