# Container only. There is deliberately no aws_secretsmanager_secret_version
# resource here, and that resource type is forbidden repo-wide by
# tests/test_repo_safety.py.
#
# OpenTofu records resource attributes in state. Creating a version through
# OpenTofu would write 2i2c's credentials into the state file, which lives in
# a bucket shared across projects. Instead the operator writes the value
# out-of-band immediately before each run, via a short-lived file:
#
#   umask 077
#   CREDS_FILE="$(mktemp)"
#   "${EDITOR:-vi}" "$CREDS_FILE"      # paste the three values in the editor
#   aws secretsmanager put-secret-value \
#     --secret-id cloud-hub-backup/source-credentials \
#     --secret-string "file://$CREDS_FILE"
#   rm -f "$CREDS_FILE"
#
# NOT via --secret-string '{...}' and NOT via a heredoc, which is what this
# comment used to show. Both leak a third party's LIVE session token: argument
# vectors are world-readable in `ps` while the command runs, and everything
# typed at the prompt -- heredoc bodies included -- is appended to the shell
# history file, where it outlives the credential by months. Passing the path
# means only the path reaches argv. docs/runbook-snapshot.md carries the same
# procedure with the reasoning spelled out.
#
# OpenTofu never sees the value, so it never enters state.
#
# trivy AVD-AWS-0098 ("Secrets Manager should use customer managed keys")
# wants a CMK here. Declined for the same reason as the archive bucket's
# SSE-S3 choice: the default aws/secretsmanager key already encrypts the
# value at rest, and a CMK would add a key whose loss or policy mistake is a
# new way to lose access to a credential that is rewritten out-of-band before
# every run anyway. The threat this module actually guards against is the
# value reaching OpenTofu state, which is handled above.
#trivy:ignore:AVD-AWS-0098
resource "aws_secretsmanager_secret" "source_credentials" {
  name        = "cloud-hub-backup/source-credentials"
  description = "Temporary read credentials for the 2i2c source account. Value set out-of-band, never by OpenTofu."

  recovery_window_in_days = 7

  tags = var.tags
}
