# Container only. There is deliberately no aws_secretsmanager_secret_version
# resource here, and that resource type is forbidden repo-wide by
# tests/test_repo_safety.py.
#
# OpenTofu records resource attributes in state. Creating a version through
# OpenTofu would write 2i2c's credentials into the state file, which lives in
# a bucket shared across projects. Instead the operator writes the value
# out-of-band immediately before each run:
#
#   aws secretsmanager put-secret-value \
#     --secret-id cloud-hub-backup/source-credentials \
#     --secret-string "$(cat <<'JSON'
#   {"aws_access_key_id":"...","aws_secret_access_key":"...","aws_session_token":"..."}
#   JSON
#   )"
#
# OpenTofu never sees the value, so it never enters state.
resource "aws_secretsmanager_secret" "source_credentials" {
  name        = "cloud-hub-backup/source-credentials"
  description = "Temporary read credentials for the 2i2c source account. Value set out-of-band, never by OpenTofu."

  recovery_window_in_days = 7

  tags = var.tags
}
