variable "github_repository" {
  type        = string
  description = "The GitHub repository allowed to assume the CI roles, as owner/name."

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$", var.github_repository))
    error_message = "github_repository must be exactly owner/name with no wildcards."
  }
}

variable "account_id" {
  type        = string
  description = <<-EOT
    Backup account ID. Used to construct the OIDC provider ARN as a string
    rather than referencing the resource attribute, because a resource ARN is
    unknown at plan time and one unknown value renders the whole trust policy
    JSON unassertable.
  EOT

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account ID."
  }
}

variable "aws_region" {
  type        = string
  description = "Region for the provider. All resources here are global IAM, but the provider requires it."
  default     = "us-west-2"
}

variable "archive_bucket_name" {
  type        = string
  description = <<-EOT
    Name of the immutable archive bucket. The apply role's Deny on
    retention-weakening actions is scoped to exactly this bucket ARN, so a
    later task's separate log bucket keeps its own lifecycle rule.

    MUST MATCH envs/prod's archive_bucket_name. ci_apply's entire S3 allowlist
    and its immutability Deny derive from THIS copy, so a mismatch scopes CI's
    permissions to a bucket that does not exist while leaving the real one
    unprotected and unwritable. S3 bucket names are globally unique, so an
    operator who has to pick a different name must change it in BOTH roots.
  EOT
  default     = "reflective-cloud-hub-archive"

  validation {
    # A real S3 bucket name check, not just a length floor: 3-63 characters,
    # lowercase letters, digits, hyphens and dots only, starting and ending
    # alphanumeric. An empty string -- what GitHub Actions produces for an
    # UNSET vars.* reference, which then OVERRIDES this default rather than
    # falling back to it -- fails this same regex, so the likely real-world
    # trigger is named explicitly in the error below rather than left for
    # whoever hits it to reverse-engineer.
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.archive_bucket_name))
    error_message = "archive_bucket_name must be a valid S3 bucket name: 3-63 characters, lowercase letters, digits, hyphens and dots only, starting and ending with a letter or digit. An empty value here almost always means the ARCHIVE_BUCKET_NAME repository variable is unset in GitHub Actions -- an unset vars.* expands to \"\", which OVERRIDES this variable's default instead of falling back to it."
  }
}

variable "enable_chatbot" {
  type        = bool
  description = <<-EOT
    Create the AWS Chatbot service role, cloud-hub-backup-chatbot.

    Set true when envs/prod configures Slack (slack_workspace_id and
    slack_channel_id). The role must exist before envs/prod is applied:
    ci_apply holds no IAM write action at all -- bootstrap owns all IAM -- so
    CI cannot create it, and aws_chatbot_slack_channel_configuration cannot be
    created without it.

    A single boolean rather than the two Slack IDs: bootstrap needs to know
    only WHETHER Slack is in use, and duplicating the IDs across two roots
    would create a second value that can silently disagree with envs/prod.
  EOT
  default     = false
}

variable "source_credentials_secret_name" {
  type        = string
  description = <<-EOT
    Name of the Secrets Manager secret holding the 2i2c read credentials. The
    runner role is granted read on exactly this secret. Must match the value
    created by the archive-bucket module, which is
    cloud-hub-backup/source-credentials.
  EOT
  default     = "cloud-hub-backup/source-credentials"
}
