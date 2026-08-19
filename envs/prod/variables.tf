variable "aws_region" {
  type        = string
  description = "Must match the source buckets' region for zero-cost transfer."
  default     = "us-west-2"

  validation {
    condition     = var.aws_region == "us-west-2"
    error_message = "The source buckets are in us-west-2; a different region would incur cross-region transfer charges."
  }
}

variable "account_id" {
  type        = string
  description = "Backup account ID. Supplied via a gitignored tfvars file; never committed."

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account ID."
  }
}

variable "archive_bucket_name" {
  type        = string
  description = "Globally unique name for the archive bucket."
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

variable "alert_email" {
  type        = string
  description = "Address subscribed to the alert topic. Optional when Slack is configured."
  default     = ""
}

variable "slack_workspace_id" {
  type        = string
  description = "AWS Chatbot Slack workspace ID, or empty to skip Chatbot."
  default     = ""
}

variable "slack_channel_id" {
  type        = string
  description = "Slack channel ID, or empty to skip Chatbot."
  default     = ""
}

variable "runner_instance_type" {
  type        = string
  description = "Copy runner instance type. The default sustains ~30 Gbps for about $0.86/hour."
  default     = "c7gn.4xlarge"
}
