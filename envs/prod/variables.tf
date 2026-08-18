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
