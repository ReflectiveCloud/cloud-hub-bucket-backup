variable "archive_bucket_id" {
  type        = string
  description = "Archive bucket to monitor."
}

variable "alert_email" {
  type        = string
  description = <<-EOT
    Address subscribed to the alert topic. Optional: leave empty to use Slack
    alone. When set, AWS emails a confirmation link that someone must click —
    until then the subscription sits in PendingConfirmation and every alarm
    goes nowhere, silently.
  EOT
  default     = ""
}

variable "slack_workspace_id" {
  type        = string
  description = <<-EOT
    AWS Chatbot Slack workspace ID. Not a credential. Leave empty to skip
    Chatbot entirely. The workspace must first be authorized once in the
    AWS console, which cannot be automated.
  EOT
  default     = ""
}

variable "slack_channel_id" {
  type        = string
  description = "Slack channel ID to post alerts into. Not a credential."
  default     = ""
}

variable "chatbot_role_arn" {
  type        = string
  description = <<-EOT
    ARN of the IAM role AWS Chatbot assumes to render alarm context. Created
    by bootstrap/ (enable_chatbot = true), not by this module: the apply role
    holds no IAM write action, so a role declared here could never be created
    by CI.

    Chatbot is configured only when this is set AND both Slack IDs are set.
    Leaving it empty with Slack IDs present does not half-configure Chatbot --
    it counts as no Slack channel at all, which the alert-channel precondition
    then reports.
  EOT
  default     = ""
}

variable "tags" {
  type        = map(string)
  description = "Tags applied to created resources."
  default     = {}
}
