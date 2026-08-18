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

variable "tags" {
  type        = map(string)
  description = "Tags applied to created resources."
  default     = {}
}
