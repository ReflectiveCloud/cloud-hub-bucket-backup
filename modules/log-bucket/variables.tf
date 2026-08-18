variable "bucket_name" {
  type        = string
  description = "Name of the access-log bucket."
}

variable "source_bucket_name" {
  type        = string
  description = <<-EOT
    Name of the bucket whose access logs land here. Passed as a name rather
    than an ARN so the archive bucket can depend on this module's outputs
    without creating a dependency cycle.
  EOT
}

variable "account_id" {
  type        = string
  description = "Backup account ID, used to scope the log-delivery grant."
}

variable "log_retention_days" {
  type        = number
  description = "Days to retain access logs before expiry."
  default     = 90
}

variable "tags" {
  type        = map(string)
  description = "Tags applied to the bucket."
  default     = {}
}
