variable "bucket_name" {
  type        = string
  description = "Globally unique name for the archive bucket."
}

variable "log_bucket_id" {
  type        = string
  description = "Name of the bucket that receives this bucket's access logs."
}

variable "log_prefix" {
  type        = string
  description = "Prefix under which access logs are delivered."
}

# Not yet referenced in this module: the bucket policy that reads it is
# added in Task 5.
# tflint-ignore: terraform_unused_declarations
variable "cleanup_role_arn" {
  type        = string
  description = <<-EOT
    The only principal permitted to delete object versions. Every other
    principal is denied by bucket policy.
  EOT
}

# Not yet referenced in this module: the bucket policy that reads it is
# added in Task 5.
# tflint-ignore: terraform_unused_declarations
variable "max_retention_days" {
  type        = number
  description = <<-EOT
    Ceiling on Object Lock retention, enforced by bucket policy. Guards
    against a typo irreversibly locking the archive: COMPLIANCE mode cannot
    be shortened or removed by anyone, including the root user.
  EOT
  default     = 200

  validation {
    condition     = var.max_retention_days > 180 && var.max_retention_days <= 400
    error_message = "max_retention_days must exceed the 180-day applied retention and stay well under a year."
  }
}

variable "tags" {
  type        = map(string)
  description = "Tags applied to the bucket."
  default     = {}
}
