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
  EOT
  default     = "reflective-cloud-hub-archive"
}
