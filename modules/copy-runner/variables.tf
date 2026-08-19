variable "name_prefix" {
  type        = string
  description = "Prefix for every resource name in this module."
  default     = "cloud-hub-backup"
}

variable "aws_region" {
  type        = string
  description = "Region the runner operates in. Must match the archive bucket's region."
}

variable "vpc_cidr" {
  type        = string
  description = <<-EOT
    CIDR for the runner's VPC. A /24 is ample: this VPC holds at most a
    handful of instances, and only while a snapshot is running.
  EOT
  default     = "10.60.0.0/24"
}

variable "tags" {
  type        = map(string)
  description = <<-EOT
    Tags applied to every resource. The Project tag is NOT taken from here --
    network.tf pins it, because ci_apply's permissions are conditioned on its
    exact value and an inherited one denies the apply. See local.tags.
  EOT
  default     = {}
}

variable "flow_log_role_arn" {
  type        = string
  description = <<-EOT
    ARN of the role VPC Flow Logs assumes to deliver this VPC's records to
    CloudWatch Logs.

    Created in bootstrap/operational-roles.tf as cloud-hub-backup-flow-logs,
    not here: ci_apply holds no IAM write action, so an aws_iam_role declared
    in a CI-applied module fails at apply time with AccessDenied on
    iam:CreateRole. The caller constructs this ARN from the account ID, the
    same way modules/archive-bucket receives cleanup_role_arn -- the two roots
    do not share state.

    No default. A flow log with no delivery role is not a degraded audit trail,
    it is none at all, and an omission should stop the plan rather than quietly
    produce a VPC with no record of its traffic.
  EOT

  validation {
    # An UNSET GitHub Actions vars.* reference expands to the empty string and
    # OVERRIDES a default rather than falling back to it -- this repo has
    # already shipped one bug of exactly that shape (see the guard on
    # archive_bucket_name). An empty or malformed value here would otherwise
    # reach AWS as a flow log with an unusable DeliverLogsPermissionArn.
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/.+$", var.flow_log_role_arn))
    error_message = "flow_log_role_arn must be a full IAM role ARN, arn:aws:iam::<12-digit-account>:role/<name>. An empty value here usually means the variable that feeds it is unset in GitHub Actions -- an unset vars.* expands to \"\", which overrides rather than falls back."
  }
}

variable "runner_instance_profile_arn" {
  type        = string
  description = <<-EOT
    ARN of the instance profile created in bootstrap. An instance profile is an
    IAM resource, so ci_apply cannot create it -- it can only read it.
  EOT
}

variable "archive_bucket_name" {
  type        = string
  description = "Destination bucket for snapshots."
}

variable "source_credentials_secret_name" {
  type        = string
  description = "Secrets Manager secret the runner reads the 2i2c credentials from."
  default     = "cloud-hub-backup/source-credentials"
}

variable "instance_type" {
  type        = string
  description = <<-EOT
    Runner instance type. The default gives 30 Gbps of network baseline for
    about $0.86/hour: at ~10 Gbps sustained, 51 TB takes roughly 12 hours for
    about $10 of compute, inside a 12-hour credential window.
  EOT
  default     = "c7gn.4xlarge"
}
