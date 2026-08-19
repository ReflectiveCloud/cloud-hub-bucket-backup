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
  description = "Tags applied to every resource."
  default     = {}
}
