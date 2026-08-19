output "ci_plan_role_arn" {
  value       = aws_iam_role.ci_plan.arn
  description = "Set as AWS_PLAN_ROLE_ARN in the repository's Actions variables."
}

output "ci_apply_role_arn" {
  value       = aws_iam_role.ci_apply.arn
  description = "Set as AWS_APPLY_ROLE_ARN in the repository's Actions variables."
}

output "github_oidc_provider_arn" {
  value       = data.aws_iam_openid_connect_provider.github.arn
  description = <<-EOT
    The OIDC provider trusted by both CI roles. Read via a data source, not
    managed by this root -- see the comment above
    data.aws_iam_openid_connect_provider.github in main.tf for why.
  EOT
}

output "chatbot_role_arn" {
  value       = one(aws_iam_role.chatbot[*].arn)
  description = <<-EOT
    The Chatbot service role, or null when enable_chatbot is false. Nothing
    consumes this output -- envs/prod constructs the same ARN from account_id
    rather than reading across roots -- so it exists to let an operator
    confirm the two agree after applying bootstrap.
  EOT
}

output "runner_role_arn" {
  value       = aws_iam_role.runner.arn
  description = "Instance role for the copy runner. Passed to the copy-runner module."
}

output "runner_instance_profile_arn" {
  value       = aws_iam_instance_profile.runner.arn
  description = <<-EOT
    Instance profile wrapping the runner role. Passed to the copy-runner
    module as runner_instance_profile_arn: an instance profile is an IAM
    resource, so ci_apply cannot create it -- it can only read it (see
    iam:GetInstanceProfile in main.tf's IAM read-only statement).
  EOT
}

output "cleanup_role_arn" {
  value       = aws_iam_role.cleanup.arn
  description = <<-EOT
    The only principal the archive bucket policy permits to delete object
    versions. envs/prod constructs this same ARN from the account ID rather
    than reading it here, because the two roots do not share state.
  EOT
}

output "flow_log_role_arn" {
  value       = aws_iam_role.flow_logs.arn
  description = <<-EOT
    The role VPC Flow Logs assumes to deliver the runner VPC's records to
    CloudWatch Logs, passed into the copy-runner module as flow_log_role_arn.
    envs/prod constructs this same ARN from the account ID rather than reading
    it here, because the two roots do not share state.
  EOT
}
