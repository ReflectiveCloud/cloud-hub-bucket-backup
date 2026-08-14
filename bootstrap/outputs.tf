output "ci_plan_role_arn" {
  value       = aws_iam_role.ci_plan.arn
  description = "Set as AWS_PLAN_ROLE_ARN in the repository's Actions variables."
}

output "ci_apply_role_arn" {
  value       = aws_iam_role.ci_apply.arn
  description = "Set as AWS_APPLY_ROLE_ARN in the repository's Actions variables."
}

output "github_oidc_provider_arn" {
  value       = aws_iam_openid_connect_provider.github.arn
  description = "The OIDC provider trusted by both CI roles."
}
