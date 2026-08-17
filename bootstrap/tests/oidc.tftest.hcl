# Real provider, deliberately not mock_provider.
#
# mock_provider fakes data-source outputs: a policy document's `json` comes
# back as a random string like "rFE6Ce1A", so every policy assertion fails.
# A real provider computes aws_iam_policy_document client-side with no API
# call, so the JSON is genuine. Static dummy keys plus the three skips stop
# the provider contacting AWS at configure time.
#
# Verified: passes with an empty HOME and no AWS_* environment variables.
provider "aws" {
  region                      = "us-west-2"
  access_key                  = "testonly"
  secret_key                  = "testonly"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variables {
  github_repository = "ReflectiveCloud/cloud-hub-bucket-backup"
  account_id        = "123456789012"
  aws_region        = "us-west-2"
}

run "trust_policies_are_exact_match_and_wildcard_free" {
  command = plan

  # Structural assertions rather than substring checks. A regex for
  # "StringEquals" passes even when the operator is bound to the wrong key;
  # reading the decoded document proves the subject itself is pinned.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_assume.json).Statement :
      s.Condition.StringEquals["token.actions.githubusercontent.com:sub"]
    ][0] == "repo:ReflectiveCloud/cloud-hub-bucket-backup:environment:prod"
    error_message = "apply role subject must be exactly the prod environment of this repo"
  }

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_plan_assume.json).Statement :
      s.Condition.StringEquals["token.actions.githubusercontent.com:sub"]
    ][0] == "repo:ReflectiveCloud/cloud-hub-bucket-backup:pull_request"
    error_message = "plan role subject must be exactly the pull_request context of this repo"
  }

  # On a public repo a wildcard in the subject is a fork-takeover hole.
  assert {
    condition = !can(regex("\\*", [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_assume.json).Statement :
      s.Condition.StringEquals["token.actions.githubusercontent.com:sub"]
    ][0]))
    error_message = "apply role subject must contain no wildcard"
  }

  # StringLike permits wildcards; its presence is itself the defect.
  assert {
    condition = alltrue([
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_assume.json).Statement :
      !can(s.Condition.StringLike)
    ])
    error_message = "apply trust policy must use StringEquals, never StringLike"
  }

  # Without a pinned audience, tokens minted for other audiences are accepted.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_assume.json).Statement :
      s.Condition.StringEquals["token.actions.githubusercontent.com:aud"]
    ][0] == "sts.amazonaws.com"
    error_message = "trust policy must pin the sts.amazonaws.com audience"
  }

  # The plan role's trust policy is exposed to every fork's pull requests, so
  # it needs the same three guards as the apply role, not just the exact-
  # subject check above. Without these, a regression that dropped the plan
  # role's audience pin or introduced a wildcard/StringLike would pass
  # silently.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_plan_assume.json).Statement :
      s.Condition.StringEquals["token.actions.githubusercontent.com:aud"]
    ][0] == "sts.amazonaws.com"
    error_message = "plan trust policy must pin the sts.amazonaws.com audience"
  }

  assert {
    condition = !can(regex("\\*", [
      for s in jsondecode(data.aws_iam_policy_document.ci_plan_assume.json).Statement :
      s.Condition.StringEquals["token.actions.githubusercontent.com:sub"]
    ][0]))
    error_message = "plan role subject must contain no wildcard"
  }

  assert {
    condition = alltrue([
      for s in jsondecode(data.aws_iam_policy_document.ci_plan_assume.json).Statement :
      !can(s.Condition.StringLike)
    ])
    error_message = "plan trust policy must use StringEquals, never StringLike"
  }
}

run "plan_role_is_read_only" {
  command = plan

  assert {
    condition     = aws_iam_role_policy_attachment.ci_plan_readonly.policy_arn == "arn:aws:iam::aws:policy/ReadOnlyAccess"
    error_message = "the PR plan role must be read-only"
  }
}
