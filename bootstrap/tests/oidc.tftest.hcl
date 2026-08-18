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

run "ci_role_policies_have_no_privilege_escalation_paths" {
  command = plan

  # Every module with an S3 backend needs `tofu plan` to read its own state
  # object from reflective-opentofu-state, and an explicit Deny always wins
  # over the AWS-managed ReadOnlyAccess Allow that supplies it. Selecting the
  # statement by its unique Sid, then indexing [0], means a dropped
  # NotResource -- or the whole statement being dropped -- errors here
  # (index out of range) instead of the assertion passing vacuously.
  # try() around the Sid lookup is only there because most statements in
  # these documents have no sid at all (raw s.Sid errors on those, since the
  # decoded object simply lacks the key) -- it does not soften the check
  # itself. The [0] index below still errors, unmasked, if no statement in
  # the document has this exact Sid.
  #
  # The expected value is scoped to this project's own key prefix, not the
  # whole bucket: reflective-opentofu-state is shared across projects, and a
  # bucket-wide carve-out would let a pull-request build on this public repo
  # read every other project's tfstate.
  assert {
    condition = contains(
      flatten([[
        for s in jsondecode(data.aws_iam_policy_document.ci_plan_deny_dataplane.json).Statement :
        s.NotResource if try(s.Sid, "") == "DenyObjectDataPlaneExceptState"
      ][0]]),
      "arn:aws:s3:::reflective-opentofu-state/cloud-hub-bucket-backup/*"
    )
    error_message = "the object-read deny must carve out only this project's prefix of the state bucket via NotResource"
  }

  # ci_apply's cloud-hub-backup-* IAM resource scope also matches its own
  # role name (and ci_plan's), so without an explicit self-modification Deny
  # it could attach or put a policy on either CI role and escalate to
  # arbitrary privileges within the same session. Same Sid-and-index
  # technique as above: a dropped statement errors rather than passing.
  assert {
    condition = alltrue([
      for role_arn in [
        "arn:aws:iam::123456789012:role/cloud-hub-backup-ci-apply",
        "arn:aws:iam::123456789012:role/cloud-hub-backup-ci-plan",
      ] :
      contains([
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        s.Resource if try(s.Sid, "") == "DenySelfModificationOfCIRoles"
      ][0], role_arn)
    ])
    error_message = "ci_apply must be denied from modifying either CI role's trust or permissions"
  }

  # Full-set comparison, not a subset check: asserting only PutRolePolicy and
  # AttachRolePolicy would let a regression silently drop
  # UpdateAssumeRolePolicy -- the most dangerous of the seven, since rewriting
  # a role's own trust policy lets it be assumed by anyone. toset() makes the
  # comparison order-independent; any action added or removed fails this.
  assert {
    condition = toset([
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Action if try(s.Sid, "") == "DenySelfModificationOfCIRoles"
      ][0]) == toset([
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:PutRolePolicy",
      "iam:DeleteRolePolicy",
      "iam:UpdateAssumeRolePolicy",
      "iam:DeleteRole",
      "iam:CreateRole",
    ])
    error_message = "the CI-role self-modification deny must cover exactly these seven actions, no more, no fewer"
  }

  # ci_apply can still manage the project's *other* cloud-hub-backup-* roles
  # (the runner and cleanup roles a later task creates), and nothing before
  # this statement constrained which policy ARN may be attached to those --
  # AdministratorAccess included. Once a later task grants ci_apply
  # ec2:RunInstances / states:StartExecution / s3control:CreateJob, the triad
  # of create-role + attach-any-policy + iam:PassRole becomes a live
  # escalation path, not just a theoretical one. This asserts the ArnNotLike
  # allowlist condition is present and pinned to this project's own
  # customer-managed-policy naming convention.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Condition.ArnNotLike["iam:PolicyARN"] if try(s.Sid, "") == "DenyAttachingPoliciesOutsideProject"
    ][0] == "arn:aws:iam::123456789012:policy/cloud-hub-backup-*"
    error_message = "attaching a policy to a cloud-hub-backup-* role must be denied unless the policy ARN matches this project's own naming convention"
  }

  # --- bootstrap owns all IAM: ci_apply must hold no IAM write action -------
  #
  # The two Deny statements asserted above were each written to neutralise one
  # escalation route while ci_apply still held IAM write actions. Narrowing
  # could never finish the job: a Deny keyed on iam:PolicyARN cannot gate
  # iam:PutRolePolicy, because an inline policy has no ARN. The mechanism, not
  # the symptom, is that CI could author a role's permissions at all.
  #
  # These three assertions enumerate every action of every Allow statement in
  # the decoded document, so they fail on ANY re-introduced write action --
  # including one nobody thought to name here -- rather than on a single
  # hardcoded string.

  # The load-bearing one: the set of iam:-prefixed actions granted across all
  # Allow statements must be EXACTLY these five. Equality, not a subset check,
  # so it fails both ways -- a re-added iam:CreateRole fails it, and so does an
  # extraction that silently matched nothing (an empty set is not equal to the
  # five), which is what keeps the enumeration below from being vacuous.
  assert {
    condition = toset([
      for a in flatten([
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        flatten([s.Action]) if s.Effect == "Allow"
      ]) : a if startswith(a, "iam:")
      ]) == toset([
      "iam:GetRole",
      "iam:GetRolePolicy",
      "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies",
      "iam:PassRole",
    ])
    error_message = "ci_apply may Allow only the four read-only IAM actions plus the conditioned iam:PassRole -- bootstrap owns all IAM, CI never mints or mutates a role"
  }

  # The same rule stated as a denylist of the seven write actions that were
  # removed, so a regression names the offending action in the diff rather
  # than only reporting a set mismatch.
  assert {
    condition = length(setintersection(
      toset(flatten([
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        flatten([s.Action]) if s.Effect == "Allow"
      ])),
      toset([
        "iam:CreateRole",
        "iam:DeleteRole",
        "iam:TagRole",
        "iam:AttachRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy",
      ])
    )) == 0
    error_message = "no Allow statement in ci_apply may grant an IAM role-mutation action; the operational roles belong in bootstrap/main.tf, not in a CI-applied module"
  }

  # A bare "*" action would grant every IAM write without the string "iam:"
  # appearing anywhere, slipping past both assertions above.
  assert {
    condition = !contains(
      flatten([
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        flatten([s.Action]) if s.Effect == "Allow"
      ]),
      "*"
    )
    error_message = "no Allow statement in ci_apply may grant the bare wildcard action"
  }
}
