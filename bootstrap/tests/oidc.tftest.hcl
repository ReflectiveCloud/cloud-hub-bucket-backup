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

  # iam:PassRole is the one IAM action ci_apply holds that is not a read, and
  # iam:PassedToService is the only thing bounding it -- so the exact contents
  # of that list are load-bearing in both directions.
  #
  # chatbot.amazonaws.com is required for THIS plan, not a later one:
  # aws_chatbot_slack_channel_configuration passes cloud-hub-backup-chatbot to
  # the Chatbot service, and Slack is this project's primary alert channel, so
  # its absence made every CI-driven apply of envs/prod fail with AccessDenied
  # on the default configuration. The role itself is authored in bootstrap, so
  # granting the pass adds no escalation: ci_apply can neither create it nor
  # rewrite what it may do.
  #
  # Set equality rather than contains(): an entry ADDED here widens what CI
  # can hand a role to, which is exactly the regression the PassedToService
  # condition exists to catch, and a containment check would wave it through.
  #
  # The statement is selected by its action rather than by a Sid because it
  # has none. try(s.Action, []) is needed only because the Deny + NotAction
  # statement later in the same document has no Action key at all, so a raw
  # s.Action errors on it -- it does not soften the check: the [0] index below
  # still errors, unmasked, if no statement grants iam:PassRole.
  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Condition.StringEquals["iam:PassedToService"]
      if contains(flatten([try(s.Action, [])]), "iam:PassRole")
      ][0]])) == toset([
      "ec2.amazonaws.com",
      "states.amazonaws.com",
      "batchoperations.s3.amazonaws.com",
      "chatbot.amazonaws.com",
    ])
    error_message = "iam:PassRole must be gated to exactly these four services; chatbot.amazonaws.com is required for the Slack alert channel and must not be dropped"
  }
}

# The Chatbot role lives here, in bootstrap, rather than in
# modules/observability where it was first written. ci_apply holds no IAM
# write action, so a role declared in a CI-applied module can never be
# created -- the apply fails on iam:CreateRole. These runs pin the two halves
# that make the move work: the role is gated on enable_chatbot, and its name
# is exactly the one envs/prod constructs from account_id.
run "chatbot_role_is_absent_by_default" {
  command = plan

  assert {
    condition     = length(aws_iam_role.chatbot) == 0
    error_message = "the Chatbot role must not be created unless enable_chatbot is set"
  }

  assert {
    condition     = length(aws_iam_role_policy_attachment.chatbot_readonly) == 0
    error_message = "the Chatbot policy attachment must be gated alongside the role"
  }
}

run "chatbot_role_is_created_when_enabled" {
  command = plan

  variables {
    github_repository = "ReflectiveCloud/cloud-hub-bucket-backup"
    account_id        = "123456789012"
    aws_region        = "us-west-2"
    enable_chatbot    = true
  }

  # envs/prod builds this ARN as
  # "arn:aws:iam::${var.account_id}:role/cloud-hub-backup-chatbot" rather than
  # reading bootstrap's state, so the two agree only as long as the name here
  # stays put. Renaming the role without renaming it there produces a plan
  # that succeeds and an apply that hands Chatbot a role that does not exist.
  assert {
    condition     = aws_iam_role.chatbot[0].name == "cloud-hub-backup-chatbot"
    error_message = "the Chatbot role name must stay cloud-hub-backup-chatbot: envs/prod constructs this ARN by name, and the cloud-hub-backup-* PassRole scope depends on the prefix"
  }

  assert {
    condition     = aws_iam_role_policy_attachment.chatbot_readonly[0].policy_arn == "arn:aws:iam::aws:policy/CloudWatchReadOnlyAccess"
    error_message = "Chatbot renders alarm context and must never hold more than CloudWatch read access"
  }

  # A service principal, not an account or a wildcard: only Chatbot itself may
  # assume this role.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.chatbot_assume.json).Statement :
      s.Principal.Service
    ][0] == "chatbot.amazonaws.com"
    error_message = "only the Chatbot service principal may assume the Chatbot role"
  }
}

run "ci_apply_is_bounded_to_this_project" {
  command = plan

  # The IAM escalation path is closed by ci_apply holding no IAM write action.
  # These assertions cover the other direction: what ci_apply can reach with
  # the wildcard service Allows it does hold. s3:* on "*" let it read and
  # write every other project's tfstate in the shared state bucket, rewrite
  # any bucket's policy, and switch off the account's public access block --
  # a more direct compromise route than the IAM one, since poisoning another
  # project's state makes that project's next apply build attacker-chosen
  # resources under its own credentials.
  #
  # Same Sid-and-[0] technique as the block above: a dropped statement raises
  # an index error rather than passing vacuously. flatten() normalises the
  # provider's habit of collapsing a single-element list to a bare string.

  # Set equality, not containment: an entry ADDED to the allowlist is exactly
  # the regression this must catch, and a subset check would wave it through.
  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.NotResource if try(s.Sid, "") == "DenyS3OutsideProjectScope"
      ][0]])) == toset([
      "arn:aws:s3:::reflective-cloud-hub-archive",
      "arn:aws:s3:::reflective-cloud-hub-archive/*",
      "arn:aws:s3:::reflective-cloud-hub-archive-logs",
      "arn:aws:s3:::reflective-cloud-hub-archive-logs/*",
      "arn:aws:s3:::reflective-opentofu-state",
      "arn:aws:s3:::reflective-opentofu-state/cloud-hub-bucket-backup/*",
    ])
    error_message = "the S3 scope deny must allowlist exactly the archive bucket, its log bucket, and this project's own prefix of the shared state bucket -- no more"
  }

  # The deny is worthless if its action set stops covering everything the
  # Allow grants. s3:* on both sides is what makes the NotResource list the
  # single boundary.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Action if try(s.Sid, "") == "DenyS3OutsideProjectScope"
    ][0] == "s3:*"
    error_message = "the S3 scope deny must cover s3:*, matching the breadth of the Allow it bounds"
  }

  # A wildcard in the BUCKET-NAME position of any allowlist entry silently
  # reopens the whole thing: "arn:aws:s3:::*" or even
  # "arn:aws:s3:::reflective-*" would let the deny fall through for buckets
  # this project does not own. Wildcards after the first "/" are fine and
  # expected -- those are object keys within an already-named bucket. A bare
  # "*" entry is caught by the same check, since it has no "/" to split on.
  assert {
    condition = alltrue([
      for r in flatten([[
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        s.NotResource if try(s.Sid, "") == "DenyS3OutsideProjectScope"
      ][0]]) :
      !can(regex("\\*", split("/", replace(r, "arn:aws:s3:::", ""))[0]))
    ])
    error_message = "no S3 allowlist entry may carry a wildcard in the bucket-name position; only object-key wildcards after the first slash are permitted"
  }

  # The bare state-bucket ARN must stay in the allowlist above (the S3 backend
  # needs s3:ListBucket on the bucket), but bucket-level access is far more
  # than listing -- s3:PutBucketPolicy there would grant any principal access
  # to every project's state and defeat the object-prefix scoping entirely.
  # Deny + NotAction pins bucket-level reach to three reads.
  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.NotAction if try(s.Sid, "") == "DenyStateBucketAdministration"
      ][0]])) == toset([
      "s3:ListBucket",
      "s3:GetBucketLocation",
      "s3:GetBucketVersioning",
    ])
    error_message = "on the shared state bucket ci_apply may perform exactly these three read actions; anything else -- PutBucketPolicy above all -- must stay denied"
  }

  # Bare bucket ARN, no trailing wildcard: this deny must not reach the state
  # OBJECTS under cloud-hub-bucket-backup/, which the backend must read and
  # write.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Resource if try(s.Sid, "") == "DenyStateBucketAdministration"
    ][0] == "arn:aws:s3:::reflective-opentofu-state"
    error_message = "the state-bucket administration deny must name the bucket ARN alone, so it never matches the state objects the backend reads and writes"
  }

  # The trailing wildcard is the six-character suffix AWS assigns at creation,
  # not laxity -- the full name path is still pinned.
  assert {
    condition = flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.NotResource if try(s.Sid, "") == "DenySecretsManagerOutsideProjectSecret"
      ][0]]) == [
      "arn:aws:secretsmanager:us-west-2:123456789012:secret:cloud-hub-backup/source-credentials-*",
    ]
    error_message = "Secrets Manager access must be bounded to this project's single source-credentials secret"
  }

  # Both entries required: SNS authorises subscription operations against the
  # subscription ARN, not the topic ARN, so dropping the second breaks the
  # provider's read of aws_sns_topic_subscription.
  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.NotResource if try(s.Sid, "") == "DenySNSOutsideProjectTopic"
      ][0]])) == toset([
      "arn:aws:sns:us-west-2:123456789012:cloud-hub-backup-alerts",
      "arn:aws:sns:us-west-2:123456789012:cloud-hub-backup-alerts:*",
    ])
    error_message = "SNS access must be bounded to this project's alert topic and its subscriptions"
  }
}

run "archive_immutability_deny_does_not_block_bucket_creation" {
  command = plan

  # This Deny protects the archive's immutability, but it sits directly on the
  # path that CREATES the archive. A later task declares
  # aws_s3_bucket_versioning.archive, and object_lock_enabled = true at
  # CreateBucket requires a versioned bucket, so denying
  # s3:PutBucketVersioning here stops ci_apply from building the archive
  # bucket at all -- a mid-apply AccessDenied on a module whose own tests
  # pass, which is a miserable thing to diagnose. S3 already refuses to
  # suspend versioning on an Object Lock bucket, so the Deny bought nothing
  # for that cost.
  #
  # Set equality rather than a subset check, so this fails in both
  # directions: re-adding s3:PutBucketVersioning breaks the build and fails
  # here, and dropping one of the three real protections also fails here.
  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Action if try(s.Sid, "") == "DenyArchiveImmutabilityWeakening"
      ][0]])) == toset([
      "s3:BypassGovernanceRetention",
      "s3:PutBucketObjectLockConfiguration",
      "s3:PutLifecycleConfiguration",
    ])
    error_message = "the archive immutability deny must cover exactly BypassGovernanceRetention, PutBucketObjectLockConfiguration and PutLifecycleConfiguration"
  }

  # Subsumed by the set equality above, kept for the diagnostic: this names
  # the one action and the reason, so whoever re-adds it reads why rather than
  # just seeing a set mismatch.
  assert {
    condition = !contains(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Action if try(s.Sid, "") == "DenyArchiveImmutabilityWeakening"
    ][0]]), "s3:PutBucketVersioning")
    error_message = "s3:PutBucketVersioning must stay out of this deny: Object Lock requires versioning, so denying it makes the archive bucket uncreatable, and S3 already refuses to suspend versioning on an Object Lock bucket"
  }
}
