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

# data.aws_iam_openid_connect_provider.github is a real read against AWS --
# unlike the resource it replaced, a data source is evaluated at PLAN time,
# not only on apply, so every `command = plan` run below would otherwise
# reach AWS and fail here with the same credential-skip setup that lets every
# other resource in this file plan without touching the network.
# override_data is the sanctioned tofu test primitive for exactly this,
# already used the same way in modules/copy-runner/tests for its AMI lookup:
# every other resource and data source in this file still plans through the
# real provider, so the assertions below test real values, and only this one
# read is faked.
override_data {
  target = data.aws_iam_openid_connect_provider.github
  values = {
    arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
  }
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

# GitHub Actions expands an UNSET vars.ARCHIVE_BUCKET_NAME to the empty
# string, and an empty TF_VAR_archive_bucket_name OVERRIDES this variable's
# default rather than falling back to it (verified against tofu, not
# assumed). Left unguarded, that empty string flows into
# envs/prod/main.tf's local.log_bucket_name as "-logs" (an invalid S3 name,
# so an apply dies at the log bucket) and, worse, renders a REPLACE of the
# COMPLIANCE Object Lock archive bucket in the PR plan job -- an approvable,
# irreversible diff. This run proves the validation block on
# archive_bucket_name actually fires on that exact input, rather than just
# existing in the source. envs/prod/variables.tf carries the identical
# condition and error_message; there is no test scaffolding for envs/prod
# (no tests/ directory, and it has a real S3 backend), so this run is the
# one place both copies of the regex are exercised.
run "archive_bucket_name_validation_rejects_an_empty_value" {
  command = plan

  variables {
    archive_bucket_name = ""
  }

  expect_failures = [var.archive_bucket_name]
}

# A non-empty but still-invalid name (uppercase, here) must also fail --
# this is a real S3 bucket name check, not merely a not-empty check.
run "archive_bucket_name_validation_rejects_an_invalid_name" {
  command = plan

  variables {
    archive_bucket_name = "Invalid_Bucket_Name"
  }

  expect_failures = [var.archive_bucket_name]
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
  # Allow statements must be EXACTLY these six. Equality, not a subset check,
  # so it fails both ways -- a re-added iam:CreateRole fails it, and so does an
  # extraction that silently matched nothing (an empty set is not equal to the
  # six), which is what keeps the enumeration below from being vacuous.
  #
  # iam:GetInstanceProfile is the sixth and it is a READ, added ahead of the
  # move of aws_iam_instance_profile.runner into bootstrap. It authorises
  # against the instance-profile resource type rather than role, so the
  # statement granting it names an instance-profile ARN too -- without that it
  # would be a permission that can never match.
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
      "iam:GetInstanceProfile",
      "iam:PassRole",
    ])
    error_message = "ci_apply may Allow only the five read-only IAM actions plus the conditioned iam:PassRole -- bootstrap owns all IAM, CI never mints or mutates a role or an instance profile"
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
      "vpc-flow-logs.amazonaws.com",
    ])
    error_message = "iam:PassRole must be gated to exactly these five services; chatbot.amazonaws.com is required for the Slack alert channel and vpc-flow-logs.amazonaws.com for the runner VPC's audit trail -- neither may be dropped"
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

run "archive_immutability_deny_keeps_object_lock_and_omits_versioning" {
  command = plan

  # This Deny is what stops a bucket default retention on the archive (spec
  # 4.2 forbids one; modules/archive-bucket's count = 0 documents that and
  # enforces nothing). It also means ci_apply can never CREATE the archive
  # bucket, because object_lock_enabled = true makes CreateBucket authorise
  # against s3:PutBucketObjectLockConfiguration as well -- that is the
  # deliberate design recorded above the statement in bootstrap/main.tf and in
  # docs/bootstrap.md, not a defect to patch out.
  #
  # Set equality rather than a subset check, so this fails in both
  # directions: re-adding s3:PutBucketVersioning breaks CI's ability to
  # correct versioning drift and fails here, and dropping one of the three
  # real protections also fails here.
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
    error_message = "s3:PutBucketVersioning must stay out of this deny: S3 already refuses to suspend versioning on an Object Lock bucket, and denying it would block CI from correcting versioning drift on the existing archive"
  }

  # Also subsumed by the set equality, and also kept for the diagnostic -- in
  # the opposite direction, because this is the action someone is tempted to
  # DELETE rather than add.
  #
  # It is the reason ci_apply cannot create the archive bucket
  # (object_lock_enabled = true makes CreateBucket authorise against
  # s3:PutBucketObjectLockConfiguration too), so the obvious way to "fix" a
  # mid-apply AccessDenied on CreateBucket is to remove it here. Removing it
  # also removes the only enforcement against a bucket default retention,
  # which spec 4.2 forbids -- modules/archive-bucket's count = 0 documents the
  # intent but stops nobody. The archive bucket is admin-created by design;
  # see the comment above this statement in bootstrap/main.tf and step 5 of
  # docs/bootstrap.md.
  assert {
    condition = contains(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Action if try(s.Sid, "") == "DenyArchiveImmutabilityWeakening"
    ][0]]), "s3:PutBucketObjectLockConfiguration")
    error_message = "s3:PutBucketObjectLockConfiguration must stay in this deny: it is the only thing preventing a bucket default retention on the archive, and the CreateBucket AccessDenied it causes is the intended admin-created-bucket design, not a bug to remove it for"
  }
}

# --- fix D: the last two unbounded verbs --------------------------------------
run "cloudwatch_and_chatbot_are_bounded_to_this_project" {
  command = plan

  # cloudwatch:* and chatbot:* were the last two actions granted on "*". The
  # CloudWatch one is a denial-of-detection path: the archive-empty alarm is
  # the only signal that the backup exists at all, and DeleteAlarms or
  # DisableAlarmActions on "*" reaches it -- and every other team's alarms in
  # the account.
  #
  # Both are now positive Allows against their own resource ARNs rather than
  # wildcard Allows clawed back by a Deny, so anything unlisted fails closed.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Resource if try(s.Sid, "") == "CloudWatchProjectAlarms"
    ][0] == "arn:aws:cloudwatch:us-west-2:123456789012:alarm:cloud-hub-backup-*"
    error_message = "CloudWatch access must be scoped to this project's own alarm ARNs"
  }

  # Chatbot ARNs have an EMPTY region field -- arn:aws:chatbot::<account>:... --
  # because the service is global. A region inserted here produces an ARN that
  # matches no real resource, so the grant silently stops applying and every
  # Chatbot apply fails with AccessDenied.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Resource if try(s.Sid, "") == "ChatbotProjectConfiguration"
    ][0] == "arn:aws:chatbot::123456789012:chat-configuration/slack-channel/cloud-hub-backup-*"
    error_message = "Chatbot access must be scoped to this project's own chat-configuration ARN, and Chatbot ARNs carry no region"
  }

  # The load-bearing assertion. Everything still granted on resources = ["*"]
  # for these two services must be exactly the four actions that genuinely
  # take no scopable resource ARN. Re-adding cloudwatch:* or chatbot:* to the
  # wildcard statement fails here, and so does quietly widening this list.
  assert {
    condition = toset([
      for a in flatten([
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        flatten([try(s.Action, [])])
        if s.Effect == "Allow" && flatten([try(s.Resource, [])]) == ["*"]
      ]) : a if startswith(a, "cloudwatch:") || startswith(a, "chatbot:")
      ]) == toset([
      "cloudwatch:DescribeAlarms",
      "chatbot:CreateSlackChannelConfiguration",
      "chatbot:DescribeSlackChannelConfigurations",
      "chatbot:ListTagsForResource",
    ])
    error_message = "only the four CloudWatch/Chatbot actions that take no resource ARN may be granted on \"*\"; everything else belongs on the project alarm or chat-configuration ARN"
  }
}

# --- ec2 / logs / ssm: the copy-runner module's own resources -----------------
#
# ci_apply held no action in any of these three namespaces, so envs/prod could
# never have applied modules/copy-runner: the VPC, subnet, gateway, route
# table, S3 endpoint, security group, flow log, log group, launch template and
# SSM document would each have failed with AccessDenied. The grants that fix
# that are the widest thing added to this role since it was written, and EC2 is
# the one service here with no name to scope an ARN to -- IDs are assigned at
# create time -- so the Project tag conditions ARE the boundary rather than a
# decoration on top of one.
#
# These assertions pin the two halves that make that boundary real: that the
# conditions exist with the exact tag value modules/copy-runner sets, and that
# nothing which could have been scoped was left on "*" instead.
run "ec2_logs_and_ssm_are_bounded_by_project_tag_conditions" {
  command = plan

  # Creates are keyed on the tag in the REQUEST -- the resource does not exist
  # yet, so ec2:ResourceTag cannot apply to them. This is what stops CI
  # creating an untagged resource that the mutate statement would then refuse
  # to manage, and it must match modules/copy-runner's local.project_tag.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Condition.StringEquals["aws:RequestTag/Project"]
      if try(s.Sid, "") == "EC2CreateProjectTaggedResources"
    ][0] == "cloud-hub-backup"
    error_message = "EC2 creates must be gated on aws:RequestTag/Project == cloud-hub-backup, the tag modules/copy-runner pins on every resource it creates"
  }

  # Mutations are keyed on the tag already ON the resource -- aws:RequestTag
  # would be absent on most of these calls, and a condition on an absent key
  # denies, which is how a policy that looks scoped stops a legitimate apply.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Condition.StringEquals["ec2:ResourceTag/Project"]
      if try(s.Sid, "") == "EC2MutateProjectTaggedResources"
    ][0] == "cloud-hub-backup"
    error_message = "EC2 mutations must be gated on ec2:ResourceTag/Project == cloud-hub-backup; with the resource element only able to name a type, this condition is the entire boundary"
  }

  # ec2:CreateTags is granted in exactly two places and nowhere else: on an
  # existing resource under ec2:ResourceTag, and as part of a create under
  # ec2:CreateAction. Granted anywhere a third way -- keyed on aws:RequestTag,
  # say -- CI could stamp this project's tag onto any EC2 resource in the
  # account and then apply every action in the mutate statement to it.
  #
  # Expressed as set equality over the SIDS THAT GRANT IT rather than as
  # alltrue() over a filtered list. The filtered-list form passes vacuously
  # when the filter matches nothing, so deleting ec2:CreateTags outright --
  # which denies every tagged create in the module -- would have satisfied it.
  # An empty set is not equal to this two-element one.
  assert {
    condition = toset([
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      try(s.Sid, "")
      if s.Effect == "Allow" && contains(flatten([try(s.Action, [])]), "ec2:CreateTags")
      ]) == toset([
      "EC2MutateProjectTaggedResources",
      "EC2TagOnCreateProjectResources",
    ])
    error_message = "ec2:CreateTags must be granted in exactly two statements -- ec2:ResourceTag for existing resources, ec2:CreateAction for tagging during a create -- and in no others"
  }

  # The two services whose reference documents a tag key at ACTION level for
  # their create call. Both are also ARN-scoped, so these conditions are
  # belt-and-braces rather than the only boundary -- but a dropped condition
  # here would mean CI could create an untagged log group or document that no
  # tag-based audit would ever attribute to this project.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Condition.StringEquals["aws:RequestTag/Project"]
      if try(s.Sid, "") == "LogsCreateProjectFlowLogGroup"
    ][0] == "cloud-hub-backup"
    error_message = "logs:CreateLogGroup must be gated on aws:RequestTag/Project == cloud-hub-backup"
  }

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Condition.StringEquals["aws:RequestTag/Project"]
      if try(s.Sid, "") == "SSMCreateProjectDocument"
    ][0] == "cloud-hub-backup"
    error_message = "ssm:CreateDocument must be gated on aws:RequestTag/Project == cloud-hub-backup"
  }

  # Stated as a rule over the whole document rather than per statement: EVERY
  # tag-on-create action, wherever it is granted, must carry the RequestTag
  # condition. A second statement added later that grants ec2:CreateVpc without
  # one would silently bypass all four assertions above; this one catches it.
  #
  # Written per action as a count, not as alltrue() over statements filtered by
  # action. The filtered form is vacuous when the filter matches nothing --
  # deleting every create action would have passed it. Two clauses:
  #
  #   * EXACTLY ONE Allow grants the action under the RequestTag condition:
  #     the grant for the resource being created. Zero means the action, or its
  #     condition, was dropped -- which the old shape missed entirely.
  #   * ZERO Allow statements grant it with no condition at all. That is the
  #     regression that matters, because an unconditioned grant satisfies the
  #     request on its own and bypasses the tag boundary.
  #
  # A second CONDITIONED grant is legitimate and must not fail this: the five
  # creates that reference an existing VPC are deliberately granted twice --
  # once against the resource they create (aws:RequestTag) and once against the
  # VPC they reference (ec2:ResourceTag), because no single key is available
  # for both. An earlier draft of this assertion demanded exactly one grant in
  # total and failed on precisely that correct arrangement.
  assert {
    condition = alltrue([
      for a in [
        "ec2:CreateVpc",
        "ec2:CreateSubnet",
        "ec2:CreateInternetGateway",
        "ec2:CreateRouteTable",
        "ec2:CreateVpcEndpoint",
        "ec2:CreateSecurityGroup",
        "ec2:CreateFlowLogs",
        "ec2:CreateLaunchTemplate",
        "logs:CreateLogGroup",
        "ssm:CreateDocument",
        ] : length([
          for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement : s
          if s.Effect == "Allow" && contains(flatten([try(s.Action, [])]), a)
          && try(s.Condition.StringEquals["aws:RequestTag/Project"], "") == "cloud-hub-backup"
          ]) == 1 && length([
          for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement : s
          if s.Effect == "Allow" && contains(flatten([try(s.Action, [])]), a)
          && try(s.Condition, null) == null
      ]) == 0
    ])
    error_message = "each tag-on-create action must be granted by exactly one aws:RequestTag/Project-conditioned Allow, and by no unconditioned Allow anywhere in the document"
  }

  # THE LOAD-BEARING ONE, and the same shape as the CloudWatch/Chatbot
  # assertion above. Everything left on resources = ["*"] for these three
  # services must be exactly the reads that genuinely accept no resource ARN --
  # checked one action at a time against AWS's service authorization reference,
  # where every ec2:Describe* here and logs:DescribeLogGroups list no resource
  # type at all.
  #
  # Set equality, so it fails in both directions: a write action added to a
  # wildcard statement fails it, and so does an extraction that matched
  # nothing. This is what makes "the tag conditions are the boundary" true --
  # a create or mutate action sitting on "*" would sidestep every condition
  # asserted above.
  assert {
    condition = toset([
      for a in flatten([
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        flatten([try(s.Action, [])])
        if s.Effect == "Allow" && flatten([try(s.Resource, [])]) == ["*"]
      ]) : a if startswith(a, "ec2:") || startswith(a, "logs:") || startswith(a, "ssm:")
      ]) == toset([
      "ec2:DescribeVpcs",
      "ec2:DescribeVpcAttribute",
      "ec2:DescribeSubnets",
      "ec2:DescribeInternetGateways",
      "ec2:DescribeRouteTables",
      "ec2:DescribeNetworkAcls",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeSecurityGroupRules",
      "ec2:DescribeVpcEndpoints",
      "ec2:DescribePrefixLists",
      "ec2:DescribeFlowLogs",
      "ec2:DescribeLaunchTemplates",
      "ec2:DescribeLaunchTemplateVersions",
      "logs:DescribeLogGroups",
    ])
    error_message = "only these ec2/logs reads may be granted on \"*\"; all but ec2:DescribeVpcAttribute accept no resource ARN at all, that one is a list operation deliberately left with them, and any WRITE action reaching this set has escaped the Project tag conditions entirely"
  }

  # --- the two companion statements a tagged EC2 create cannot work without --
  #
  # Neither is catchable by reasoning about the policy text: both are facts
  # about how AWS authorises a create that carries tags. An earlier revision
  # had the create statement and neither companion, and every EC2 create in the
  # module would have been denied while all sixteen tests passed.

  # ec2:CreateSubnet authorises against the subnet AND the vpc it goes in; the
  # same is true of the other four here. On those actions AWS's reference
  # offers only ec2:ResourceTag for the vpc entry -- aws:RequestTag is listed
  # only against the resource being created -- so the referenced VPC needs its
  # own statement with its own key. Without it only CreateVpc and
  # CreateInternetGateway, which reference nothing, would work.
  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Action if try(s.Sid, "") == "EC2CreateWithinProjectVpc"
      ][0]])) == toset([
      "ec2:CreateSubnet",
      "ec2:CreateRouteTable",
      "ec2:CreateSecurityGroup",
      "ec2:CreateVpcEndpoint",
      "ec2:CreateFlowLogs",
    ])
    error_message = "exactly the five creates that reference an existing VPC must be granted against it; dropping one denies that create even though the create statement appears to permit it"
  }

  #
  # try() with a "" fallback rather than a bare [0], because here the fallback
  # FAILS the comparison rather than masking it: a deleted statement and a
  # condition rekeyed to aws:RequestTag both collapse to "" and both report
  # this message, instead of an "Invalid index" with no explanation of what
  # was actually required.
  assert {
    condition = try([
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Condition.StringEquals["ec2:ResourceTag/Project"]
      if try(s.Sid, "") == "EC2CreateWithinProjectVpc"
    ][0], "") == "cloud-hub-backup"
    error_message = "the referenced-VPC grant must be keyed on ec2:ResourceTag/Project -- aws:RequestTag is not available for a resource the request is not tagging"
  }

  assert {
    condition = contains(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Resource if try(s.Sid, "") == "EC2CreateWithinProjectVpc"
    ][0]]), "arn:aws:ec2:us-west-2:123456789012:vpc/*")
    error_message = "the referenced-resource statement must name vpc/*, which is the resource every one of those five creates points at"
  }

  # When a create carries TagSpecifications, AWS authorises ec2:CreateTags as
  # well as the create. There is no separate API call and nothing in a plan
  # shows it; the create just returns AccessDenied. ec2:CreateAction confines
  # the grant to tagging performed as part of one of these calls.
  #
  # Set equality on the CreateAction values rather than a mere presence check,
  # and try() with an empty-set fallback so a deleted statement or a rekeyed
  # condition fails with this message rather than an index error. The two
  # Authorize actions are in the list because they create a taggable
  # security-group-rule; if the provider tags it on the Authorize call, this is
  # what keeps that call from being denied.
  assert {
    condition = toset(flatten([try([
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Condition.StringEquals["ec2:CreateAction"]
      if try(s.Sid, "") == "EC2TagOnCreateProjectResources"
      ][0], [])])) == toset([
      "CreateVpc",
      "CreateSubnet",
      "CreateInternetGateway",
      "CreateRouteTable",
      "CreateVpcEndpoint",
      "CreateSecurityGroup",
      "CreateFlowLogs",
      "CreateLaunchTemplate",
      "AuthorizeSecurityGroupEgress",
      "AuthorizeSecurityGroupIngress",
    ])
    error_message = "tagging during a create must be granted under ec2:CreateAction naming exactly these calls; without it every tagged create in modules/copy-runner is denied on ec2:CreateTags"
  }

  # The invariant that keeps the two lists from drifting: a ninth create action
  # added to the create statement without being added to the CreateAction list
  # would be denied the moment it carried a tag, which is always.
  assert {
    condition = length(setsubtract(
      toset([
        for a in flatten([[
          for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
          s.Action if try(s.Sid, "") == "EC2CreateProjectTaggedResources"
        ][0]]) : trimprefix(a, "ec2:")
      ]),
      toset(flatten([[
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        s.Condition.StringEquals["ec2:CreateAction"]
        if try(s.Sid, "") == "EC2TagOnCreateProjectResources"
      ][0]]))
    )) == 0
    error_message = "every action in the tag-on-create statement must also appear in the ec2:CreateAction list, or that create is denied on the ec2:CreateTags check AWS performs alongside it"
  }

  # CloudWatch Logs and SSM carry no tag condition on their MANAGE statements,
  # deliberately: AWS's reference documents a tag key per-action only for their
  # create and tag calls, and both services have real names to scope to, which
  # is tighter than a tag (a tag matches every resource wearing it; a name
  # matches one). That makes these two resource lists the entire boundary for
  # those statements, so they are asserted the same way the S3, SNS and Chatbot
  # scopes already are -- by exact value, not by containment.
  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Resource if try(s.Sid, "") == "LogsManageProjectFlowLogGroup"
      ][0]])) == toset([
      "arn:aws:logs:us-west-2:123456789012:log-group:/aws/vpc/flow-logs/cloud-hub-backup-runner",
      "arn:aws:logs:us-west-2:123456789012:log-group:/aws/vpc/flow-logs/cloud-hub-backup-runner:*",
    ])
    error_message = "CloudWatch Logs access must be bounded to this project's own flow-log group, by the same literal name modules/copy-runner creates and the delivery role writes to"
  }

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Resource if try(s.Sid, "") == "SSMManageProjectDocument"
    ][0] == "arn:aws:ssm:us-west-2:123456789012:document/cloud-hub-backup-*"
    error_message = "SSM document access must be bounded to this project's cloud-hub-backup-* documents; an SSM document runs arbitrary shell on a credentialed instance"
  }

  # The AMI lookup reads a parameter AWS owns, so no tag condition can ever
  # apply to it -- but it must stay pinned to the public ami-amazon-linux-latest
  # path. A wildcard reaching further would let CI read this account's own
  # parameters. The empty-account ARN form is the documented one for public
  # parameters and is the entry that actually has to be right.
  #
  # The length() clause is not padding: alltrue() over an empty list is TRUE,
  # so a resource list that somehow came back empty would satisfy the endswith
  # check vacuously. Both ARN forms must be present and both must be pinned.
  assert {
    condition = length(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Resource if try(s.Sid, "") == "SSMReadPublicAmiParameter"
      ][0]])) == 2 && alltrue([
      for r in flatten([[
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        s.Resource if try(s.Sid, "") == "SSMReadPublicAmiParameter"
      ][0]]) :
      endswith(r, ":parameter/aws/service/ami-amazon-linux-latest/*")
    ])
    error_message = "the AMI parameter grant must name both ARN forms and stay pinned to the public /aws/service/ami-amazon-linux-latest path"
  }

  assert {
    condition = contains(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Resource if try(s.Sid, "") == "SSMReadPublicAmiParameter"
    ][0]]), "arn:aws:ssm:us-west-2::parameter/aws/service/ami-amazon-linux-latest/*")
    error_message = "public SSM parameters are documented with an EMPTY account field in their ARN; dropping that form risks an AccessDenied on a read of a world-readable value, which fails the PLAN on every pull request"
  }

  # ec2:RunInstances completes the triad the IAM comments in this file keep
  # warning about -- author a role, pass it, run something with it. ci_apply
  # can no longer author roles, but it CAN pass cloud-hub-backup-* to
  # ec2.amazonaws.com, and the runner role can write into the archive. Nothing
  # in this plan launches an instance from CI: an operator starts a run from
  # the launch template.
  assert {
    condition = !contains(
      flatten([
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        flatten([try(s.Action, [])]) if s.Effect == "Allow"
      ]),
      "ec2:RunInstances"
    )
    error_message = "ci_apply must never hold ec2:RunInstances: combined with the iam:PassRole it already has for ec2.amazonaws.com, it would let CI boot an instance carrying the runner role's write access to the archive"
  }

  # The one statement in the three new services that carries no condition at
  # all. It is correct that it does not -- the security-group-RULE created by
  # AuthorizeSecurityGroupEgress accepts no ec2:ResourceTag (it does not exist
  # yet), and both actions also authorise against the parent security group,
  # which IS tag-bounded. But it must stay scoped to the rule resource type: a
  # "*" here, or another action added to it, would be an unconditioned EC2
  # write.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Resource if try(s.Sid, "") == "EC2AuthorizeRuleOnProjectSecurityGroup"
    ][0] == "arn:aws:ec2:us-west-2:123456789012:security-group-rule/*"
    error_message = "the unconditioned security-group-rule statement must stay scoped to the security-group-rule type; its safety rests on the parent security group being tag-bounded by the mutate statement"
  }

  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Action if try(s.Sid, "") == "EC2AuthorizeRuleOnProjectSecurityGroup"
      ][0]])) == toset([
      "ec2:AuthorizeSecurityGroupEgress",
      "ec2:AuthorizeSecurityGroupIngress",
    ])
    error_message = "only the two Authorize actions may be granted without a tag condition, and only because each also authorises against the tag-bounded security group"
  }
}

# --- the inline policy is approaching a hard IAM limit ------------------------
#
# An IAM role's INLINE policies share an aggregate quota of 10,240 characters.
# ci_apply's `infrastructure` policy has grown with every round of this plan --
# S3 and SNS, then the CloudWatch and Chatbot scoping, then this plan's ec2,
# logs and ssm grants -- and nothing anywhere else would warn before it
# overflowed.
#
# The failure mode is why this is worth a test rather than a comment:
# LimitExceeded on PutRolePolicy, during the ADMIN BOOTSTRAP APPLY, with every
# other test in this file green beforehand. That is the same class as the three
# findings this project has already hit where a policy passed every structural
# check and failed against the real API -- except that this one is a number
# that can simply be measured in advance.
#
# HOW IT IS MEASURED. IAM does not count whitespace when sizing a policy, so
# the assertion strips it with a regex before taking the length -- asserting on
# the rendered length would be a different and much larger number (12,255
# versus 9,138 at the time of writing) and would trip years early. Stripping
# ALL whitespace equals IAM's count only if no string value in the document
# contains any; that was checked against the decoded document and no key or
# value in any of its 26 statements contains a space, tab or newline. Keep it
# that way -- a Sid with a space in it would make this measure drift low.
#
# THE BUDGET IS DELIBERATELY BELOW THE CAP. 9,600 leaves 640 characters, which
# is roughly two typical statements in this document. The point is that when
# this fails there is still room to land the change that tripped it and
# restructure afterwards, rather than the change being blocked outright.
#
# WHEN IT TRIPS, THE FIX IS NOT A SECOND INLINE POLICY -- the 10,240 quota is
# the aggregate across all inline policies on the role, so splitting in place
# buys nothing. Move a coherent group of statements into an
# aws_iam_policy/aws_iam_role_policy_attachment pair: customer-managed policies
# get their own 6,144-character budget each, and up to 10 may be attached. Name
# it cloud-hub-backup-* -- DenyAttachingPoliciesOutsideProject above already
# allowlists exactly that prefix, so the split does not need that Deny relaxed.
#
# Only ci_apply is measured here. ci_plan's two inline policies total 533
# characters against the same quota, with no growth pressure on them.
run "ci_apply_inline_policy_stays_within_its_iam_size_budget" {
  command = plan

  assert {
    condition = length(replace(
      data.aws_iam_policy_document.ci_apply_permissions.json, "/\\s/", ""
    )) <= 9600
    error_message = "ci_apply's inline policy is ${length(replace(data.aws_iam_policy_document.ci_apply_permissions.json, "/\\s/", ""))} characters with whitespace stripped, over the 9600 budget this repo sets against IAM's hard 10240-character aggregate quota for a role's inline policies. The 640-character margin is there so this fails while restructuring is still possible: move a group of statements into a cloud-hub-backup-* customer-managed policy and attach it, rather than adding a second inline policy, which shares the same quota."
  }
}
