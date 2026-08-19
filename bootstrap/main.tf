terraform {
  required_version = "~> 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# AWS validates GitHub's OIDC certificate against its trusted root CA store,
# so these thumbprints are accepted but not security-critical. The API still
# requires the field to be populated.
locals {
  # Constructed, not referenced. aws_iam_openid_connect_provider.github.arn is
  # unknown until apply, and any unknown value inside a policy document makes
  # the rendered JSON unknown, which makes it untestable at plan time.
  oidc_provider_arn = "arn:aws:iam::${var.account_id}:oidc-provider/token.actions.githubusercontent.com"
}

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
  thumbprint_list = [
    "6938fd4d98bab03faadb97b34396831e3780aea1",
    "1c58a3a8518e8759bf075b76b750d4f2df264fcd",
  ]
}

# --- plan role: assumed by pull-request builds, read-only -------------------

data "aws_iam_policy_document" "ci_plan_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [local.oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # StringEquals, not StringLike: no wildcard is possible here.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repository}:pull_request"]
    }
  }
}

resource "aws_iam_role" "ci_plan" {
  name               = "cloud-hub-backup-ci-plan"
  description        = "Read-only role for pull-request tofu plan runs"
  assume_role_policy = data.aws_iam_policy_document.ci_plan_assume.json

  # The trust policy names the provider by constructed ARN, so the dependency
  # must be declared explicitly.
  depends_on = [aws_iam_openid_connect_provider.github]
}

resource "aws_iam_role_policy_attachment" "ci_plan_readonly" {
  role       = aws_iam_role.ci_plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

# The plan role also needs to write the state lockfile to run `tofu plan`.
data "aws_iam_policy_document" "ci_plan_state" {
  statement {
    effect  = "Allow"
    actions = ["s3:PutObject", "s3:DeleteObject"]
    resources = [
      "arn:aws:s3:::reflective-opentofu-state/cloud-hub-bucket-backup/*.tflock",
    ]
  }
}

resource "aws_iam_role_policy" "ci_plan_state" {
  name   = "state-lock"
  role   = aws_iam_role.ci_plan.id
  policy = data.aws_iam_policy_document.ci_plan_state.json
}

# AWS-managed ReadOnlyAccess (attached above) includes account-wide
# s3:GetObject, secretsmanager:GetSecretValue and kms:Decrypt -- object-level
# data reads, not just metadata. ViewOnlyAccess would drop those but also
# drops s3:GetBucketPolicy / s3:GetBucketVersioning that `tofu plan`'s refresh
# needs, so it is not a substitute. This inline Deny wins over the managed
# Allow instead: pull-request builds on a public repo can plan against this
# infrastructure without being able to exfiltrate any object, secret, or
# KMS-encrypted payload.
#
# The object-read deny is split from the secret/key deny and carries a
# not_resources carve-out for the state bucket: `tofu plan` itself reads the
# state object from reflective-opentofu-state via the S3 backend, and an
# explicit Deny overrides every Allow, so a blanket resources = ["*"] here
# would break `plan` for every module with an S3 backend. Secrets Manager and
# KMS have no equivalent legitimate-read requirement for a plan role, so that
# statement keeps its unqualified resources = ["*"].
#
# The carve-out is scoped to this project's own key prefix, not the whole
# bucket: reflective-opentofu-state is shared across projects, each under its
# own prefix, and a bucket-wide carve-out would let a pull-request build on
# this public repo read every other project's tfstate too -- state files
# routinely contain resource attributes that were never meant to be public.
# Matches the prefix ci_plan_state's lockfile Allow already uses below.
data "aws_iam_policy_document" "ci_plan_deny_dataplane" {
  statement {
    sid     = "DenyObjectDataPlaneExceptState"
    effect  = "Deny"
    actions = ["s3:GetObject", "s3:GetObjectVersion"]
    not_resources = [
      "arn:aws:s3:::reflective-opentofu-state/cloud-hub-bucket-backup/*",
    ]
  }

  statement {
    sid       = "DenySecretAndKeyMaterial"
    effect    = "Deny"
    actions   = ["secretsmanager:GetSecretValue", "kms:Decrypt"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "ci_plan_deny_dataplane" {
  name   = "deny-dataplane-reads"
  role   = aws_iam_role.ci_plan.id
  policy = data.aws_iam_policy_document.ci_plan_deny_dataplane.json
}

# --- apply role: assumed only from the protected `prod` environment ---------

data "aws_iam_policy_document" "ci_apply_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [local.oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # Environment subject, so GitHub's required-reviewer gate applies.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repository}:environment:prod"]
    }
  }
}

resource "aws_iam_role" "ci_apply" {
  name               = "cloud-hub-backup-ci-apply"
  description        = "Applies cloud-hub-bucket-backup infrastructure from the prod environment"
  assume_role_policy = data.aws_iam_policy_document.ci_apply_assume.json

  depends_on = [aws_iam_openid_connect_provider.github]
}

# Non-IAM infrastructure actions: S3, Secrets Manager containers and SNS.
# Each of these three keeps a wildcard resource on the Allow and is bounded by
# a Deny + NotResource statement further down, because enumerating every API
# the AWS provider issues for them is brittle and a missing action surfaces as
# a mid-apply failure.
#
# CloudWatch and Chatbot are NOT in this statement. They are granted below
# against their own resource ARNs instead -- see the two pairs of statements
# after this one. Their action sets are small and stable enough to allowlist
# positively, which fails closed on anything unlisted rather than relying on a
# Deny to claw the wildcard back.
data "aws_iam_policy_document" "ci_apply_permissions" {
  statement {
    effect = "Allow"
    actions = [
      "s3:*",
      "secretsmanager:CreateSecret",
      "secretsmanager:DeleteSecret",
      "secretsmanager:DescribeSecret",
      "secretsmanager:TagResource",
      "secretsmanager:UntagResource",
      "secretsmanager:UpdateSecret",
      "sns:*",
    ]
    resources = ["*"]
  }

  # --- CloudWatch, bounded to this project's own alarms ----------------------
  #
  # cloudwatch:* on "*" was the last-but-one unbounded verb here. It is not an
  # escalation path -- CloudWatch cannot grant access to anything -- but it is
  # a denial-of-DETECTION path, which for this project is not cosmetic: the
  # single alarm this plan ships (cloud-hub-backup-archive-empty) is the only
  # thing that proves the archive is not empty. With cloudwatch:* on "*", a
  # compromised CI run could DeleteAlarms or DisableAlarmActions on that alarm
  # -- or on any other team's alarm in the account -- and nothing would ever
  # page.
  #
  # Scoped positively rather than with a Deny + NotResource: every CloudWatch
  # action that can mutate an alarm takes the alarm ARN (verified against the
  # AWS service reference for cloudwatch: DeleteAlarms, PutMetricAlarm,
  # SetAlarmState, EnableAlarmActions, DisableAlarmActions, TagResource,
  # UntagResource, ListTagsForResource, DescribeAlarmHistory all authorise
  # against the alarm resource type), so naming the resource is sufficient and
  # anything unlisted is simply not granted.
  #
  # The name is a cloud-hub-backup-* prefix, matching the convention the IAM
  # resource scope already uses, so a later plan adding a second alarm needs no
  # bootstrap change.
  statement {
    sid       = "CloudWatchProjectAlarms"
    effect    = "Allow"
    actions   = ["cloudwatch:*"]
    resources = ["arn:aws:cloudwatch:${var.aws_region}:${var.account_id}:alarm:cloud-hub-backup-*"]
  }

  # THIS ACTION RESISTS SCOPING, AND IT IS THE ONLY CLOUDWATCH ONE THAT DOES.
  #
  # cloudwatch:DescribeAlarms accepts the alarm resource type, but the provider
  # issues it as a LIST call while reading aws_cloudwatch_metric_alarm, and a
  # list call that is authorised against a specific ARN fails when the request
  # is not filtered to exactly that ARN. Granting it only on the alarm ARN
  # above would risk an AccessDenied on refresh -- the failure class this repo
  # has already hit twice with Denies that passed every structural test.
  #
  # It is a read, and it returns alarm configuration and state, not data. That
  # is the whole of what stays account-wide for CloudWatch.
  statement {
    sid       = "CloudWatchResourcelessReads"
    effect    = "Allow"
    actions   = ["cloudwatch:DescribeAlarms"]
    resources = ["*"]
  }

  # --- Chatbot, bounded to this project's own channel configuration ----------
  #
  # Chatbot ARNs carry no region -- arn:aws:chatbot::<account>:... with the
  # region field empty -- because the service is global. Getting that wrong
  # produces an ARN that matches nothing, so the Deny/Allow silently stops
  # applying; the format is taken from the AWS service reference, not guessed.
  #
  # Update, Delete, Tag, Untag, Associate, Disassociate and ListAssociations
  # all authorise against the ChatbotConfiguration resource type, so this
  # covers everything CI does to a configuration once it exists.
  statement {
    sid     = "ChatbotProjectConfiguration"
    effect  = "Allow"
    actions = ["chatbot:*"]
    resources = [
      "arn:aws:chatbot::${var.account_id}:chat-configuration/slack-channel/cloud-hub-backup-*",
    ]
  }

  # THESE THREE CHATBOT ACTIONS RESIST SCOPING. They take no resource ARN at
  # all in the AWS service reference, so there is nothing to name:
  #
  #   * chatbot:CreateSlackChannelConfiguration -- a WRITE, and the one that
  #     cannot be bounded. Creation names the configuration in the request
  #     body, not as a resource, so IAM authorises it against "*".
  #   * chatbot:DescribeSlackChannelConfigurations -- the provider's read; a
  #     list call, same shape as cloudwatch:DescribeAlarms above.
  #   * chatbot:ListTagsForResource -- reads tags. Unlike CloudWatch's
  #     same-named action, Chatbot's takes no resource type.
  #
  # The unscopable Create is not as bad as it reads, and the reason is
  # structural rather than hopeful: a channel configuration must be given an
  # IAM role, and iam:PassRole above is gated to cloud-hub-backup-* roles that
  # only bootstrap can author. CI can therefore create a configuration with a
  # name outside this project, but it cannot hand it any permissions bootstrap
  # did not already choose. Residual, accepted and worth knowing: such a
  # configuration could subscribe to an SNS topic and mirror its notifications
  # into a Slack channel -- bounded in turn by DenySNSOutsideProjectTopic,
  # which limits sns:* to this project's alert topic.
  statement {
    sid    = "ChatbotResourcelessActions"
    effect = "Allow"
    actions = [
      "chatbot:CreateSlackChannelConfiguration",
      "chatbot:DescribeSlackChannelConfigurations",
      "chatbot:ListTagsForResource",
    ]
    resources = ["*"]
  }

  # IAM: read-only, and nothing else.
  #
  # Three earlier rounds tried to make CI's IAM *write* access safe by
  # narrowing it -- scoping the resource to cloud-hub-backup-*, denying
  # self-modification of the two CI roles, then denying attachment of policies
  # outside this project's naming convention. Each closed a symptom and left
  # the mechanism intact. The last route open was inline policies: a Deny that
  # gates iam:AttachRolePolicy on iam:PolicyARN cannot gate iam:PutRolePolicy,
  # because an inline policy has no ARN to match. ci_apply could therefore
  # create cloud-hub-backup-shadow, PutRolePolicy an inline
  # {"Action":"*","Resource":"*"} onto it, and iam:PassRole it to
  # ec2/states/batchoperations.s3 -- services the next plan grants ci_apply the
  # ability to invoke.
  #
  # The decision instead: bootstrap owns all IAM; CI never mints or mutates a
  # role. These four read actions are all `tofu plan`/`apply` needs to refresh
  # the state of roles it does not manage. Do not add a write action here.
  statement {
    effect = "Allow"
    actions = [
      "iam:GetRole",
      "iam:GetRolePolicy",
      "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies",
    ]
    resources = ["arn:aws:iam::${var.account_id}:role/cloud-hub-backup-*"]
  }

  # iam:PassRole is kept separate from the statement above and gated by
  # iam:PassedToService: without that condition, passing a role to an
  # arbitrary AWS service is itself a path to broader access than the
  # attached policies alone would suggest.
  #
  # PassRole survives the "no IAM writes" rule because it is not a write.
  # Passing a role whose contents ci_apply can neither create nor modify grants
  # exactly the privileges bootstrap chose to put in that role -- the
  # escalation only existed while ci_apply could author the role it passed.
  # The later plan needs this to wire the runner, Step Functions and Batch
  # Operations roles to their services.
  #
  # chatbot.amazonaws.com is needed NOW, not by a later plan: creating
  # aws_chatbot_slack_channel_configuration passes cloud-hub-backup-chatbot
  # (declared below) to the Chatbot service, and without this entry a
  # CI-driven apply of envs/prod with Slack configured fails with AccessDenied
  # on iam:PassRole. The role it passes is authored here, in bootstrap, so
  # ci_apply can neither create nor rewrite it.
  statement {
    effect    = "Allow"
    actions   = ["iam:PassRole"]
    resources = ["arn:aws:iam::${var.account_id}:role/cloud-hub-backup-*"]

    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values = [
        "ec2.amazonaws.com",
        "states.amazonaws.com",
        "batchoperations.s3.amazonaws.com",
        "chatbot.amazonaws.com",
      ]
    }
  }

  # DELIBERATELY REDUNDANT -- DO NOT DELETE AS DEAD WEIGHT.
  #
  # With every IAM mutation action removed from the Allow statements above,
  # this Deny and the DenyAttachingPoliciesOutsideProject Deny below block
  # actions that are no longer granted, so neither changes the effective
  # permission set today. They are kept because an explicit Deny survives the
  # thing that actually goes wrong: someone re-adding an Allow later. A future
  # statement granting iam:PutRolePolicy on cloud-hub-backup-* would silently
  # reopen the escalation path against the CI roles themselves; with this Deny
  # present it does not, because an explicit Deny always beats an Allow.
  # Removing these because "they match nothing" removes exactly the guard
  # against the change that would make them matter.
  #
  # Original rationale: the cloud-hub-backup-* resource scope also matches
  # both CI roles themselves, so an Allow on the IAM write actions would let
  # ci_apply attach or put a policy on its own role (or ci_plan's) and gain
  # arbitrary privileges within the same session. Both roles are created and
  # managed only by this bootstrap module, applied by an administrator -- CI
  # itself never needs to modify them.
  statement {
    sid    = "DenySelfModificationOfCIRoles"
    effect = "Deny"
    actions = [
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:PutRolePolicy",
      "iam:DeleteRolePolicy",
      "iam:UpdateAssumeRolePolicy",
      "iam:DeleteRole",
      "iam:CreateRole",
    ]
    resources = [
      "arn:aws:iam::${var.account_id}:role/cloud-hub-backup-ci-apply",
      "arn:aws:iam::${var.account_id}:role/cloud-hub-backup-ci-plan",
    ]
  }

  # DELIBERATELY REDUNDANT -- DO NOT DELETE AS DEAD WEIGHT. Same reasoning as
  # DenySelfModificationOfCIRoles above: iam:AttachRolePolicy is no longer
  # allowed anywhere in this document, so this Deny matches nothing today. It
  # is kept so that re-adding an Allow on iam:AttachRolePolicy cannot, on its
  # own, restore the attach-AdministratorAccess route.
  #
  # Original rationale: with an Allow on iam:AttachRolePolicy over
  # cloud-hub-backup-*, ci_apply could create e.g. cloud-hub-backup-shadow
  # (matches the naming scope), attach AWS-managed AdministratorAccess to it,
  # then iam:PassRole it to ec2/states/batchoperations.s3 once this project's
  # next task grants ci_apply ec2:RunInstances / states:StartExecution /
  # s3control:CreateJob. ArnNotLike makes this a Deny-based allowlist: the
  # Deny fires (blocking the attach) whenever the policy ARN does NOT match
  # this project's own customer-managed-policy naming convention, so every
  # AWS-managed policy -- AdministratorAccess included, since its ARN lives
  # under aws:policy/, not this account's policy/ path -- is blocked, while
  # this project's own policies remain attachable.
  #
  # Note what this Deny never covered, and why removing the Allows was the
  # actual fix: iam:PutRolePolicy attaches an *inline* policy, which has no
  # ARN, so no iam:PolicyARN condition can gate it. Narrowing could not reach
  # that route; only withdrawing the write actions could.
  statement {
    sid       = "DenyAttachingPoliciesOutsideProject"
    effect    = "Deny"
    actions   = ["iam:AttachRolePolicy"]
    resources = ["arn:aws:iam::${var.account_id}:role/cloud-hub-backup-*"]

    condition {
      test     = "ArnNotLike"
      variable = "iam:PolicyARN"
      values   = ["arn:aws:iam::${var.account_id}:policy/cloud-hub-backup-*"]
    }
  }

  # Never allow CI to weaken the archive's immutability. Scoped to the
  # archive bucket alone (no wildcard on the name): a later task's separate
  # log bucket legitimately needs s3:PutLifecycleConfiguration, and tofu
  # needs s3:PutBucketPolicy account-wide to manage the archive's policy at
  # all, so neither of those can be denied globally.
  #
  # THE ARCHIVE BUCKET IS ADMIN-CREATED BY DESIGN. CI CAN NEVER CREATE IT.
  #
  # That is a direct consequence of this statement, and it is intended. Read
  # this before concluding the Deny is broken.
  #
  # modules/archive-bucket sets object_lock_enabled = true on
  # aws_s3_bucket.archive. That makes the provider send the
  # x-amz-bucket-object-lock-enabled header on CreateBucket, and S3 authorises
  # that ONE call against s3:CreateBucket plus BOTH s3:PutBucketVersioning and
  # s3:PutBucketObjectLockConfiguration. s3:PutBucketObjectLockConfiguration is
  # denied here, so a CreateBucket issued by ci_apply fails with AccessDenied
  # however much else is granted. An earlier fix removed only the versioning
  # action from this Deny and left a comment claiming CI could then create the
  # bucket; it could not, because this action was still here. The fix was
  # half-applied, and the comment was the wrong half to keep.
  #
  # What CI CAN do, which is why this is a design and not a defect: manage the
  # bucket once it exists. Every later plan and apply only READS it --
  # HeadBucket, GetBucketVersioning, GetObjectLockConfiguration,
  # GetBucketPolicy, GetBucketLogging -- and this Deny touches no read. Drift
  # on the sub-resources CI does own (versioning, policy, encryption, logging,
  # public access block) still converges normally.
  #
  # So docs/bootstrap.md step 5 has an ADMINISTRATOR run the first apply of
  # envs/prod, and that is not only a Chatbot precaution. Three later changes
  # also mean a fresh CreateBucket and therefore also need an admin apply:
  #
  #   * renaming archive_bucket_name -- S3 bucket names are globally unique, so
  #     docs/bootstrap.md warns this may be forced on the operator;
  #   * rebuilding the bucket after a destroy;
  #   * standing up a second environment from the same modules.
  #
  # Push any of those through CI and the apply dies partway with AccessDenied
  # on CreateBucket, after the log bucket has already been created, leaving a
  # half-built environment. The remedy is an administrator-run apply followed
  # by handing the state back to CI -- NOT deleting an action from this list.
  #
  # Why the action stays rather than being dropped to unblock CI: it is the
  # only thing that actually prevents a bucket DEFAULT RETENTION, which spec
  # 4.2 forbids because it would require a Content-MD5 or checksum header on
  # every upload and would lock failed partial snapshots for 180 days as
  # unremovable garbage. modules/archive-bucket declares
  # aws_s3_bucket_object_lock_configuration.archive with count = 0, and that
  # DOCUMENTS the intent while enforcing nothing -- changing the count to 1 is
  # a one-character edit. This Deny is the enforcement, and
  # bootstrap/tests/oidc.tftest.hcl asserts the action is present so that
  # deleting it fails the suite rather than passing quietly.
  #
  # s3:PutBucketVersioning IS DELIBERATELY ABSENT -- DO NOT "TIGHTEN" IT BACK IN.
  #
  # It is not what makes the bucket admin-created; the Object Lock action above
  # already does that on its own. Two reasons it stays out:
  #
  #   1. It protects nothing. S3 itself refuses to suspend versioning on a
  #      bucket with Object Lock enabled, so the guarantee it appeared to add
  #      was already enforced one layer down, by the service.
  #   2. It would break a converge CI is otherwise entitled to do.
  #      aws_s3_bucket_versioning.archive is a resource CI manages on the
  #      existing bucket, so denying the action turns any drift correction into
  #      a mid-apply AccessDenied on a module that passes its own tests.
  #
  # The other three stay. No lifecycle rule belongs on the archive either (also
  # count = 0, spec 2.3: in an Object Lock bucket an Expiration action hides
  # objects while still billing for them), and s3:BypassGovernanceRetention is
  # never legitimate from CI.
  statement {
    sid    = "DenyArchiveImmutabilityWeakening"
    effect = "Deny"
    actions = [
      "s3:BypassGovernanceRetention",
      "s3:PutBucketObjectLockConfiguration",
      "s3:PutLifecycleConfiguration",
    ]
    resources = [
      "arn:aws:s3:::${var.archive_bucket_name}",
      "arn:aws:s3:::${var.archive_bucket_name}/*",
    ]
  }

  # Bound the s3:* Allow above to the buckets this project owns.
  #
  # The Allow stays a wildcard on purpose: enumerating every S3 action the AWS
  # provider issues across bucket creation, policy, versioning, Object Lock,
  # lifecycle, logging, encryption and public-access-block is brittle, and a
  # missing action surfaces as a mid-apply failure. Bounding the *resource*
  # instead achieves least privilege without that fragility.
  #
  # Deny + NotResource reads as: deny s3:* on everything EXCEPT these ARNs. The
  # resource element of a Deny matches when the request's resource is NOT in
  # the listed set, and a Deny fires when action and resource both match, so a
  # request against an unlisted bucket is denied and a request against a listed
  # one falls through to the Allow. This is the safe polarity of the idiom --
  # NotResource is dangerous with Allow, not with Deny.
  #
  # Account-level S3 actions are caught by the same mechanism, which is part of
  # the point: s3:PutAccountPublicAccessBlock, s3:ListAllMyBuckets and
  # s3:CreateJob take no resource ARN, so IAM evaluates their request resource
  # as "*", which matches none of the specific ARNs below, so NotResource is
  # satisfied and the Deny fires. Turning off the account's public access block
  # was reachable through the old s3:* on "*"; it is not now.
  #
  # s3:ListAllMyBuckets is deliberately not excepted. The provider reads the
  # buckets this project manages with HeadBucket/GetBucket* against a known
  # name, not by enumerating the account. If a later task adds the plural
  # aws_s3_buckets data source, add a narrow exception for that one action --
  # do not widen this list.
  statement {
    sid     = "DenyS3OutsideProjectScope"
    effect  = "Deny"
    actions = ["s3:*"]
    not_resources = [
      "arn:aws:s3:::${var.archive_bucket_name}",
      "arn:aws:s3:::${var.archive_bucket_name}/*",
      "arn:aws:s3:::${var.archive_bucket_name}-logs",
      "arn:aws:s3:::${var.archive_bucket_name}-logs/*",
      "arn:aws:s3:::reflective-opentofu-state",
      "arn:aws:s3:::reflective-opentofu-state/cloud-hub-bucket-backup/*",
    ]
  }

  # The bare state-bucket ARN has to appear in the allowlist above, because the
  # S3 backend's documented IAM requirements include s3:ListBucket on the
  # bucket itself (HeadObject/ListObjectsV2 during init and state refresh).
  # That single entry is bucket-LEVEL, though, and bucket-level actions are far
  # more than listing: s3:PutBucketPolicy on the shared state bucket would let
  # ci_apply grant any principal full access to every project's state, which
  # would defeat the object-prefix scoping above entirely, and
  # s3:PutBucketVersioning would destroy the state-recovery mechanism the
  # runbook depends on.
  #
  # Deny + NotAction inverts the allowlist onto actions: on this one bucket
  # ARN, everything except these three reads is denied. Object-level requests
  # are unaffected -- arn:aws:s3:::reflective-opentofu-state has no trailing
  # wildcard, so it does not match .../cloud-hub-bucket-backup/prod.tfstate.
  statement {
    sid    = "DenyStateBucketAdministration"
    effect = "Deny"
    not_actions = [
      "s3:ListBucket",
      "s3:GetBucketLocation",
      "s3:GetBucketVersioning",
    ]
    resources = ["arn:aws:s3:::reflective-opentofu-state"]
  }

  # Same resource-bounding treatment for the two lesser wildcards. The secret
  # ARN carries a six-character random suffix AWS assigns at creation, so the
  # trailing wildcard is required rather than lax -- it is the documented way
  # to name a secret whose ARN is not yet known, and it still pins the full
  # name path cloud-hub-backup/source-credentials.
  statement {
    sid     = "DenySecretsManagerOutsideProjectSecret"
    effect  = "Deny"
    actions = ["secretsmanager:*"]
    not_resources = [
      "arn:aws:secretsmanager:${var.aws_region}:${var.account_id}:secret:cloud-hub-backup/source-credentials-*",
    ]
  }

  # Both the topic ARN and its subscription children are listed: SNS
  # authorises GetSubscriptionAttributes / SetSubscriptionAttributes /
  # Unsubscribe against the SUBSCRIPTION ARN
  # (arn:aws:sns:...:cloud-hub-backup-alerts:<uuid>), not the topic ARN, so
  # omitting the second entry would deny the provider's read of
  # aws_sns_topic_subscription and break every plan after the first apply.
  statement {
    sid     = "DenySNSOutsideProjectTopic"
    effect  = "Deny"
    actions = ["sns:*"]
    not_resources = [
      "arn:aws:sns:${var.aws_region}:${var.account_id}:cloud-hub-backup-alerts",
      "arn:aws:sns:${var.aws_region}:${var.account_id}:cloud-hub-backup-alerts:*",
    ]
  }
}

resource "aws_iam_role_policy" "ci_apply_permissions" {
  name   = "infrastructure"
  role   = aws_iam_role.ci_apply.id
  policy = data.aws_iam_policy_document.ci_apply_permissions.json
}

# --- operational role 1 of 5: the Chatbot service role ----------------------
#
# This lives in bootstrap, not in modules/observability where it started, for
# the same reason as the four roles still listed in the TODO block below:
# ci_apply holds no IAM write action, so a role declared in a CI-applied
# module fails at apply time with AccessDenied on iam:CreateRole. Slack is
# this project's primary alert channel and envs/prod/terraform.tfvars.example
# configures it by default, so that failure was on the default path, not an
# edge case.
#
# Count-gated on a plain boolean rather than on the two Slack IDs: bootstrap
# needs to know only whether Slack is in use, and copying the IDs here would
# add a second source of truth that can drift from envs/prod's.
data "aws_iam_policy_document" "chatbot_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["chatbot.amazonaws.com"]
    }

    # NO aws:SourceAccount / aws:SourceArn CONDITION HERE, DELIBERATELY.
    #
    # A Task 7 review flagged the missing confused-deputy condition as a minor
    # to revisit here, and it was revisited. The question is not whether
    # aws:SourceAccount is *supported* -- it is a global condition key, so it
    # is valid in any trust policy. The question is whether the Chatbot service
    # POPULATES it on this AssumeRole call, because StringEquals on a context
    # key the caller never sets evaluates FALSE, which would deny Chatbot the
    # role and stop every alert from reaching Slack. Silently, at runtime, long
    # after a plan and an apply that both looked clean -- the exact failure
    # class this project has already hit twice with Deny statements that passed
    # every structural test.
    #
    # The evidence says it does not populate it. AWS ships a "Cross-service
    # confused deputy prevention" topic in the security chapter of every
    # service that sets these keys, naming the ones it sets; Chatbot's security
    # chapter has no such topic, and no AWS-published Chatbot channel-role
    # trust policy carries a Condition of any kind. Absence of documentation
    # would be weak evidence on its own; absence of the specific page AWS
    # publishes precisely for this is not.
    #
    # The residual risk is small: a Chatbot channel configuration can only
    # reference a role in its OWN account, and creating one already requires
    # iam:PassRole on that role, so there is no cross-account caller to
    # confuse. Add the condition if AWS publishes that confused-deputy topic
    # for Chatbot, and even then verify against a live configuration that
    # alerts still arrive -- a passing plan proves nothing here.
  }
}

resource "aws_iam_role" "chatbot" {
  count              = var.enable_chatbot ? 1 : 0
  name               = "cloud-hub-backup-chatbot"
  description        = "Assumed by AWS Chatbot to render CloudWatch alarm context in Slack"
  assume_role_policy = data.aws_iam_policy_document.chatbot_assume.json
}

# Read-only: Chatbot needs to render alarm context, never to change anything.
resource "aws_iam_role_policy_attachment" "chatbot_readonly" {
  count      = var.enable_chatbot ? 1 : 0
  role       = aws_iam_role.chatbot[0].name
  policy_arn = "arn:aws:iam::aws:policy/CloudWatchReadOnlyAccess"
}

# ============================================================================
# The operational roles belong HERE, in bootstrap. 3 of 5 done, 2 TODO.
# ============================================================================
#
# ci_apply no longer holds iam:CreateRole, iam:PutRolePolicy,
# iam:AttachRolePolicy or any other IAM write action (see the IAM read-only
# statement above for why). That means CI *cannot* create these roles, so
# declaring them in a per-environment module under modules/ or envs/ would
# fail at apply time with an AccessDenied on iam:CreateRole. They must be
# declared in this file and applied by an administrator running bootstrap
# directly, the same way the two CI roles are.
#
# The archive design needs FIVE such roles, with the names ci_apply's
# iam:PassRole condition and the cloud-hub-backup-* resource scope already
# anticipate. The list was four when it was written; the Chatbot role was the
# one that got missed, and it was missed because it was already declared --
# in modules/observability, where CI could never have created it.
#
#   1. cloud-hub-backup-chatbot           -- IMPLEMENTED ABOVE, not pending.
#                                            AWS Chatbot service role for
#                                            Slack alert delivery
#                                            (iam:PassedToService
#                                            chatbot.amazonaws.com). Gated on
#                                            var.enable_chatbot.
#   2. cloud-hub-backup-runner            -- IMPLEMENTED in
#                                            operational-roles.tf, not
#                                            pending. EC2 instance role for
#                                            the copy/verify runner
#                                            (iam:PassedToService ec2.amazonaws.com)
#   3. cloud-hub-backup-cleanup           -- IMPLEMENTED in
#                                            operational-roles.tf, not
#                                            pending. The only principal the
#                                            archive bucket policy permits to
#                                            delete an object version
#   4. cloud-hub-backup-batch-operations  -- PENDING. S3 Batch Operations job
#                                            role (iam:PassedToService
#                                            batchoperations.s3.amazonaws.com).
#                                            Belongs to the plan that first
#                                            uses S3 Batch Operations -- it has
#                                            no caller yet.
#   5. cloud-hub-backup-step-functions    -- PENDING. Step Functions state
#                                            machine execution role
#                                            (iam:PassedToService states.amazonaws.com).
#                                            Belongs to the plan that first
#                                            drives the copy/verify pipeline
#                                            with a state machine -- it has no
#                                            caller yet.
#
# TODO (next plan): roles 4-5.
#
# The permission sets of roles 4-5 are deliberately NOT guessed at here: they
# follow from the batch-copy and orchestration design that a later plan
# specifies, and inventing them now would bake in speculation that later has
# to be unpicked. When they are added, ci_apply will also need the matching
# invoke actions (states:StartExecution, s3control:CreateJob) -- those are
# safe to grant precisely because the roles being passed are authored here and
# CI cannot rewrite them.
# ============================================================================
