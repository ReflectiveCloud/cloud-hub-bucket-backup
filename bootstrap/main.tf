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

# Non-IAM infrastructure actions: S3, Secrets Manager containers, SNS,
# CloudWatch and Chatbot. None of these can grant broader account access than
# they name, so a wildcard resource carries no escalation risk.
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
      "cloudwatch:*",
      "chatbot:*",
    ]
    resources = ["*"]
  }

  # IAM actions are their own statement, scoped to roles this project owns.
  # An unscoped iam:AttachRolePolicy/iam:PutRolePolicy is a one-call privilege
  # escalation on a public-repo CI role: attach AdministratorAccess to any
  # role in the account, and the next API call in the same session has admin.
  # Restricting the resource to the cloud-hub-backup-* naming prefix confines
  # that power to roles this project itself manages.
  statement {
    effect = "Allow"
    actions = [
      "iam:GetRole",
      "iam:CreateRole",
      "iam:DeleteRole",
      "iam:TagRole",
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:PutRolePolicy",
      "iam:DeleteRolePolicy",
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
  statement {
    effect    = "Allow"
    actions   = ["iam:PassRole"]
    resources = ["arn:aws:iam::${var.account_id}:role/cloud-hub-backup-*"]

    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["ec2.amazonaws.com", "states.amazonaws.com", "batchoperations.s3.amazonaws.com"]
    }
  }

  # The cloud-hub-backup-* resource scope above still matches both CI roles
  # themselves, so without this Deny ci_apply could attach or put a policy on
  # its own role (or ci_plan's) and gain arbitrary privileges within the same
  # session. Both roles are created and managed only by this bootstrap
  # module, applied by an administrator -- CI itself never needs to modify
  # them. This closes that path while leaving ci_apply free to manage the
  # project's other operational roles (the runner and cleanup roles a later
  # task creates), since those aren't named cloud-hub-backup-ci-apply or
  # cloud-hub-backup-ci-plan.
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

  # DenySelfModificationOfCIRoles stops ci_apply from touching the two CI
  # roles, but it can still manage *other* cloud-hub-backup-* roles (the
  # runner and cleanup roles a later task creates) -- and nothing so far
  # constrains which policy ARN may be attached to those. Without this,
  # ci_apply could create e.g. cloud-hub-backup-shadow (matches the naming
  # scope), attach AWS-managed AdministratorAccess to it, then iam:PassRole
  # it to ec2/states/batchoperations.s3 once this project's next task grants
  # ci_apply ec2:RunInstances / states:StartExecution / s3control:CreateJob --
  # a privilege-escalation triad that is inert only until those actions
  # exist. ArnNotLike makes this a Deny-based allowlist: the Deny fires
  # (blocking the attach) whenever the policy ARN does NOT match this
  # project's own customer-managed-policy naming convention, so every
  # AWS-managed policy -- AdministratorAccess included, since its ARN lives
  # under aws:policy/, not this account's policy/ path -- is blocked, while
  # this project's own policies remain attachable.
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
  statement {
    effect = "Deny"
    actions = [
      "s3:BypassGovernanceRetention",
      "s3:PutBucketVersioning",
      "s3:PutBucketObjectLockConfiguration",
      "s3:PutLifecycleConfiguration",
    ]
    resources = [
      "arn:aws:s3:::${var.archive_bucket_name}",
      "arn:aws:s3:::${var.archive_bucket_name}/*",
    ]
  }
}

resource "aws_iam_role_policy" "ci_apply_permissions" {
  name   = "infrastructure"
  role   = aws_iam_role.ci_apply.id
  policy = data.aws_iam_policy_document.ci_apply_permissions.json
}
