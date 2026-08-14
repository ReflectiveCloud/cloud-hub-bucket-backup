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

# Scoped rather than AdministratorAccess: this role manages S3, IAM for the
# runner, Secrets Manager containers, SNS, CloudWatch and Chatbot only.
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
      "iam:GetRole",
      "iam:CreateRole",
      "iam:DeleteRole",
      "iam:PassRole",
      "iam:TagRole",
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:PutRolePolicy",
      "iam:DeleteRolePolicy",
      "iam:GetRolePolicy",
      "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies",
    ]
    resources = ["*"]
  }

  # Never allow CI to weaken the archive's immutability.
  statement {
    effect = "Deny"
    actions = [
      "s3:BypassGovernanceRetention",
      "s3:PutBucketVersioning",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "ci_apply_permissions" {
  name   = "infrastructure"
  role   = aws_iam_role.ci_apply.id
  policy = data.aws_iam_policy_document.ci_apply_permissions.json
}
