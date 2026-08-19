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

  # THE VALUE OF THIS TAG IS THE ENTIRE BOUNDARY ON ci_apply's EC2 ACCESS.
  #
  # EC2 resource IDs are assigned at create time, so unlike S3, SNS, Secrets
  # Manager or CloudWatch there is no name to scope the resource element to --
  # "arn:aws:ec2:...:vpc/*" is the tightest ARN that can be written, and it
  # matches every VPC in the account. Tag conditions are what turn that into
  # least privilege, which means this string has to be exactly the tag value
  # modules/copy-runner puts on its resources.
  #
  # MUST MATCH modules/copy-runner/network.tf's local.project_tag. Nothing
  # links the two automatically: bootstrap and envs/prod are separate roots
  # with separate state. A mismatch does not fail a plan -- it fails the
  # APPLY, with AccessDenied on the first create.
  #
  # A collision worth knowing about, since it is the likely way this breaks:
  # envs/prod's provider sets default_tags { Project = "cloud-hub-bucket-backup" }
  # -- the REPO name, one word longer than this value -- and default_tags flow
  # into the same TagSpecification that aws:RequestTag reads. The module pins
  # Project itself so its resource-level tag wins on the key collision. Any
  # taggable resource added to that module WITHOUT the module's local.tags
  # inherits the repo-name value instead and is denied at create.
  project_tag = "cloud-hub-backup"

  # Every EC2 resource type modules/copy-runner creates, as a type-scoped ARN.
  # Used by both the tag-on-create Allow and the tag-on-mutate Allow below, so
  # the two cannot drift apart on which types they cover.
  #
  # security-group-rule is deliberately NOT in this list -- it gets its own
  # statement, for reasons written out there.
  ec2_project_resources = [
    "arn:aws:ec2:${var.aws_region}:${var.account_id}:vpc/*",
    "arn:aws:ec2:${var.aws_region}:${var.account_id}:subnet/*",
    "arn:aws:ec2:${var.aws_region}:${var.account_id}:internet-gateway/*",
    "arn:aws:ec2:${var.aws_region}:${var.account_id}:route-table/*",
    "arn:aws:ec2:${var.aws_region}:${var.account_id}:security-group/*",
    "arn:aws:ec2:${var.aws_region}:${var.account_id}:vpc-endpoint/*",
    "arn:aws:ec2:${var.aws_region}:${var.account_id}:vpc-flow-log/*",
    "arn:aws:ec2:${var.aws_region}:${var.account_id}:launch-template/*",
  ]

  ec2_security_group_rules = "arn:aws:ec2:${var.aws_region}:${var.account_id}:security-group-rule/*"

  # local.flow_log_group_name is defined in operational-roles.tf, next to the
  # delivery role whose policy is scoped to the same name.
  flow_log_group_arn = "arn:aws:logs:${var.aws_region}:${var.account_id}:log-group:${local.flow_log_group_name}"

  # The SSM document that carries the copy driver. Named, so this one CAN be
  # scoped by ARN as well as by tag -- the same cloud-hub-backup-* convention
  # the IAM and CloudWatch scopes already use.
  ssm_project_documents = "arn:aws:ssm:${var.aws_region}:${var.account_id}:document/cloud-hub-backup-*"
}

# READ, NOT OWNED -- DO NOT "FIX" THIS BACK INTO A RESOURCE.
#
# AWS permits exactly one OIDC provider per URL per account, and this account
# already has one for token.actions.githubusercontent.com, created outside
# this project. Declaring aws_iam_openid_connect_provider.github here made
# `tofu apply` fail with EntityAlreadyExists on the provider create, which in
# turn skipped every resource that depends_on it -- both CI roles included.
#
# The decision is to stop managing the provider at all, for two reasons:
#
#   1. AWS OIDC providers are account-wide, singleton-per-URL objects. If any
#      other project also manages this same provider in its own Terraform,
#      two states now fight over one AWS object: whichever side applies last
#      wins, and the loser's thumbprints get flipped back on the next apply
#      from the other side. Indefinitely.
#   2. `tofu destroy` on this root would delete an account-wide resource that
#      every other GitHub OIDC integration in this AWS account depends on --
#      not just this project's two CI roles.
#
# Reading it instead of owning it sidesteps both: this root never writes the
# provider, so it can never collide with another state's writes, and it can
# never destroy the thing every GitHub Actions workflow in the account relies
# on. The existing provider's ClientIDList is exactly ["sts.amazonaws.com"],
# matching what the removed resource declared, so nothing about role
# assumption below changes.
#
# If the account ever has no such provider (a fresh account, or one where it
# was deleted), this data source's read fails the plan -- see docs/bootstrap.md
# step 2 for what that error looks like. Creating the provider in that case is
# a separate, account-level action outside this module's job, not something to
# restore by re-adding the resource here.
data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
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

  # The trust policy names the provider by constructed ARN (local.oidc_provider_arn),
  # not by referencing data.aws_iam_openid_connect_provider.github, so Terraform
  # has no implicit reason to read the data source before creating this role.
  # depends_on makes that ordering explicit anyway: it means this role is only
  # created once the read has confirmed the provider actually exists, rather
  # than creating a role whose trust policy names a provider that turns out
  # not to be there.
  depends_on = [data.aws_iam_openid_connect_provider.github]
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

  # Same reasoning as ci_plan's depends_on above: the trust policy names the
  # provider by constructed ARN, so this makes the ordering (and the
  # provider's existence) explicit rather than implicit.
  depends_on = [data.aws_iam_openid_connect_provider.github]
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

  # --- EC2 / CloudWatch Logs / SSM: the copy-runner module's own resources ---
  #
  # WHY THESE ARE HERE AT ALL. Until now ci_apply held no ec2:, logs: or ssm:
  # action of any kind, while envs/prod is expected to apply
  # modules/copy-runner: a VPC, subnet, internet gateway, route table, S3
  # Gateway Endpoint, security group and its egress rule, the flow log and log
  # group that give that VPC an audit trail, plus the launch template and SSM
  # document that carry the copy driver. Every one of those would have died
  # mid-apply with AccessDenied. It matters more than a one-off setup cost
  # because the SSM document EMBEDS the Python scripts with file() at plan
  # time, so every edit to copy_driver.py needs the module re-applied.
  #
  # HOW THEY ARE BOUNDED, and why the boundary differs per service:
  #
  #   * EC2 has no name to scope to -- IDs are assigned at create -- so the
  #     resource element can only name a TYPE, and the Project tag conditions
  #     are the whole boundary. Creates are gated on aws:RequestTag/Project
  #     (the tag the request carries), mutations on ec2:ResourceTag/Project
  #     (the tag the existing resource carries).
  #   * CloudWatch Logs and SSM DO have names, so those are scoped by ARN to
  #     one log group and to cloud-hub-backup-* documents, with a tag condition
  #     added only where AWS's reference documents one per action.
  #
  # EVERY ACTION BELOW WAS CHECKED, ONE AT A TIME, against AWS's machine-
  # readable service authorization reference (servicereference.us-east-1
  # .amazonaws.com/v1/{ec2,logs,ssm}), not inferred from its name. Three
  # results decided the shape of these statements, and all three are the kind
  # that a policy which merely LOOKS scoped gets wrong:
  #
  #   1. Every ec2:Describe* this module needs authorises against NO resource
  #      type at all. They cannot be scoped, by tag or by ARN, and a tag
  #      condition on them would deny every refresh. They are on "*" below, as
  #      reads, and that is stated rather than hidden.
  #   2. On a create, the created type accepts aws:RequestTag but NOT
  #      ec2:ResourceTag (it does not exist yet); on a mutation it is the exact
  #      opposite. Using one key for both would deny half the apply. Note that
  #      aws:RequestTag is a REQUEST-level key, so it is satisfied for every
  #      resource in a multi-resource create -- ec2:CreateSubnet authorises
  #      against subnet AND vpc, and both see the same request tags.
  #   3. ec2:AuthorizeSecurityGroupEgress authorises against TWO resources:
  #      the security group (accepts ec2:ResourceTag) and the security-group-
  #      RULE it creates (accepts only aws:RequestTag). That split is why the
  #      rule gets its own statement further down.
  #
  # ec2:RunInstances IS DELIBERATELY ABSENT. Nothing in this plan launches an
  # instance from CI -- an operator starts a run from the launch template -- and
  # granting it would complete the triad this file's IAM comments keep warning
  # about: create a role, pass it, run something with it. The launch template
  # is CI's to manage; using it is not.
  statement {
    sid    = "EC2NetworkReads"
    effect = "Allow"
    actions = [
      # Every one of these takes no resource ARN in AWS's reference, so "*" is
      # not laxity -- it is the only value IAM accepts. They return network
      # configuration and metadata, never data.
      #
      # Each has a named caller in the module, so this list is what a refresh
      # needs and not a precaution: DescribeVpcs / DescribeVpcAttribute /
      # DescribeSecurityGroups / DescribeNetworkAcls / DescribeRouteTables are
      # all read by aws_vpc alone (it exposes the VPC's default ACL, default
      # security group and main route table as attributes); DescribePrefixLists
      # populates aws_vpc_endpoint's prefix_list_id; the rest read the resource
      # they are named for.
      #
      # DescribeVpcAttribute is the one exception worth flagging: it DOES accept
      # the vpc resource type, so it could carry a tag condition. It is left
      # here with the other reads because AWS's reference annotates it as a
      # list operation, and this file already has one scar from that exact
      # shape -- see cloudwatch:DescribeAlarms above, where authorising a list
      # call against a specific ARN risks an AccessDenied on refresh.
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
    ]
    resources = ["*"]
  }

  # A TAGGED EC2 CREATE NEEDS THREE STATEMENTS, NOT ONE. This is the first of
  # them, and neither of the other two is optional -- with any one missing, the
  # create is denied while the policy still reads as though it permits it.
  #
  #   1. THIS ONE authorises the resource BEING CREATED, keyed on
  #      aws:RequestTag/Project. Each of these eight accepts aws:RequestTag on
  #      the type it creates (checked one at a time), and the AWS provider sends
  #      the resource's tags in the create call's TagSpecification, so the
  #      condition has something to read. This is what stops CI creating
  #      anything it is not then allowed to touch: an untagged -- or
  #      differently tagged -- VPC cannot be created at all, which is what lets
  #      the mutate statement trust the tag.
  #   2. EC2CreateWithinProjectVpc authorises the resources these creates
  #      REFERENCE but do not create -- the VPC a subnet goes into, for
  #      instance. Those need ec2:ResourceTag, not aws:RequestTag.
  #   3. EC2TagOnCreateProjectResources authorises the ec2:CreateTags check AWS
  #      performs on top of the create whenever TagSpecifications are present.
  #
  # Splitting them is not stylistic. aws:RequestTag is available only for the
  # resource the request is tagging, and ec2:ResourceTag only for resources
  # that already exist, so no single statement can carry the right key for
  # both halves of a create like CreateSubnet.
  statement {
    sid    = "EC2CreateProjectTaggedResources"
    effect = "Allow"
    actions = [
      "ec2:CreateVpc",
      "ec2:CreateSubnet",
      "ec2:CreateInternetGateway",
      "ec2:CreateRouteTable",
      "ec2:CreateVpcEndpoint",
      "ec2:CreateSecurityGroup",
      "ec2:CreateFlowLogs",
      "ec2:CreateLaunchTemplate",
    ]
    resources = local.ec2_project_resources

    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/Project"
      values   = [local.project_tag]
    }
  }

  # STATEMENT 2 OF 3: the resources a create REFERENCES rather than creates.
  #
  # ec2:CreateSubnet authorises against the subnet it is making AND the vpc it
  # is making it in. Same for CreateRouteTable, CreateSecurityGroup,
  # CreateVpcEndpoint and CreateFlowLogs. IAM requires every resource in the
  # request to be authorised by something, so the VPC needs a grant of its own.
  #
  # It cannot live in the statement above. AWS's service authorization
  # reference lists condition keys per (action, resource type) pair, and on all
  # five of these actions the `vpc` entry offers only aws:ResourceTag and
  # ec2:ResourceTag -- aws:RequestTag is listed only against the resource being
  # created. Leaving vpc/* under the RequestTag condition therefore leaves the
  # referenced VPC unauthorised, and only CreateVpc and CreateInternetGateway
  # (which reference nothing) would have survived. This is the shape of AWS's
  # own documented example, which splits the referenced VPC into a separate
  # statement for exactly this reason.
  #
  # ec2:ResourceTag is the right key here and it does fire: the VPC exists by
  # the time anything is created inside it, and it was tagged atomically by its
  # own TagSpecification, so the tag is present on the very first subnet create
  # of a fresh apply.
  #
  # route-table/* is included for CreateVpcEndpoint, which authorises against
  # any route table named in the request. This module associates the endpoint
  # separately, so no route table is named today -- it is here so that setting
  # route_table_ids later does not produce a mid-apply AccessDenied. Endpoint
  # creates can also reference subnets and security groups; add those if the
  # endpoint ever gains those arguments, and note CreateFlowLogs would need
  # subnet/* or network-interface/* if a flow log were ever attached to
  # something narrower than the whole VPC.
  statement {
    sid    = "EC2CreateWithinProjectVpc"
    effect = "Allow"
    actions = [
      "ec2:CreateSubnet",
      "ec2:CreateRouteTable",
      "ec2:CreateSecurityGroup",
      "ec2:CreateVpcEndpoint",
      "ec2:CreateFlowLogs",
    ]
    resources = [
      "arn:aws:ec2:${var.aws_region}:${var.account_id}:vpc/*",
      "arn:aws:ec2:${var.aws_region}:${var.account_id}:route-table/*",
    ]

    condition {
      test     = "StringEquals"
      variable = "ec2:ResourceTag/Project"
      values   = [local.project_tag]
    }
  }

  # STATEMENT 3 OF 3: the ec2:CreateTags check that rides along with a tagged
  # create.
  #
  # When a resource-creating EC2 call carries TagSpecifications, AWS performs an
  # ADDITIONAL authorization against ec2:CreateTags, on top of authorising the
  # create itself. No separate API call is made and nothing in a plan hints at
  # it -- the create simply returns AccessDenied on ec2:CreateTags. Because
  # every resource this module creates is tagged (it has to be; the conditions
  # above require it), this affects every single one of them.
  #
  # ec2:CreateAction is the key AWS provides for precisely this case: it holds
  # the name of the create the tagging is part of, so the grant permits tagging
  # only as a side effect of one of these calls, never as a standalone
  # ec2:CreateTags against an arbitrary resource. That is what preserves the
  # property the mutate statement's comment argues for -- CI still cannot stamp
  # this project's tag onto a resource it did not create -- while letting the
  # creates through.
  #
  # No aws:RequestTag condition is added on top, deliberately. The tag VALUE is
  # already enforced on the same request by EC2CreateProjectTaggedResources: a
  # create carrying the wrong Project tag fails there regardless of what this
  # statement permits. A second condition would add another key that has to be
  # populated exactly as expected for the apply to work, and buy no additional
  # bound.
  #
  # AuthorizeSecurityGroupEgress and ...Ingress are in the CreateAction list
  # because they create a taggable security-group-rule, and the AWS provider
  # sends tags for it. Whether it does so via TagSpecifications on the Authorize
  # call could not be confirmed without an apply -- but if it does, this is the
  # grant that keeps it from being denied, and if it does not, the condition
  # simply never matches and nothing is widened. That closes the residual risk
  # flagged in the round-2 report.
  statement {
    sid       = "EC2TagOnCreateProjectResources"
    effect    = "Allow"
    actions   = ["ec2:CreateTags"]
    resources = concat(local.ec2_project_resources, [local.ec2_security_group_rules])

    condition {
      test     = "StringEquals"
      variable = "ec2:CreateAction"
      values = [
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
      ]
    }
  }

  # Tag-on-mutate. ec2:ResourceTag/Project reads the tag already on the
  # resource, so this reaches only what the statement above was allowed to
  # create. Confirmed per action that EVERY resource type each one authorises
  # against accepts the key -- including the second resource in the
  # multi-resource ones (ec2:AttachInternetGateway authorises against the
  # gateway AND the VPC; ec2:AssociateRouteTable against the route table AND
  # the subnet; ec2:ModifyVpcEndpoint against the endpoint AND the route
  # table). All of those carry the tag, so the condition fires and passes.
  #
  # ec2:CreateTags and ec2:DeleteTags appear here, keyed on ec2:ResourceTag,
  # and that placement is load-bearing: conditioned on aws:RequestTag instead
  # they would let CI stamp Project=cloud-hub-backup onto any EC2 resource in
  # the account -- another team's VPC included -- and every mutation in this
  # statement would then apply to it. Keyed on ec2:ResourceTag they can only
  # retag something already ours. The cost of that choice, accepted: a tag-only
  # edit that does not itself include the Project tag still works (the resource
  # has it), but a resource that somehow exists WITHOUT the tag can never be
  # brought into scope by CI. That is the right direction to fail in.
  #
  # This statement covers ec2:CreateTags on an EXISTING resource only. Tagging
  # that happens as part of a create is a different authorization with a
  # different key, and it has its own statement --
  # EC2TagOnCreateProjectResources above, keyed on ec2:CreateAction. An earlier
  # revision granted CreateTags only here and that was wrong in a way no test
  # could see: at create time ec2:ResourceTag is unpopulated, so the condition
  # was false and every tagged create in the module would have been denied. The
  # reasoning above about the escalation risk was right; the mechanism was not.
  #
  # ec2:RevokeSecurityGroupEgress is needed on the FIRST apply, not only on
  # teardown: the provider deletes the default allow-all egress rule that AWS
  # attaches to every new security group. It authorises against the security
  # group alone, so it belongs here and not in the rule statement below.
  statement {
    sid    = "EC2MutateProjectTaggedResources"
    effect = "Allow"
    actions = [
      "ec2:ModifyVpcAttribute",
      "ec2:DeleteVpc",
      "ec2:AttachInternetGateway",
      "ec2:DetachInternetGateway",
      "ec2:DeleteInternetGateway",
      "ec2:ModifySubnetAttribute",
      "ec2:DeleteSubnet",
      "ec2:CreateRoute",
      "ec2:DeleteRoute",
      "ec2:ReplaceRoute",
      "ec2:DeleteRouteTable",
      "ec2:AssociateRouteTable",
      "ec2:DisassociateRouteTable",
      "ec2:ReplaceRouteTableAssociation",
      "ec2:ModifyVpcEndpoint",
      "ec2:DeleteVpcEndpoints",
      "ec2:AuthorizeSecurityGroupEgress",
      "ec2:AuthorizeSecurityGroupIngress",
      "ec2:RevokeSecurityGroupEgress",
      "ec2:RevokeSecurityGroupIngress",
      "ec2:ModifySecurityGroupRules",
      "ec2:DeleteSecurityGroup",
      "ec2:DeleteFlowLogs",
      "ec2:CreateLaunchTemplateVersion",
      "ec2:ModifyLaunchTemplate",
      "ec2:DeleteLaunchTemplate",
      "ec2:DeleteLaunchTemplateVersions",
      "ec2:CreateTags",
      "ec2:DeleteTags",
    ]
    resources = concat(local.ec2_project_resources, [local.ec2_security_group_rules])

    condition {
      test     = "StringEquals"
      variable = "ec2:ResourceTag/Project"
      values   = [local.project_tag]
    }
  }

  # THIS ONE STATEMENT CARRIES NO TAG CONDITION, AND THAT IS THE CORRECT
  # ANSWER RATHER THAN AN OVERSIGHT.
  #
  # ec2:AuthorizeSecurityGroupEgress and ...Ingress authorise against two
  # resources: the security group being changed, and the security-group-RULE
  # being created. The rule accepts aws:RequestTag but NOT ec2:ResourceTag --
  # it does not exist yet -- so the statement above cannot authorise it, and
  # IAM requires every resource in the request to be authorised by something.
  #
  # The obvious fix, an aws:RequestTag/Project condition here, would rest on
  # the AWS provider sending a TagSpecification on the Authorize call for the
  # rule. That is very likely (aws_vpc_security_group_egress_rule exposes tags
  # precisely so rules are individually identifiable) but it cannot be
  # confirmed without an apply, and if it is wrong the condition denies the
  # runner's only egress rule -- silently correct-looking in every plan and
  # every test.
  #
  # Leaving it off costs nothing real, because BOTH actions also authorise
  # against the parent security group, which the tag-conditioned statement
  # above bounds. So the reach of this statement is: create a rule on a
  # security group that already carries Project=cloud-hub-backup. It cannot
  # touch a rule on any other security group in the account. What it does NOT
  # include is deliberate too -- unconditioned ec2:CreateTags and
  # ec2:DeleteTags on a rule, which would let CI rewrite tags on other people's
  # security-group rules. Tagging a rule is covered twice over instead, both
  # times bounded: as part of the Authorize call by
  # EC2TagOnCreateProjectResources (keyed on ec2:CreateAction), and afterwards
  # by the mutate statement (keyed on ec2:ResourceTag).
  statement {
    sid    = "EC2AuthorizeRuleOnProjectSecurityGroup"
    effect = "Allow"
    actions = [
      "ec2:AuthorizeSecurityGroupEgress",
      "ec2:AuthorizeSecurityGroupIngress",
    ]
    resources = [local.ec2_security_group_rules]
  }

  # --- CloudWatch Logs, bounded to the one flow-log group --------------------
  #
  # logs:CreateLogGroup is the only action of the three services here that
  # names aws:RequestTag as an ACTION-level condition key in AWS's reference,
  # so this is the one place a logs tag condition is certain to fire. The
  # provider sends tags in the CreateLogGroup call, so it does.
  #
  # Both ARN forms are listed because CloudWatch Logs authorises some calls
  # against the group and some against its streams, and the stream ARN is the
  # group ARN with a ":*" suffix.
  statement {
    sid       = "LogsCreateProjectFlowLogGroup"
    effect    = "Allow"
    actions   = ["logs:CreateLogGroup"]
    resources = [local.flow_log_group_arn, "${local.flow_log_group_arn}:*"]

    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/Project"
      values   = [local.project_tag]
    }
  }

  # NO TAG CONDITION HERE, DELIBERATELY, AND IT IS NOT A WIDENING.
  #
  # The resource element already names ONE log group by its exact path, which
  # is tighter than any tag condition could be -- a tag matches every log group
  # wearing it, a name matches one. AWS's reference declares
  # aws:ResourceTag/${TagKey} on the log-group resource TYPE but lists it
  # per-action only for the tag actions, not for PutRetentionPolicy or
  # DeleteLogGroup, so adding it here would stake the module's apply on a key
  # that may never be populated for those calls, in exchange for narrowing
  # nothing.
  #
  # The legacy TagLogGroup / UntagLogGroup / ListTagsLogGroup trio is included
  # alongside the modern TagResource / UntagResource / ListTagsForResource
  # because required_providers allows any 5.9x and the two APIs changed hands
  # inside that range. Both sets are scoped to the same single log group, so
  # covering both costs no reach at all.
  statement {
    sid    = "LogsManageProjectFlowLogGroup"
    effect = "Allow"
    actions = [
      "logs:DeleteLogGroup",
      "logs:PutRetentionPolicy",
      "logs:DeleteRetentionPolicy",
      "logs:TagResource",
      "logs:UntagResource",
      "logs:ListTagsForResource",
      "logs:TagLogGroup",
      "logs:UntagLogGroup",
      "logs:ListTagsLogGroup",
    ]
    resources = [local.flow_log_group_arn, "${local.flow_log_group_arn}:*"]
  }

  # logs:DescribeLogGroups RESISTS SCOPING COMPLETELY. It is how the provider
  # reads aws_cloudwatch_log_group, and it authorises against no resource type
  # at all in AWS's reference -- there is nothing to name and no tag to test.
  # It is a read that returns log-group configuration, not log contents;
  # reading events would need logs:GetLogEvents or logs:FilterLogEvents, which
  # are granted nowhere in this file.
  statement {
    sid       = "LogsResourcelessReads"
    effect    = "Allow"
    actions   = ["logs:DescribeLogGroups"]
    resources = ["*"]
  }

  # --- Systems Manager, bounded to this project's own documents -------------
  #
  # ssm:CreateDocument names aws:RequestTag at action level, same as
  # logs:CreateLogGroup, and the provider sends tags on create -- so the
  # condition fires. Note this is the tag the SSM DOCUMENT carries, which means
  # the copy-runner module has to tag the document Task 5 adds, not only its
  # network resources.
  statement {
    sid       = "SSMCreateProjectDocument"
    effect    = "Allow"
    actions   = ["ssm:CreateDocument"]
    resources = [local.ssm_project_documents]

    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/Project"
      values   = [local.project_tag]
    }
  }

  # ssm:UpdateDocument is the action that gets used most often in practice, not
  # CreateDocument: the document embeds copy_driver.py and rclone_config.py via
  # file(), so every script change re-renders its content and re-applies it.
  #
  # Scoped by document name rather than by tag, for the same reason as the log
  # group above: cloud-hub-backup-* is exact and testable, whereas AWS's
  # reference lists a tag key per-action only for the two tag actions here --
  # UpdateDocument, DeleteDocument, GetDocument and DescribeDocument name only
  # ssm:DocumentType. A tag condition on those would be a bet on an
  # undocumented key, and the failure mode is a denied apply.
  #
  # ssm:ModifyDocumentPermission is NOT granted: nothing in this plan shares
  # the document with another account, and sharing an SSM document is how a
  # document that runs arbitrary shell on a credentialed instance leaves this
  # account. DescribeDocumentPermission (the read) is granted, because the
  # provider reads the permissions attribute back.
  statement {
    sid    = "SSMManageProjectDocument"
    effect = "Allow"
    actions = [
      "ssm:DescribeDocument",
      "ssm:GetDocument",
      "ssm:UpdateDocument",
      "ssm:UpdateDocumentDefaultVersion",
      "ssm:DeleteDocument",
      "ssm:ListDocumentVersions",
      "ssm:DescribeDocumentPermission",
      "ssm:AddTagsToResource",
      "ssm:RemoveTagsFromResource",
      "ssm:ListTagsForResource",
    ]
    resources = [local.ssm_project_documents]
  }

  # THIS PARAMETER IS AWS'S, NOT OURS, SO NO TAG CONDITION CAN EVER APPLY.
  #
  # The runner's AMI comes from the public parameter
  # /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64.
  # AWS owns it and it carries none of this project's tags, so a
  # Project-conditioned grant would deny the data source and fail the plan --
  # not the apply, the PLAN, on every pull request.
  #
  # Public parameters are documented with an EMPTY account field in their ARN
  # (arn:aws:ssm:<region>::parameter/...). The account-qualified form is listed
  # as well because which one IAM presents depends on how the service resolves
  # the request, and one wrong guess here is an AccessDenied on a read of a
  # world-readable value. Both are pinned to the ami-amazon-linux-latest path,
  # so neither reaches any parameter this account owns -- notably not the
  # project's own secrets, which live in Secrets Manager and are bounded
  # separately.
  statement {
    sid     = "SSMReadPublicAmiParameter"
    effect  = "Allow"
    actions = ["ssm:GetParameter", "ssm:GetParameters"]
    resources = [
      "arn:aws:ssm:${var.aws_region}::parameter/aws/service/ami-amazon-linux-latest/*",
      "arn:aws:ssm:${var.aws_region}:${var.account_id}:parameter/aws/service/ami-amazon-linux-latest/*",
    ]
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
  # role. These five read actions are all `tofu plan`/`apply` needs to refresh
  # the state of roles it does not manage. Do not add a write action here.
  # iam:GetInstanceProfile is a READ, and it is here ahead of its caller.
  # aws_iam_instance_profile.runner has to move into this file (see the TODO
  # block at the end), and once it does, every plan and apply of envs/prod
  # refreshes it -- a refresh CI must be able to perform on a resource it does
  # not manage, exactly like the four role reads above.
  #
  # THE INSTANCE-PROFILE ARN IS NOT OPTIONAL. iam:GetInstanceProfile authorises
  # against the instance-profile resource type, not against role -- checked in
  # AWS's service authorization reference, where its only listed resource is
  # instance-profile with the ARN form
  # arn:aws:iam::<account>:instance-profile/<name>. Adding the action while
  # leaving the resource list role-only would have granted something that can
  # never match: a permission that reads as present and denies at refresh.
  #
  # The four role reads gain nothing from the second ARN -- each authorises
  # against role only, so on an instance-profile ARN they are inert -- and
  # GetInstanceProfile gains nothing from the first, for the mirror-image
  # reason. One statement rather than two is a deliberate saving against this
  # policy's size budget; see the assertion in bootstrap/tests/oidc.tftest.hcl.
  statement {
    effect = "Allow"
    actions = [
      "iam:GetRole",
      "iam:GetRolePolicy",
      "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies",
      "iam:GetInstanceProfile",
    ]
    resources = [
      "arn:aws:iam::${var.account_id}:role/cloud-hub-backup-*",
      "arn:aws:iam::${var.account_id}:instance-profile/cloud-hub-backup-*",
    ]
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
  #
  # vpc-flow-logs.amazonaws.com is needed for the same reason, one plan later:
  # ec2:CreateFlowLogs hands the delivery role to the flow-logs service through
  # DeliverLogsPermissionArn, and AWS authorises that hand-off as an
  # iam:PassRole to vpc-flow-logs.amazonaws.com. Without this entry the runner
  # VPC's audit trail cannot be created by CI at all -- the module plans clean
  # and the apply dies on iam:PassRole. cloud-hub-backup-flow-logs is authored
  # in operational-roles.tf and can write to exactly one log group's streams.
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
        "vpc-flow-logs.amazonaws.com",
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
# NOT ONE OF THE FIVE, AND THE COUNT ABOVE IS STILL 3 OF 5 BECAUSE OF IT:
#
#   * cloud-hub-backup-flow-logs -- IMPLEMENTED in operational-roles.tf. A
#     SERVICE DELIVERY role, assumed by vpc-flow-logs.amazonaws.com to write
#     the runner VPC's flow records into one CloudWatch Logs group. It is not
#     an operational role in the sense this list means: no part of the
#     copy/verify pipeline assumes it, it holds no S3 access, and it exists
#     only so a log line can be written. Counting it as a sixth would make the
#     "5 roles the archive design needs" figure -- which the iam:PassRole
#     scope and the naming convention were both sized against -- stop matching
#     the design it describes. Listed here so the next reader finds it rather
#     than concluding a role went missing.
#
# NOT A ROLE, AND NO LONGER PENDING: aws_iam_instance_profile.runner, declared
# in operational-roles.tf beside cloud-hub-backup-runner whose role it wraps.
# An instance profile is an IAM resource, so ci_apply cannot create it either
# -- iam:CreateInstanceProfile and iam:AddRoleToInstanceProfile are both absent
# by the same design that removed every other IAM write. Task 5 of the
# snapshot-copy-lane plan added it here and passes its ARN into
# modules/copy-runner as runner_instance_profile_arn.
#
# The permission sets of roles 4-5 are deliberately NOT guessed at here: they
# follow from the batch-copy and orchestration design that a later plan
# specifies, and inventing them now would bake in speculation that later has
# to be unpicked. When they are added, ci_apply will also need the matching
# invoke actions (states:StartExecution, s3control:CreateJob) -- those are
# safe to grant precisely because the roles being passed are authored here and
# CI cannot rewrite them.
# ============================================================================
