# One-time bootstrap

Steps that cannot be automated, in order. Run them once with an
administrator identity in the backup account.

## 1. Confirm the state bucket has versioning enabled

The state backend is `reflective-opentofu-state` in `us-west-2`. Versioning
must be on, or a corrupted state write is unrecoverable.

```bash
aws s3api get-bucket-versioning --bucket reflective-opentofu-state --region us-west-2
```

An empty response means versioning is **disabled**. Enable it before applying
anything:

```bash
aws s3api put-bucket-versioning \
  --bucket reflective-opentofu-state \
  --region us-west-2 \
  --versioning-configuration Status=Enabled
```

## 2. Apply the bootstrap module

Creates the GitHub OIDC provider, the two CI roles, and — with
`enable_chatbot=true` — the AWS Chatbot service role.

> **`archive_bucket_name` must be identical here and in
> `envs/prod/terraform.tfvars`.** CI's entire S3 permission scoping is derived
> from **bootstrap's** copy: the apply role's allowlist and its
> archive-immutability Deny are both built from this value. The two roots
> declare the variable separately with matching defaults, and nothing checks
> that they still agree. Set it explicitly in both places, so that changing it
> in one is visibly incomplete. S3 bucket names are globally unique, so if
> `reflective-cloud-hub-archive` is taken you *will* have to change it — and a
> mismatch scopes CI to a bucket that does not exist while leaving the real one
> both unprotected and unwritable by CI.

```bash
cd bootstrap
tofu init
tofu apply \
  -var 'github_repository=ReflectiveCloud/cloud-hub-bucket-backup' \
  -var 'account_id=<your-12-digit-account-id>' \
  -var 'archive_bucket_name=reflective-cloud-hub-archive' \
  -var 'enable_chatbot=true'
```

Record the two CI role ARNs from the output.

`enable_chatbot=true` creates `cloud-hub-backup-chatbot`, the role AWS Chatbot
assumes to render alarm context in Slack. It belongs here rather than in
`envs/prod` because the apply role holds **no IAM write action at all** —
bootstrap owns all IAM, so CI can never create a role. Pass
`enable_chatbot=false` (the default) only if you are running email alerts
alone; with Slack configured in `envs/prod` and the role absent, step 5 plans
clean and its **apply** fails on `iam:PassRole`/`AccessDenied`.

Confirm the role name matches what `envs/prod` constructs — the
`chatbot_role_arn` output should read
`arn:aws:iam::<account-id>:role/cloud-hub-backup-chatbot`.

## 3. Configure GitHub

- Add repository **variables** `AWS_PLAN_ROLE_ARN` and `AWS_APPLY_ROLE_ARN`
  with the ARNs from step 2. These are not secrets.
- Create a repository **environment** named `prod` with required reviewers.
  The apply role's trust policy only accepts tokens issued to this
  environment, so the reviewer gate is what protects `apply`.

## 4. Authorize AWS Chatbot for Slack, if using Slack

Chatbot's Slack workspace authorization is an OAuth flow that cannot be
expressed in OpenTofu. In the AWS console, open **Amazon Q Developer in chat
applications**, add your Slack workspace, then note the workspace ID and the
target channel ID. Put both in `terraform.tfvars`. Neither is a credential.

This step needs `enable_chatbot=true` in step 2. `envs/prod` builds the role ARN
from `account_id`, which is always set, so a missing role is **not** caught at
plan time — step 5 plans clean and the *apply* fails on
`iam:PassRole`/`AccessDenied`. (The observability module's own guard treats an
empty `chatbot_role_arn` as no channel, but no `envs/prod` configuration reaches
it; it protects other callers of the module.)

> **Run the first apply as an administrator, not through CI.** Creating a
> channel configuration makes AWS auto-create the `AWSServiceRoleForAWSChatbot`
> service-linked role, which needs `iam:CreateServiceLinkedRole` —
> deliberately absent from `ci_apply`, which holds no IAM write action. Do not
> add it. If that permission is missing when the configuration is created, the
> failure is not a clean `AccessDenied`: the channel configuration can be
> created inside AWS while remaining invisible to the console, the CLI and
> OpenTofu state, and every later apply then fails with `ConflictException` —
> including after the permissions are fixed
> (terraform-provider-aws issue #41183). That is a stuck state needing manual
> cleanup by AWS Support, not a transient error. Do not retry into it.

Skip this entirely to rely on the email subscription alone.

## 5. Apply the archive foundation

Set `archive_bucket_name` in `terraform.tfvars` to the same value passed to
bootstrap in step 2 (see the note there).

```bash
cd envs/prod
cp terraform.tfvars.example terraform.tfvars   # then edit it
tofu init
tofu plan
tofu apply
```

Confirm the SNS subscription email that AWS sends, or no alarms will reach
you.
