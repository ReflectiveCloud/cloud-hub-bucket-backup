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

Creates the GitHub OIDC provider and the two CI roles.

```bash
cd bootstrap
tofu init
tofu apply -var 'github_repository=ReflectiveCloud/cloud-hub-bucket-backup' -var 'account_id=<your-12-digit-account-id>'
```

Record the two role ARNs from the output.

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

Skip this entirely to rely on the email subscription alone.

## 5. Apply the archive foundation

```bash
cd envs/prod
cp terraform.tfvars.example terraform.tfvars   # then edit it
tofu init
tofu plan
tofu apply
```

Confirm the SNS subscription email that AWS sends, or no alarms will reach
you.
