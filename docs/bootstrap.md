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

Creates **every IAM object this project has** — seven resources in total —
because `ci_apply` holds no IAM write action at all — a role or instance
profile declared in a CI-applied module fails at apply time with
`AccessDenied` on `iam:CreateRole`. Specifically:

| Resource | Purpose |
| --- | --- |
| `cloud-hub-backup-ci-plan` | Read-only role for pull-request builds |
| `cloud-hub-backup-ci-apply` | Apply role, assumable only from the `prod` environment |
| `cloud-hub-backup-chatbot` | AWS Chatbot service role — only with `enable_chatbot=true` |
| `cloud-hub-backup-runner` | EC2 instance role for the copy runner |
| `cloud-hub-backup-runner` (instance profile) | Wraps the runner role; the launch template references it by ARN |
| `cloud-hub-backup-cleanup` | The only principal the archive bucket policy permits to delete a version |
| `cloud-hub-backup-flow-logs` | Assumed by VPC Flow Logs to write the runner VPC's records |

> ### This root reads the GitHub OIDC provider; it does not create one
>
> `main.tf` declares `data.aws_iam_openid_connect_provider.github`, not a
> resource. AWS permits exactly one OIDC provider per URL per account, and the
> account this project deploys into is expected to already have one for
> `token.actions.githubusercontent.com` — created once, outside this project,
> the same way every account that uses GitHub Actions with AWS typically has
> exactly one, shared by every repository that federates into it.
>
> **If the account has no such provider, this step fails at `tofu plan`
> already** — a data source is read at plan time, not deferred to apply — with
> something like:
>
> ```
> Error: reading IAM OIDC Provider (arn:aws:iam::<account-id>:oidc-provider/token.actions.githubusercontent.com): NoSuchEntity
> ```
>
> Creating the provider is a separate, account-level action — it is not
> something this module does, on purpose (see the comment above the data
> source in `main.tf` for the full reasoning: a second Terraform state
> managing the same singleton object fights the first, and this root must
> never be able to `tofu destroy` a resource every other GitHub OIDC
> integration in the account depends on). Create it once, by hand or in
> whichever project already owns account-wide OIDC setup, with `client_id_list
> = ["sts.amazonaws.com"]`, before running this step.
>
> ### Re-apply bootstrap before `envs/prod`, every time an operational role is added
>
> The last four rows above did not exist when this project's first
> `envs/prod` apply ran. They arrived with the copy runner, and more will
> arrive with the verification and cleanup pipeline.
>
> **`envs/prod` constructs these ARNs from `account_id` rather than reading
> them**, deliberately — the two roots do not share state, and an IAM ARN in a
> policy or a launch template does not require the principal to exist at plan
> time. The cost of that choice is that a missing role is invisible until
> apply. `envs/prod` plans perfectly clean against a bootstrap that predates
> the role, then fails partway through the apply, after other resources have
> already been created.
>
> **What the failure looks like**, so it is recognisable rather than
> mysterious:
>
> - Missing instance profile → the launch template fails with
>   `InvalidParameterValue` / `Invalid IAM Instance Profile ARN`, naming
>   `arn:aws:iam::<account>:instance-profile/cloud-hub-backup-runner`.
> - Missing `cloud-hub-backup-flow-logs` → `aws_flow_log.runner` fails with an
>   invalid `DeliverLogsPermissionArn`, or the flow log is created and its
>   `DeliverLogsStatus` silently reads `FAILED` — a *successful* apply that
>   produces no audit trail.
> - Missing `cloud-hub-backup-cleanup` → the archive bucket policy still
>   applies (S3 accepts an ARN for a principal that does not exist yet), so
>   nothing fails here at all; the gap only shows up later, when the only
>   principal permitted to delete a version cannot be assumed.
>
> None of these is caught by `tofu plan`, `tofu validate` or any test in this
> repository. The rule that prevents them is procedural: **after pulling a
> change that touches `bootstrap/operational-roles.tf`, re-apply `bootstrap`
> as an administrator before running step 5.** Re-applying when nothing has
> changed is a no-op, so doing it every time is cheap and doing it never is
> what breaks.

> **`archive_bucket_name` must be identical in three places: here, in
> `envs/prod/terraform.tfvars` (step 5), and in the `ARCHIVE_BUCKET_NAME`
> repository variable (step 3).** CI's entire S3 permission scoping is derived
> from **bootstrap's** copy: the apply role's allowlist and its
> archive-immutability Deny are both built from this value. The two roots
> declare the variable separately with matching defaults, and nothing checks
> that they still agree. Set it explicitly in both places, so that changing it
> in one is visibly incomplete. S3 bucket names are globally unique, so if
> `reflective-cloud-hub-archive` is taken you *will* have to change it — and a
> mismatch scopes CI to a bucket that does not exist while leaving the real one
> both unprotected and unwritable by CI. The `ARCHIVE_BUCKET_NAME` variable is
> the copy that is easiest to forget, because `terraform.tfvars` is gitignored
> and CI never reads it.

```bash
cd bootstrap
tofu init
tofu apply \
  -var 'github_repository=ReflectiveCloud/cloud-hub-bucket-backup' \
  -var 'account_id=<your-12-digit-account-id>' \
  -var 'archive_bucket_name=reflective-cloud-hub-archive' \
  -var 'enable_chatbot=true'
```

Record the two CI role ARNs from the output — `ci_plan_role_arn` and
`ci_apply_role_arn` are the two step 3 asks for. The other outputs
(`runner_role_arn`, `runner_instance_profile_arn`, `cleanup_role_arn`,
`flow_log_role_arn`) are there so you can confirm each ARN matches what
`envs/prod/main.tf` constructs; nothing consumes them across roots.

> **`bootstrap/` has no `backend.tf`, so its state is a local file on whichever
> machine you just ran this on.** That file — `bootstrap/terraform.tfstate` —
> is unversioned, unlocked, and gitignored, and it is the only record of every
> IAM object bootstrap owns — six roles and one instance profile today, per
> the table above, with two more roles pending in
> `main.tf`'s TODO block (`cloud-hub-backup-batch-operations` and
> `cloud-hub-backup-step-functions`, both waiting on a caller). `envs/prod`
> uses the shared S3 backend; this root deliberately does not, because it is
> what creates the credentials that reach that backend.
>
> **Back the file up, or know the recovery path.** Lose it and re-running
> `tofu apply` here does not re-converge — it fails with `EntityAlreadyExists`
> on the first resource, because the objects exist in AWS and nothing in state
> says so. Two ways back:
>
> 1. **Import** (preferred; changes nothing in AWS):
>
> ```bash
> cd bootstrap
> tofu import aws_iam_role.ci_plan  cloud-hub-backup-ci-plan
> tofu import aws_iam_role.ci_apply cloud-hub-backup-ci-apply
> tofu import 'aws_iam_role.chatbot[0]' cloud-hub-backup-chatbot
> tofu import aws_iam_role_policy.ci_plan_state          cloud-hub-backup-ci-plan:state-lock
> tofu import aws_iam_role_policy.ci_plan_deny_dataplane cloud-hub-backup-ci-plan:deny-dataplane-reads
> tofu import aws_iam_role_policy.ci_apply_permissions   cloud-hub-backup-ci-apply:infrastructure
> tofu import aws_iam_role_policy_attachment.ci_plan_readonly \
>   cloud-hub-backup-ci-plan/arn:aws:iam::aws:policy/ReadOnlyAccess
> tofu import 'aws_iam_role_policy_attachment.chatbot_readonly[0]' \
>   cloud-hub-backup-chatbot/arn:aws:iam::aws:policy/CloudWatchReadOnlyAccess
> tofu import aws_iam_role.runner   cloud-hub-backup-runner
> tofu import aws_iam_role.cleanup  cloud-hub-backup-cleanup
> tofu import aws_iam_role.flow_logs cloud-hub-backup-flow-logs
> tofu import aws_iam_role_policy.runner    cloud-hub-backup-runner:snapshot-copy
> tofu import aws_iam_role_policy.cleanup   cloud-hub-backup-cleanup:delete-expired-snapshots
> tofu import aws_iam_role_policy.flow_logs cloud-hub-backup-flow-logs:deliver-flow-logs
> tofu import aws_iam_role_policy_attachment.runner_ssm \
>   cloud-hub-backup-runner/arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore
> tofu import aws_iam_instance_profile.runner cloud-hub-backup-runner
> ```
>
> Pass the same `-var` flags as the apply above, and drop the two
> `chatbot` lines if you applied with `enable_chatbot=false`. Then `tofu plan`
> should report no changes.
>
> Keep this list in step with `bootstrap/operational-roles.tf`: it is written
> out by hand, and a role added there but not here turns a recovery into an
> `EntityAlreadyExists` on exactly the resource nobody remembered.
>
> 2. **Delete and re-create.** Delete each role (and its policies and
> attachments) in the AWS console or CLI, then re-run `tofu apply` to recreate
> them. The GitHub OIDC provider needs no attention here either way: this root
> only reads it via a data source, so it is never part of what this state
> loses track of, and a lost state file can no longer produce
> `EntityAlreadyExists` on the provider the way it used to when this root
> managed it — only on whichever of the roles above you did not delete first.
> Every in-flight CI run loses its ability to assume a role until the
> re-apply finishes.
>
> Moving this root onto the S3 backend would remove the problem, but it is a
> design decision (it makes bootstrap depend on the bucket whose access it
> grants), not a fix — raise it with the repository owner rather than adding a
> `backend.tf` here.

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

### Repository variables

Both workflows read every input from repository **variables** (Settings →
Secrets and variables → Actions → Variables). None of these is a secret.

Set all of them in one sitting. A missing variable does not fail closed: it
expands to the empty string. For `ARCHIVE_BUCKET_NAME` specifically, an empty
`TF_VAR_archive_bucket_name` **overrides** the variable's default rather than
falling back to it — it does not "silently fall back," it silently targets a
bucket named `""`, which would have rendered a REPLACE of the Object Lock
archive bucket. `envs/prod/variables.tf` and `bootstrap/variables.tf` both now
carry a `validation` block that rejects an empty (or otherwise invalid)
`archive_bucket_name`, so a missing `ARCHIVE_BUCKET_NAME` fails the plan
loudly instead. Missing any of these makes the first CI run red.

| Variable | Value | Used by |
| --- | --- | --- |
| `AWS_PLAN_ROLE_ARN` | `ci_plan_role_arn` from step 2 | `ci.yml` (plan) |
| `AWS_APPLY_ROLE_ARN` | `ci_apply_role_arn` from step 2 | `apply.yml` |
| `AWS_ACCOUNT_ID` | the 12-digit backup account ID | both |
| `ARCHIVE_BUCKET_NAME` | the **same** value passed to bootstrap in step 2 | both |
| `SLACK_WORKSPACE_ID` | from step 4 | both |
| `SLACK_CHANNEL_ID` | from step 4 | both |
| `ALERT_EMAIL` | optional; leave unset when Slack is the only channel | both |

`ARCHIVE_BUCKET_NAME` is the third place this one value is written down —
bootstrap's `-var` in step 2, `envs/prod/terraform.tfvars` in step 5, and this
variable — and nothing checks that the three agree. `terraform.tfvars` is
gitignored, so CI never sees step 5's copy; if this variable is unset, GitHub
expands it to an empty string, which **overrides** `envs/prod/variables.tf`'s
default rather than falling back to it — CI does not quietly plan against the
default bucket. An operator who had to pick a different globally-unique name
and set it only in `terraform.tfvars`, or who simply forgets to set this
repository variable, therefore risks CI planning against `""` **against the
same state** an administrator applied a real bucket name to — a plan that
reads as a *replace* of an Object Lock bucket. The `validation` block on
`archive_bucket_name` in both `bootstrap/variables.tf` and
`envs/prod/variables.tf` now rejects an empty or malformed value outright, so
this fails the plan with a clear error instead of rendering that replace. Set
this variable from the same value every time.

Leave `ALERT_EMAIL` unset rather than blank-but-present if you are not using
email; the observability module's precondition treats an empty string as "no
email channel" and requires Slack to be fully configured instead.

### The `prod` environment

Create a repository **environment** named `prod` and configure both of these:

- **Required reviewers.** The apply role's trust policy only accepts tokens
  issued to this environment, so this reviewer gate is what protects `apply`.
- **Deployment branches and tags → Selected branches → `main`.** This is not
  optional hardening. The design gates apply on `main` *plus* environment
  approval, but `.github/workflows/apply.yml` is a bare `workflow_dispatch`
  with no ref restriction — nothing in the repository stops someone
  dispatching it against an arbitrary branch. The environment's branch rule is
  where that half of the gate actually lives: GitHub refuses to run a job in
  the environment when the run's ref is not on the list, so the OIDC token is
  never issued. Configure it here and the trigger needs no change; skip it and
  a single approval is all that separates any pushed branch from a production
  apply.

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
bootstrap in step 2 and set as `ARCHIVE_BUCKET_NAME` in step 3 (see the notes
there).

**Step 2 must be applied — or re-applied — first.** `envs/prod` references
four objects bootstrap owns (the runner instance profile, and the runner,
cleanup and flow-log roles) by an ARN it *constructs* from `account_id`, so a
bootstrap that is missing any of them still lets this root plan cleanly and
then fails mid-apply. See the re-apply box in step 2 for what each failure
looks like.

> ### This apply is irreversible. Read this before running it.
>
> Step 4's warning is about a *recoverable* Chatbot problem. This one is not
> recoverable by anyone, including AWS Support and the account root user.
>
> - **Object Lock is switched on permanently.** `aws_s3_bucket.archive` sets
>   `object_lock_enabled = true`. S3 offers no API to turn it off again. The
>   bucket is in this mode for the rest of its life.
> - **Versioning is switched on permanently.** Object Lock requires it, so S3
>   refuses to suspend it afterwards.
> - **What that costs later:** once the pipeline starts applying
>   **COMPLIANCE**-mode retention to objects, those object versions cannot be
>   deleted or shortened by any principal until their retain-until date — 180
>   days per the design, capped at 200 by the bucket policy. The bucket cannot
>   be emptied or deleted while they exist. A mistake in the retention value
>   is not a rollback, it is a wait.
> - **What is still cheap:** at the end of *this* apply the bucket is empty,
>   so tearing it down now costs nothing. That stops being true the first time
>   the pipeline writes and locks an object.
>
> Read `tofu plan` before `tofu apply`, and check `archive_bucket_name` in the
> plan output is the name you intend. It is the one value here you cannot fix
> by editing and re-applying.

> **Run this first apply as an administrator, not through CI — and this is not
> only the Chatbot precaution from step 4.** The archive bucket is
> **admin-created by design**: `ci_apply`'s `DenyArchiveImmutabilityWeakening`
> statement denies `s3:PutBucketObjectLockConfiguration` on the archive bucket
> ARN, and creating a bucket with Object Lock enabled authorises against that
> action as well as `s3:CreateBucket`. CI therefore **cannot create this
> bucket, ever**, and that is deliberate — the same Deny is the only thing
> preventing a bucket default retention, which the design forbids.
>
> CI can *manage* the bucket perfectly well once it exists: every later plan
> and apply only reads it, and reads are untouched by the Deny.
>
> Anything that needs a fresh `CreateBucket` needs an administrator again:
> renaming `archive_bucket_name`, rebuilding after a destroy, or standing up a
> second environment. Run one of those through `apply.yml` and the job fails
> partway with `AccessDenied` on `CreateBucket`, after the log bucket has
> already been created. The fix is to apply that change as an administrator —
> **not** to remove the action from the Deny in `bootstrap/main.tf`.

```bash
cd envs/prod
cp terraform.tfvars.example terraform.tfvars   # then edit it
tofu init
tofu plan
tofu apply
```

Confirm the SNS subscription email that AWS sends, or no alarms will reach
you.

## 6. Take a snapshot

Bootstrap is finished; nothing above copies any data. Taking a snapshot is a
separate, human-driven procedure — 2i2c issues temporary credentials that no
scheduled job can hold — and it is written up in
**[docs/runbook-snapshot.md](runbook-snapshot.md)**.

Read its opening before you start it: the first object that lands commits
roughly $300 of Deep Archive minimum-duration charge that deleting does not
refund, and launching the runner needs the same administrator identity you
used here, not CI credentials.
