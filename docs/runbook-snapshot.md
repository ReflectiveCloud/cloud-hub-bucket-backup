# Runbook: taking a snapshot

A snapshot copies both source buckets into the archive under one dated
prefix. It is started by a person, because 2i2c issues temporary credentials
that no scheduled job can hold.

Budget half a day of elapsed time and about $10 of compute. Nothing here is
irreversible except the eventual Object Lock retention, which a later plan
applies only after verification.

## Before you start

1. **Get fresh credentials from 2i2c.** Ask for all three parts — access key
   id, secret access key, **and session token**. Temporary credentials are
   useless without the token, and it is the part people forget to paste. Ask
   how long the session lasts; the source infrastructure sets a 12-hour
   ceiling, but the issuer may grant less.

2. **Write them into Secrets Manager.** They never pass through OpenTofu, so
   this is out-of-band and deliberate:

   ```bash
   aws secretsmanager put-secret-value \
     --secret-id cloud-hub-backup/source-credentials \
     --region us-west-2 \
     --secret-string '{"aws_access_key_id":"...","aws_secret_access_key":"...","aws_session_token":"..."}'
   ```

3. **Choose the snapshot month** in `YYYY-MM` form, for example `2026-08`.
   **Write it down.** If this run fails and you resume, you must use the same
   value — see Resuming below.

## Running it

Start a runner from the launch template:

```bash
aws ec2 run-instances \
  --launch-template "LaunchTemplateId=$(cd envs/prod && tofu output -raw runner_launch_template_id)" \
  --region us-west-2
```

**Wait for the instance to register with Systems Manager** before you send it
anything — a brand-new instance ID is not yet a valid SSM target, and a
command sent before registration does not run at all; it sits unreachable
until SSM eventually marks it undeliverable, which wastes real clock time
without telling you why. Poll until this returns `Online`:

```bash
aws ssm describe-instance-information \
  --filters "Key=InstanceIds,Values=<instance-id>" \
  --region us-west-2 \
  --query 'InstanceInformationList[0].PingStatus' --output text
```

Once it's `Online`, send the copy — you do **not** need to separately wait for
rclone and boto3 to finish installing. The command document's first step
blocks on `cloud-init status --wait` and only proceeds once the instance's
boot script has reached a final state, so a command sent the moment the
instance registers just waits in place until setup completes. If setup
*failed*, that same first step fails loudly with:

```
REFUSING TO RUN: cloud-init did not finish provisioning this instance
successfully -- rclone and/or boto3 may not be installed yet. Check
cloud-init status and retry once it reports done.
```

That message means something broke during boot (check `/var/log/cloud-init-output.log`
on the instance via SSM Session Manager) — it does not mean you sent the
command too early. Sending early relative to SSM registration (the poll
above) and sending early relative to boot completion (handled by the
document itself) are two different failure modes; only the first one is
yours to avoid.

Send the copy for each source bucket. Run them one at a time unless you have
deliberately sized the instance for both — this repo backs up
`reflective-persistent-prod` and `reflective-persistent-prod-large`:

```bash
aws ssm send-command \
  --document-name "$(cd envs/prod && tofu output -raw runner_ssm_document_name)" \
  --instance-ids "<instance-id>" \
  --region us-west-2 \
  --parameters 'SnapshotMonth=2026-08,SourceBucket=reflective-persistent-prod'
```

```bash
aws ssm send-command \
  --document-name "$(cd envs/prod && tofu output -raw runner_ssm_document_name)" \
  --instance-ids "<instance-id>" \
  --region us-west-2 \
  --parameters 'SnapshotMonth=2026-08,SourceBucket=reflective-persistent-prod-large'
```

Watch progress. rclone logs statistics every minute:

```bash
aws ssm get-command-invocation \
  --command-id "<command-id>" \
  --instance-id "<instance-id>" \
  --region us-west-2 \
  --query StandardOutputContent --output text
```

## Resuming after a failure

The most likely failure is credential expiry partway through. To resume:

1. Get fresh credentials and repeat the `put-secret-value` above.
2. Re-send the command **with the same `SnapshotMonth`**.

`rclone copy --size-only` lists the destination and skips objects already
there, so a resumed run continues rather than restarting.

> **Never resume into a different month.** Objects already written incur Deep
> Archive's 180-day minimum charge whether you keep them or not. A new prefix
> orphans everything copied so far and bills roughly six months of storage for
> data you will not use. Whatever `SnapshotMonth` you wrote down in step 3 is
> the one you use for every resend, no matter how many days this takes or how
> many times credentials expire in between.

## When it finishes

Terminate the runner — it costs about $0.86/hour and has nothing left to do:

```bash
aws ec2 terminate-instances --instance-ids "<instance-id>" --region us-west-2
```

Verification, Object Lock retention, and cleanup of the previous snapshot are
**not** part of this runbook. Until the plan that adds them lands, the objects
you just wrote are unverified and unlocked. Do not delete a previous snapshot
by hand on the strength of this run alone.
