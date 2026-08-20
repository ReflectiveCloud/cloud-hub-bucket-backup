# Runbook: taking a snapshot

A snapshot copies both source buckets into the archive under one dated
prefix. It is started by a person, because 2i2c issues temporary credentials
that no scheduled job can hold.

> ## What this run commits you to, before you run anything
>
> **The first object that lands starts a 180-day charge that nothing cancels.**
> Deep Archive bills a 180-day minimum storage duration *per object*: deleting
> an object sooner does not refund the remainder, it bills it immediately. At
> us-west-2 list price (~$0.00099 per GB-month), 51 TB is about **$52 a month
> — so roughly $300 committed the moment the copy starts writing**, whether
> the run finishes, whether the data turns out to be correct, and whether you
> delete it ten minutes later. Deep Archive also bills a per-object metadata
> overhead, so a very large object count pushes this figure up rather than
> down.
>
> That is the decision, and it is made *before* you send the first command,
> not at the end. Be sure of the source buckets and the snapshot month first.
>
> The rest is cheap or reversible: about **$10 of compute** for a ~12-hour run
> on a runner you terminate afterwards, and **no Object Lock retention is
> applied by this runbook** — a later plan does that, and only after
> verification. Until then the objects are deletable (by the cleanup role) and
> the only thing you cannot undo is the money.

## Before you start

**Use an administrator identity. CI credentials cannot run this runbook.**
Every AWS command below is outside `ci_apply`'s permissions, on purpose.
`ec2:RunInstances` is deliberately absent — `bootstrap/main.tf` says why:
granting it would complete the create-a-role / pass-it / run-something-with-it
triad that this project's IAM design exists to break. `ssm:SendCommand` and
`ec2:TerminateInstances` are absent for the same reason, and
`secretsmanager:PutSecretValue` because a third party's credentials must never
be something CI can write. CI *builds and manages* the launch template and the
SSM document; **using** them is an administrator action. If something here
returns `AccessDenied`, check which identity you are holding before you change
any policy.

1. **Mint fresh source credentials**, from a terminal on the 2i2c **`prod`**
   hub. Not staging and not workshop: `max_session_duration` is 43200 seconds
   only on `prod` (`terraform/aws/projects/reflective.tfvars` in the
   `infrastructure` repo). The other hubs fall back to AWS's 3600-second
   default, which strands a multi-hour copy an hour in.

   The pod already carries an IRSA identity, so you assume the role directly
   rather than asking anyone to issue keys. Check the identity first:

   ```bash
   echo "$AWS_ROLE_ARN"
   ```

   That should end in `:role/reflective-prod`. If it names a different hub,
   stop — you will get one hour, not twelve.

   ```bash
   aws sts assume-role-with-web-identity --role-arn "$AWS_ROLE_ARN" --role-session-name "snapshot-$(date +%Y%m%d)" --web-identity-token "$(cat "$AWS_WEB_IDENTITY_TOKEN_FILE")" --duration-seconds 43200 --query 'Credentials.{aws_access_key_id:AccessKeyId,aws_secret_access_key:SecretAccessKey,aws_session_token:SessionToken,expires:Expiration}' --output json
   ```

   This prints exactly the keys step 2 needs, in the shape it needs them, so
   nothing is reassembled by hand — which is where a forgotten session token
   usually comes from. Read `expires` before you go on: if it is an hour out
   rather than twelve, you are on the wrong hub. The copy driver ignores that
   field, so it is harmless to leave in, and it means the stored secret
   records its own expiry.

   > **Do not use `aws sts assume-role` here.** From inside a session that is
   > already assumed, that is *role chaining*, which AWS caps at **one hour**
   > no matter what `max_session_duration` says. You get perfectly valid
   > credentials that expire eleven hours early, mid-copy, with nothing in the
   > error explaining why. `assume-role-with-web-identity` is a fresh
   > assumption from a federated identity, so the 12-hour ceiling applies.
   > `aws sts get-session-token` is also wrong — that is for IAM users holding
   > long-term keys, which IRSA does not give you.

2. **Write them into Secrets Manager.** They never pass through OpenTofu, so
   this is out-of-band and deliberate.

   **Do not pass them as `--secret-string '{...}'`.** A command's arguments
   are world-readable in `ps` for as long as it runs, and the whole line is
   appended to your shell history file, where a third party's live session
   token then sits in plaintext long after it expires. Go through a
   short-lived file instead:

   ```bash
   umask 077                     # so the file is created 0600, not 0644
   CREDS_FILE="$(mktemp)"
   ```

   Now open `$CREDS_FILE` in an editor and paste this shape into it, filling
   in the three values 2i2c gave you:

   ```json
   {"aws_access_key_id":"...","aws_secret_access_key":"...","aws_session_token":"..."}
   ```

   ```bash
   "${EDITOR:-vi}" "$CREDS_FILE"
   ```

   Use an editor rather than `echo` or a heredoc: anything you type at the
   prompt is recorded in history, and a heredoc body is recorded along with
   the command that opened it. Then hand the CLI the *path*, which is all
   that reaches argv, and delete the file:

   ```bash
   aws secretsmanager put-secret-value \
     --secret-id cloud-hub-backup/source-credentials \
     --region us-west-2 \
     --secret-string "file://$CREDS_FILE"

   rm -f "$CREDS_FILE"
   ```

   Do the `rm` now, not after the copy. The runner fetches the value from
   Secrets Manager, never from this file.

3. **Choose the snapshot month** in `YYYY-MM` form, for example `2026-08`.
   **Write it down.** If this run fails and you resume, you must use the same
   value — see Resuming below.

## Running it

Start a runner from the launch template:

```bash
aws ec2 run-instances \
  --launch-template "LaunchTemplateId=$(cd envs/prod && tofu output -raw runner_launch_template_id)" \
  --instance-initiated-shutdown-behavior terminate \
  --region us-west-2
```

(`--instance-initiated-shutdown-behavior terminate` is what makes the deadman
timer under "Don't leave the runner running" below actually terminate rather
than merely stop. Set it here; it cannot be changed by the timer later.)

> ### If this fails with "not supported in your requested Availability Zone"
>
> `modules/copy-runner/network.tf` sets no `availability_zone` on
> `aws_subnet.runner`, so AWS chose one when the subnet was first created —
> and `c7gn.4xlarge` is not offered in every us-west-2 AZ. When the two do not
> line up, `run-instances` fails immediately with `Unsupported: Your requested
> instance type (c7gn.4xlarge) is not supported in your requested Availability
> Zone`.
>
> **This is not a runbook step to retry.** A subnet's AZ is immutable, so the
> real fix is infrastructure work: set `availability_zone` on
> `aws_subnet.runner` to one that does offer the type and re-apply, which
> **replaces the subnet** and everything anchored to it (the route-table
> association, the VPC endpoint association's effect on it, the flow log).
> Raise it as a change, do not improvise it mid-run. To see which AZ you have
> and which ones would work:
>
> ```bash
> aws ec2 describe-instance-type-offerings \
>   --location-type availability-zone \
>   --filters Name=instance-type,Values=c7gn.4xlarge \
>   --region us-west-2 \
>   --query 'InstanceTypeOfferings[].Location' --output text
>
> aws ec2 describe-subnets --region us-west-2 \
>   --filters Name=tag:Name,Values=cloud-hub-backup-runner \
>   --query 'Subnets[0].AvailabilityZone' --output text
> ```
>
> **Stopgap for a single run**, if you need to copy today: override the type
> at launch with `--instance-type <type>` — RunInstances parameters win over
> the launch template. It **must stay Graviton/arm64**: the AMI is the arm64
> AL2023 alias and `user_data` installs the `linux-arm64` rclone build, so an
> x86 type boots and then fails on `Exec format error`. Expect a longer run at
> lower network throughput, and note that a longer run is more likely to
> outlast the 12-hour credential window — which is survivable, because the
> copy resumes (see below).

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
rclone to finish installing. The command document's first step
blocks on `cloud-init status --wait` and only proceeds once the instance's
boot script has reached a final state, so a command sent the moment the
instance registers just waits in place until setup completes. If setup
*failed*, that same first step fails loudly with:

```
REFUSING TO RUN: cloud-init has not finished provisioning this instance
successfully, so rclone may be missing. Run `cloud-init status --long`: if it
says running, wait and re-send. If it says error, this instance is broken --
read /var/log/cloud-init-output.log, terminate it, and launch a fresh one
rather than retrying.
```

**Read `cloud-init status --long` before you do anything else, because the two
outcomes need opposite responses.** `status: running` means boot is still in
progress and re-sending will work. `status: error` means boot *failed* — the
instance will never become ready, and re-sending just reproduces the same
refusal. Read `/var/log/cloud-init-output.log`, terminate the instance, fix
whatever it shows, and launch a fresh one.

Either way this is not you sending too early. Sending early relative to SSM
registration (the poll above) and sending early relative to boot completion
(handled by the document itself) are different things, and only the first is
yours to avoid.

If you have no Session Manager plugin installed, you can read the log without
one:

```bash
aws ssm send-command --document-name AWS-RunShellScript --instance-ids "<instance-id>" --region us-west-2 --parameters 'commands=["cloud-init status --long","tail -n 60 /var/log/cloud-init-output.log"]' --query 'Command.CommandId' --output text
```

then pass that command id to `aws ssm get-command-invocation` as above.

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

## Watching it run

rclone logs statistics every minute, but **`aws ssm get-command-invocation`
will not show them to you.** Three documented reasons:

- `StandardOutputContent` is *empty* until the invocation reaches a terminal
  state. AWS's API reference is explicit: "If the command hasn't finished
  running, if `ExecutionStatus` is neither Succeeded nor Failed, then this
  string is empty." For a 12-hour copy that means it returns nothing for
  12 hours, and then everything at once.
- When it does return, it is capped at the **first 24,000 characters** of
  stdout, and `StandardErrorContent` at the first **8,000** of stderr.
- rclone logs to **stderr** by default, so the `--stats 1m` blocks land in the
  8,000-character field — roughly the first half-hour of a twelve-hour run.

There is no durable copy elsewhere, and adding one is not a runbook change.
`aws_ssm_document` has no output-configuration attribute at all — S3 and
CloudWatch destinations are `send-command` parameters, not document
properties — and each needs a permission the runner does not have.
`AmazonSSMManagedInstanceCore`, the only managed policy on
`cloud-hub-backup-runner`, grants **no `logs:` action whatsoever**, so
`--cloud-watch-output-config` would be accepted and then silently deliver
nothing; `--output-s3-bucket-name` would need an `s3:PutObject` the runner
holds only under the archive's `snapshots/*` prefix, which would file run logs
into Deep Archive under the same 180-day minimum as the data. Both are IAM
changes in `bootstrap/`, deliberately out of scope for this plan.

**Watch it from the instance instead.** Open a shell with Session Manager
(this needs the `session-manager-plugin` installed locally):

```bash
aws ssm start-session --target "<instance-id>" --region us-west-2
```

SSM Agent writes each invocation's `stdout` and `stderr` to files under
`/var/lib/amazon/ssm/`. Locate this command's, then follow it:

```bash
sudo find /var/lib/amazon/ssm -path "*<command-id>*" -name stderr
sudo tail -f <the path that printed>
```

`stderr` is the one to watch — that is where rclone's per-minute statistics
go. `stdout` holds only the driver's single `copying into ...` line.

**Telling a stalled run from a slow one.** A healthy run appends a stats block
every minute. If the file stops growing for several minutes, that is a stall
rather than slowness, and it is worth checking the invocation's own status:

```bash
aws ssm list-command-invocations \
  --command-id "<command-id>" --details --region us-west-2 \
  --query 'CommandInvocations[0].[Status,StatusDetails]' --output text
```

If `find` turns up nothing at all, the copy never started. Check
`sudo tail -100 /var/log/cloud-init-output.log` for a boot failure and
`/var/log/amazon/ssm/` for the agent's own logs.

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

## Don't leave the runner running

Set this up **when you launch**, not when you finish. At about $0.86/hour a
forgotten runner costs roughly **$620 a month** — more than the 51 TB it
copied costs to store — and "terminate it when you're done" is an intention,
not a control. Nothing in this repository watches instance runtime; the
observability module alarms on the archive bucket, not on EC2.

**A deadman timer on the instance itself** is the one that survives you
closing your laptop. Arm it as soon as the copy is running:

```bash
aws ssm send-command \
  --document-name AWS-RunShellScript \
  --instance-ids "<instance-id>" \
  --region us-west-2 \
  --parameters 'commands=["shutdown -h +1440"]'
```

1440 minutes is 24 hours — twice the expected run. Because you launched with
`--instance-initiated-shutdown-behavior terminate`, that shutdown terminates
the instance rather than merely stopping it, so the bill actually ends. If you
launched without that flag it will only *stop*, which still ends the hourly
compute charge and leaves about $1.60/month of EBS.

Yes, this can kill a copy that is still running. That is the right trade: the
copy is resumable by design, so the cost of being cut off is the compute
already spent, while the cost of not being cut off is $620 a month. If a run
genuinely needs longer, re-arm it deliberately rather than disarming it:

```bash
aws ssm send-command --document-name AWS-RunShellScript \
  --instance-ids "<instance-id>" --region us-west-2 \
  --parameters 'commands=["shutdown -c; shutdown -h +1440"]'
```

**A backstop that catches the common case** — copy finished, operator moved on
— if you want belt and braces. A CloudWatch alarm that terminates the instance
after three hours of idle network, which is what a finished-and-forgotten
runner looks like:

```bash
aws cloudwatch put-metric-alarm \
  --alarm-name cloud-hub-backup-runner-idle \
  --namespace AWS/EC2 --metric-name NetworkOut --statistic Average \
  --dimensions Name=InstanceId,Value="<instance-id>" \
  --period 3600 --evaluation-periods 3 --threshold 10000000 \
  --comparison-operator LessThanThreshold --treat-missing-data notBreaching \
  --alarm-actions arn:aws:automate:us-west-2:ec2:terminate \
  --region us-west-2
```

**Create this only after you have confirmed the copy is actually moving
bytes**, not at launch. Two details are load-bearing and both are easy to get
wrong:

- `notBreaching`, not `breaching`. A *running but idle* instance still
  publishes `NetworkOut` datapoints — low ones — so the alarm fires on real
  data. The metric only goes missing once the instance is already gone, which
  is precisely when you do not want an action. Setting `breaching` instead
  would arm a timer that can fire during boot, before any datapoint exists.
- The threshold is bytes per datapoint, and EC2 publishes `NetworkOut` as a
  5-minute total. 10 MB per five minutes is deep idle; a runner uploading at
  even 1 Gbps is four orders of magnitude above it.

Delete the alarm along with the instance — it is scoped to one instance ID and
becomes dead weight the moment that ID is gone.

## Errors you should expect, and a check that lies

> **Fixed for runs after the 2026-08 snapshot.** `--multi-thread-streams 0`
> now routes every object through the single-stream path, where
> `--s3-no-head` is honoured. The rest of this section describes what the
> 2026-08 run produced and why, and stays here because the same errors
> reappear the moment anyone removes that flag. It also records the one fix
> that must never be used -- see the `--s3-no-head-object` warning below.

**Thousands of `failed to find object after copy` errors were normal before
that flag.** They look like data loss and they are not. Measured on the
2026-08 run of `reflective-persistent-prod`, 841 of 74,358 objects logged:

```
ERROR : <key>: Failed to copy: multi-thread copy: failed to find object
after copy: operation error S3: HeadObject, ... StatusCode: 403
```

Every one of those objects was in the archive afterwards at the correct
size. rclone takes a multi-thread path for files above
`--multi-thread-cutoff` (256 MiB by default) and, once the bytes are
written, re-opens the object to build its result metadata. That lookup is a
`HeadObject`, and `--s3-no-head` does not suppress it -- that flag only
covers the HEAD after a normal single-stream PUT. The runner cannot read the
archive back by design, so the lookup 403s *after* a successful write.

Expect roughly one per object over 256 MiB. On
`reflective-persistent-prod-large`, whose mean object is 1.77 GB, expect one
for nearly all 25,876.

> **Do not "fix" this by granting the runner `s3:GetObject` on the archive.**
> That dismantles the read-blind posture that the IAM policy and the module
> tests both exist to enforce. See the standing comment above `--s3-no-head`
> in `scripts/copy_driver.py`.

> **Do not "fix" it with `--s3-no-head-object` either.** That flag does gate
> this particular HEAD, but it returns an object whose metadata was never
> read, so `Size()` is `0`. rclone's verify step then compares the source
> size against `0`, fails with `corrupted on transfer: sizes differ`, and
> calls `removeFailedCopy` -- a `DeleteObject` against the archive object it
> just wrote correctly. Today that delete is refused, so the only damage is
> turning cosmetic errors into hard failures. It becomes destructive the day
> the runner role gains `s3:DeleteObject`.

### The runner must keep `s3:ListBucket` on the archive

It is needed for `--size-only` resume, but it is also load-bearing for a
second, non-obvious reason: it is the only thing preventing every run from
aborting before it moves a byte.

At startup rclone probes whether the destination path is an existing file
(`backend/s3/s3.go:1949`) with a `HeadObject` on the snapshot prefix itself.
S3 answers that probe differently depending on this one grant:

- **with `s3:ListBucket`** a missing key returns **404**, which rclone maps
  to `fs.ErrorObjectNotFound`, restores the root and continues normally
- **without it** the same probe returns **403**, which rclone cannot
  interpret, so it falls through to a listing; an empty prefix then yields
  `fs.ErrorIsFile` and the run dies with `Source doesn't exist or is a
  directory and destination is a file`

Confirmed from the runner role: a nonexistent archive key returns 404, an
existing one returns 403. So the first snapshot into any new month works only
because that grant is present. If you ever narrow it, runs will fail at
startup with a message that points at the destination path rather than at the
permission, and `--multi-thread-streams 0` will not save you -- that flag
governs per-object copies, not Fs construction.

The run can still exit 0, because rclone's retry pass re-lists the
destination and `--size-only` skips what is already there. Do not read that
exit code as proof of a clean run in either direction. Verify with the S3
API instead, below.

**`rclone check` reports false failures here. Do not use it as the gate.**
Some source keys contain an empty path segment -- a double slash, `a//b`.
There are six in `reflective-persistent-prod`. They copy correctly, but
rclone cannot address them at the destination through its directory listing,
so `rclone check --one-way --size-only` reports `file not in S3 bucket` and
exits 1 for objects that are demonstrably present. The same blind spot makes
every run re-upload those six, and under COMPLIANCE lock each duplicate
version is undeletable for 180 days.

### Interim completeness check

Full verification and retention belong to a later plan. Until that lands,
this is the check that actually works: it compares source and archive
through the S3 API, which sees every key including the ones rclone cannot.
Run it **on the runner, before you terminate it**, while the source
credentials are still valid.

Write this locally, then hand it to the runner. It reads the source with the
same 2i2c credentials the driver fetches and the archive with the instance
role, so no credential leaves the instance.

```python
# verify.py -- compare source and archive through the S3 API
import sys, subprocess, os, json
sys.path.insert(0, "/opt/cloud-hub-backup")
from copy_driver import fetch_source_credentials

SRC, MONTH = sys.argv[1], sys.argv[2]
ARCHIVE = "reflective-cloud-hub-archive"
PREFIX = f"snapshots/{MONTH}/{SRC}/"

def listing(bucket, prefix=None, env=None):
    cmd = ["aws", "s3api", "list-objects-v2", "--bucket", bucket,
           "--region", "us-west-2", "--output", "json",
           "--query", "Contents[].{K:Key,S:Size}"]
    if prefix:
        cmd += ["--prefix", prefix]
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    r.check_returncode()
    return {o["K"]: o["S"] for o in (json.loads(r.stdout) or [])}

c = fetch_source_credentials("cloud-hub-backup/source-credentials", "us-west-2")
env = dict(os.environ)
env.update({"AWS_ACCESS_KEY_ID": c["aws_access_key_id"],
            "AWS_SECRET_ACCESS_KEY": c["aws_secret_access_key"],
            "AWS_SESSION_TOKEN": c["aws_session_token"]})

src = listing(SRC, env=env)
dst = {k[len(PREFIX):]: v for k, v in listing(ARCHIVE, PREFIX).items()}

print(f"source : {len(src):,} objects  {sum(src.values()):,} bytes")
print(f"archive: {len(dst):,} objects  {sum(dst.values()):,} bytes")
missing = sorted(set(src) - set(dst))
extra = sorted(set(dst) - set(src))
bad = sorted(k for k in set(src) & set(dst) if src[k] != dst[k])
print(f"missing from archive : {len(missing)}")
print(f"unexpected in archive: {len(extra)}")
print(f"size mismatches      : {len(bad)}")
for label, items in (("MISSING", missing), ("EXTRA", extra), ("MISMATCH", bad)):
    for k in items[:20]:
        print(f"  {label}: {k}")
sys.exit(1 if (missing or extra or bad) else 0)
```

Send it, substituting the instance id, source bucket and month:

```bash
python3 - <<'WRAP' > /tmp/params.json
import json, pathlib
body = pathlib.Path("verify.py").read_text()
print(json.dumps({"commands": [
    "set -euo pipefail",
    "cat > /tmp/verify.py <<'VERIFY_PY'\n" + body + "\nVERIFY_PY",
    "python3 /tmp/verify.py <source-bucket> <snapshot-month>",
]}))
WRAP

aws ssm send-command --document-name AWS-RunShellScript \
  --instance-ids "<instance-id>" --region us-west-2 --timeout-seconds 3600 \
  --parameters file:///tmp/params.json --query Command.CommandId --output text
```

A clean result is `missing`, `unexpected` and `size mismatches` all zero,
with the two totals identical.

All three matched for the 2026-08 run of `reflective-persistent-prod`:
74,358 objects and 1,761,810,629,750 bytes on both sides, identical key sets
including the six double-slash keys. Counts and bytes alone are not enough --
compare the key sets too, or six objects landing at collapsed keys would
still add up.

## When it finishes

Terminate the runner — it costs about $0.86/hour and has nothing left to do:

```bash
aws ec2 terminate-instances --instance-ids "<instance-id>" --region us-west-2

aws cloudwatch delete-alarms --alarm-names cloud-hub-backup-runner-idle \
  --region us-west-2   # only if you created it above
```

Verification, Object Lock retention, and cleanup of the previous snapshot are
**not** part of this runbook. Until the plan that adds them lands, the objects
you just wrote are unverified and unlocked. Do not delete a previous snapshot
by hand on the strength of this run alone.
