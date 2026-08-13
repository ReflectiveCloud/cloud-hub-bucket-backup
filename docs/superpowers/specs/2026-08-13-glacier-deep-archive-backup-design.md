# Cross-Account Glacier Deep Archive Backup — Design

**Date:** 2026-08-13
**Status:** Approved for planning
**Scope:** Second-account archival backup of the Cloud Hub production buckets

> This repository is public. No credentials, account identifiers, or bucket
> policies containing account identifiers belong in tracked files. See
> [Secrets and public-repo safety](#8-secrets-and-public-repo-safety).

---

## 1. Purpose

Maintain an independent, immutable copy of two production S3 buckets in an
account controlled by Reflective, in S3 Glacier Deep Archive, so that the data
survives any event confined to the source account: accidental deletion, a
misconfigured lifecycle rule, or credential compromise.

This protects against **loss**, not downtime. Retrieval takes 12–48 hours and
full egress out of AWS is expensive. It is not a hot standby.

### Sources

| Bucket | Notes |
| --- | --- |
| `reflective-persistent-prod` | Verified to exist (probe returned `AccessDenied`, not `NoSuchBucket`) |
| `reflective-persistent-prod-large` | Verified to exist |

Approximately 51 TB combined of climate model output and user-generated data.

> **Correction to the originating plan document.** That document referred to
> `reflective-persistant-prod` (transposed `a`). A probe confirmed that name
> returns `NoSuchBucket`, and because S3 bucket names are globally unique that
> is definitive — it does not exist. The correct spelling is
> `reflective-persistent-prod`. Both source bucket names must be treated as
> configuration inputs and validated during Preflight rather than assumed.

### Cadence

**Semi-annual**, both buckets in a single run.

Semi-annual lands exactly on both the Deep Archive 180-day minimum storage
duration and the 180-day Object Lock retention chosen below, leaving roughly two
days of margin. Because runs are human-initiated (see
[Section 3](#3-the-2i2c-interface)) the trigger date will drift earlier. The
cleanup step is therefore conditional and idempotent — it defers deletion rather
than failing — so early runs are safe at the cost of holding two snapshots
longer than planned.

---

## 2. Constraints that shaped this design

Five findings from investigation overrode the originating plan document. Each is
load-bearing; changing any one of them changes the architecture.

### 2.1 S3 Batch Operations cannot perform the cross-account copy

A Batch Operations copy job must be created in the **destination** account, runs
as a **destination-account** IAM role, and that role must be granted read access
by the **source** bucket policy.

2i2c supplies read credentials in *their* account. Those credentials cannot
create a Batch Operations job there (`s3:CreateJob` is a write), and our own
role cannot read their buckets without a policy grant they will not add.
Batch Operations is therefore unavailable for the copy.

Consequence: the plan document's verification gate — "the Batch Operations
report must show zero failed objects" — describes an artifact that will not
exist. Verification must be built independently. See
[Section 7](#7-verification).

### 2.2 The credentials are temporary, so the job cannot be scheduled

The credentials 2i2c provides are temporary STS credentials (`ASIA` prefix, with
a session token). The source infrastructure repository sets
`max_session_duration : 43200` on the `prod` role, so the ceiling is **12
hours**.

An EventBridge-triggered workflow has nothing to authenticate with. The run is
therefore **human-initiated**: a person obtains fresh credentials, injects them,
and starts the workflow. EventBridge becomes a reminder, not a trigger.

Consequence: **resumability is mandatory**, not optional. If a session expires
mid-copy, fresh credentials must allow the run to continue without re-copying
completed objects.

Consequence: the single point of failure is now a person being available on a
6-month cycle. Mitigated by the reminder schedule and the zero-snapshot alarm,
not eliminated.

### 2.3 S3 Lifecycle cannot reclaim storage in an Object Lock bucket

Two documented behaviors combine badly:

- In a versioning-enabled bucket, an `Expiration` action on a current version
  **adds a delete marker**. It does not free storage; the version becomes
  noncurrent and continues to bill.
- "Amazon S3 doesn't take any action on noncurrent versions of objects that have
  the S3 Object Lock configuration applied."

A 425-day expiration rule as proposed would hide old snapshots behind delete
markers while billing for all 51 TB indefinitely.

Consequence: the lifecycle "backstop janitor" is removed. Storage is reclaimed
by explicit `DeleteObjectVersion` calls. See [Section 5](#5-snapshot-lifecycle).

### 2.4 Compliance-mode Object Lock conflicts with delete-after-verify

The plan document proposed compliance mode with retention equal to the refresh
cadence, "so the workflow can delete the previous snapshot immediately after its
replacement is verified." Under compliance mode no principal, including the root
user, can delete a version before its retention expires. If retention equals the
cadence and a run happens even slightly early, the delete fails. If verification
fails, the bad partial snapshot cannot be deleted either.

Resolved by aligning retention to the Deep Archive minimum and applying it after
verification. See [Section 4](#4-archive-bucket).

### 2.5 Object Lock is no longer create-time-only

The plan document stated Object Lock "must be enabled when the bucket is created
— it cannot be added later," and listed it as a decision that had to be settled
before the bucket existed. Since November 2023, S3 supports enabling Object Lock
on an existing versioned bucket.

This removes Object Lock from the set of create-time gates: the bucket never has
to be recreated to add it, switch governance to compliance, or lengthen
retention. Loosening remains impossible — compliance retention cannot be
shortened or removed by anyone, including the root user — so the retention cap in
[Section 4.3](#43-bucket-policy-denies) is still the only real protection against
setting it wrong.

### 2.6 A read grant is closed operationally, not merely politically

The source buckets are Terraform-managed in the `ReflectiveCloud/infrastructure`
repository. Three properties of that code close the grant path:

1. `aws_s3_bucket_policy.user_bucket_access` owns the **entire** bucket policy,
   and the code carries an explicit warning that multiple definitions "end up
   replacing each other without terraform indicating there is trouble." A
   statement added by console or CLI would be **silently erased** by the next
   apply, and the backup would begin failing with no visible cause. This is the
   most dangerous available shortcut and must not be taken.
2. AWS state lives in 2i2c's GCS bucket
   (`two-eye-two-see-org-terraform-state`), and `terraform/aws/backends/` does
   not exist — so no community can self-apply AWS changes. Community-hosted
   state is documented and real, but implemented only for GCP.
3. Any durable grant is therefore a pull request to 2i2c's infrastructure,
   reviewed and applied by them.

That path was **considered and declined** for this build. It would have restored
S3 Batch Operations, removed every third-party credential, and made the workflow
schedulable — eliminating the largest risk in
[Section 14](#14-risks). It is recorded here so the trade-off stays visible if
the recurring cost of per-run credential handoffs later outweighs the
convenience of asking nothing.

> Unrelated bug observed while reading that code, worth reporting upstream: in
> `terraform/aws`, `bucket_readonly_access` is declared in `variables.tf`,
> documented, and set by `projects/opensci.tfvars`, but `buckets.tf` never reads
> it — only `bucket_admin_access`. The GCP equivalent is wired up. On AWS the
> option silently does nothing.

---

## 3. The 2i2c interface

The complete external dependency, per run:

> Fresh temporary AWS credentials with read access to `reflective-persistent-prod`
> and `reflective-persistent-prod-large`.

Nothing else. No bucket policy change, no IAM role, no versioning change. This
is deliberately the smallest possible ask of a third party, and it is the reason
Batch Operations and S3 Replication are both unavailable.

Credentials are written to Secrets Manager out-of-band immediately before a run
and are never persisted to the repository or to OpenTofu state.

---

## 4. Archive bucket

A single dedicated bucket in the Reflective backup account, in **us-west-2** —
the source buckets' region, confirmed from the source infrastructure repository.
Same-region copies incur no data transfer charges, and this also co-locates the
archive with the rest of the backup account's storage.

| Setting | Value | Rationale |
| --- | --- | --- |
| Versioning | Enabled | Required by Object Lock |
| Object Lock | Enabled, **COMPLIANCE** | Survives compromise of the backup account itself |
| Default retention | **None** | Retention applied post-verification; see below |
| Applied retention | 180 days | Matches Deep Archive minimum billing duration |
| Encryption | SSE-S3 (AES256), bucket keys on | No key-loss failure mode; no per-request KMS cost across 51 TB |
| Object Ownership | Bucket owner enforced | ACLs disabled; we own every replica |
| Public access block | All four enabled | |
| Access logging | To a **separate** bucket | Object Lock buckets cannot receive server access logs |

### 4.1 Why 180-day retention

Deep Archive bills a 180-day minimum per object regardless of when it is
deleted. Setting Object Lock retention to exactly 180 days therefore costs
nothing that is not already committed, while guaranteeing six months of true
immutability. It also always lapses before a semi-annual refresh is due, so the
cleanup step cannot deadlock the way the original proposal would.

Worst case for a misconfiguration is 51 TB locked for 180 days, roughly $250 —
painful but survivable, rather than a decade of irreversible billing.

### 4.2 Why no bucket default retention

Object Lock requires a `Content-MD5` or `x-amz-sdk-checksum-algorithm` header on
any upload that sets a retention period. rclone's multipart checksum behavior
against an Object Lock bucket is an unvalidated risk. Uploading unlocked and
applying retention afterward avoids that entirely, and buys two further
properties:

1. A failed or partial snapshot stays **deletable**, instead of being locked for
   180 days as garbage.
2. Locking becomes a *consequence* of successful verification rather than
   something racing alongside it.

The cost is a window between upload and lock. Alarm 3 in
[Section 9](#9-observability) closes it.

### 4.3 Bucket policy denies

| Deny | Guards against |
| --- | --- |
| `s3:PutObjectRetention` where `s3:object-lock-remaining-retention-days > 200` | A typo (`3650` for `365`) irreversibly locking 51 TB for a decade |
| Requests where `aws:SecureTransport` is false | Plaintext access |
| `s3:DeleteObject*` from any principal but the cleanup role | Accidental or hostile deletion |

The retention cap is the single most important guard rail in this design,
because compliance mode has no undo and the retention value originates in code
that is publicly readable and therefore publicly forkable.

---

## 5. Snapshot lifecycle

### 5.1 Layout

```
snapshots/<YYYY-MM>/reflective-persistent-prod/<original-key>
snapshots/<YYYY-MM>/reflective-persistent-prod-large/<original-key>
snapshots/<YYYY-MM>/_manifest.json
```

A snapshot is **both buckets as of one date**, so it represents a coherent point
in time. `_manifest.json` records per-bucket object counts and total bytes,
rclone version, start and end timestamps, the copy mode used (server-side or
streaming), and verification results.

### 5.2 Retry rule

A resumed or retried run **must reuse the same snapshot prefix**. Objects
already written incur the Deep Archive 180-day minimum whether they are kept or
not, so retrying into a fresh prefix orphans them and bills roughly six months
for nothing.

### 5.3 Cleanup gate

There are no lifecycle expiration rules on snapshot prefixes. A prior snapshot
is deleted by explicit `DeleteObjectVersion` only when **all three** conditions
hold:

1. A newer snapshot exists and passed verification.
2. Every object in the prior snapshot is at least 180 days old, so the Deep
   Archive minimum is met and no early-deletion charge applies.
3. Object Lock retention on those versions has lapsed.

If any condition fails, cleanup **defers and reports**. It never fails the run
and never partially deletes. The step is idempotent and safe to re-run, which is
what makes early human-initiated runs harmless.

---

## 6. Copy lane

`rclone` on a single short-lived EC2 instance, in the archive region, in a
private subnet, reaching S3 through an **S3 Gateway VPC Endpoint**.

> The Gateway Endpoint is not optional. Routing 51 TB through a NAT Gateway
> instead would cost roughly $2,304 per run in data processing charges. With the
> endpoint it is $0. This is the highest-consequence single resource in the
> build and must be asserted by a test, not assumed.

### 6.1 Streaming, not server-side copy

rclone is configured with **two remotes**: 2i2c's credentials for reading the
source, and the instance role for writing the archive. Bytes are streamed
through the runner.

A server-side copy would be preferable — no bandwidth requirement at all — but
it is not available. A server-side `CopyObject` must be issued by a single
principal holding read on the source and write on the destination. The source
infrastructure grants bucket access **purely through bucket policies**; the role
behind 2i2c's credentials carries no attached S3 identity policy. Cross-account
writes require an identity-policy allow in the caller's account, so no bucket
policy we write on the archive side can enable it. This is settled from the
source Terraform, not inferred from a probe.

Consequence for sizing: the runner must sustain roughly **9.6 Gbps** to move
51 TB inside a 12-hour credential window. Provision network bandwidth
accordingly and treat throughput as a first-class requirement, not an emergent
property. If a run cannot sustain it, resumability
([Section 5.2](#52-retry-rule)) is what makes a multi-window run safe.

### 6.2 Flags

- `--s3-storage-class DEEP_ARCHIVE` — writes directly to Deep Archive, no
  transition step and no transition fees.
- `--size-only` — checksums cannot be computed against Deep Archive objects
  without restoring them first, so size is the comparison basis.
- `--transfers` / `--checkers` tuned to the instance's network capacity.

Objects above 5 GiB are handled by multipart copy automatically. There is no
separate large-object lane to build, which removes the second copy path the
original plan required.

---

## 7. Verification

Independent of any Batch Operations report, since none exists.

1. Enumerate the source with `ListObjectsV2`, accumulating object count and
   total bytes per bucket. At the observed object counts this is a negligible
   number of requests.
2. Enumerate the destination snapshot prefix the same way.
3. **Pass requires exact equality on both object count and total bytes, per
   source bucket.**

Sizes rather than ETags: multipart-copied objects receive different ETags than
their sources, so ETag comparison would produce false failures. The originating
plan document was correct on this point. Full-object CRC64NVME checksums are a
possible later strengthening, since they are comparable regardless of how an
object was uploaded.

Results are written into `_manifest.json`. Verification failure blocks both the
Lock and Cleanup steps, leaving the prior snapshot intact and alarming.

---

## 8. Secrets and public-repo safety

Two rules: nothing secret in the repository, and nothing secret **in OpenTofu
state**. The second is the one commonly missed — state records resource
attributes, so a secret passed through a variable lands in state even if it
never lands in a tracked file.

| Concern | Approach |
| --- | --- |
| 2i2c credentials | Secrets Manager secret created **empty** by OpenTofu with `lifecycle { ignore_changes = [secret_string] }`. Value written out-of-band with `aws secretsmanager put-secret-value` before each run. OpenTofu never receives the value, so it never enters state. |
| Slack notifications | SNS → **AWS Chatbot**. There is no webhook URL to protect. Workspace and channel IDs are not credentials. Requires one manual console OAuth step, documented in the runbook. |
| Account identifiers | Not secrets, but kept out of tracked files. Supplied via gitignored `*.tfvars`; `data.aws_caller_identity` used where possible. |
| CI credentials | GitHub Actions with OIDC and short-lived role assumption. No static keys. `plan` on pull requests via a read-only role; `apply` gated on `main` plus an environment approval. No `pull_request_target`, so fork pull requests never gain credential access. |
| Deploy identity | The current local identity is a long-lived IAM user access key. CI must not use it, and it should not be the path by which this infrastructure is applied. |

Scanning in pre-commit and CI: `gitleaks` for secret detection, `tflint`,
`trivy config` for IaC misconfiguration, `tofu fmt -check`, `tofu validate`.

---

## 9. Observability

Three alarms replace the removed lifecycle backstop:

| Alarm | Condition | Meaning |
| --- | --- | --- |
| No backup | Zero verified snapshots present | The archive is empty. Highest severity. |
| Snapshot creep | More than two snapshots present | Cleanup has been deferring; storage cost is drifting. |
| Unlocked objects | Any object in the current verified snapshot lacks Object Lock retention | The verify-then-lock window did not close. |

S3 Inventory is configured on the archive bucket including Object Lock metadata
(retain-until date, retention mode, legal hold), which is what makes the third
alarm cheap to evaluate.

An EventBridge Scheduler rule fires a **reminder** — not the workflow — roughly
30 days before each semi-annual due date, via SNS to Slack.

---

## 10. Orchestration

A Step Functions state machine, started manually through a thin CLI wrapper.

| State | Action | On failure |
| --- | --- | --- |
| Preflight | Validate credentials, confirm both source buckets are readable, assert S3 traffic egresses via the Gateway Endpoint and not a NAT Gateway, confirm the target prefix is absent or resumable, record source object count and bytes | Abort before any write |
| Copy | SSM against the EC2 runner, polled to completion | Alarm; snapshot left resumable |
| Verify | Count and byte comparison per bucket | Alarm; no lock, no cleanup |
| Lock | S3 Batch Operations `PutObjectRetention`, 180-day compliance | Alarm; objects remain unlocked and alarm 3 fires |
| Cleanup | Conditional `DeleteObjectVersion` on the prior snapshot | Defers; never fails the run |
| Notify | SNS → Chatbot → Slack | — |

The Lock step is the one legitimate use of Batch Operations here: it operates
entirely in-account on our own bucket, so none of the cross-account obstacles in
[Section 2.1](#21-s3-batch-operations-cannot-perform-the-cross-account-copy)
apply, and it produces a completion report.

Any failure leaves the prior snapshot untouched. There is no path in which a
failed refresh removes the only good copy.

---

## 11. Repository layout

```
modules/archive-bucket/    bucket, Object Lock, policies, logging
modules/copy-runner/       VPC endpoint, launch template, SSM document, IAM
modules/orchestration/     Step Functions, reminder schedule, SNS/Chatbot
modules/observability/     alarms, S3 Inventory
envs/prod/                 providers, backend, wiring
scripts/                   run-snapshot, verify, inject-creds
docs/                      runbook, restore drill, 2i2c request template
```

**Backend:** the existing `reflective-opentofu-state` bucket (us-west-2), key
`cloud-hub-bucket-backup/prod.tfstate`, with `use_lockfile = true`. OpenTofu
1.11 supports S3-native state locking through conditional writes, so no DynamoDB
lock table is required — and none currently exists in either region.

> That state bucket currently has versioning **disabled**, so a corrupted or
> truncated state write is unrecoverable. Tracked separately; it is a
> precondition worth fixing before first apply, not part of this build.

---

## 12. Cost

Semi-annual cadence, both buckets, published US-region pricing.

| Item | Basis | Estimate |
| --- | --- | --- |
| Archive storage | ~51 TB × $0.00099/GB-month | ~$50/mo · **$600/yr** |
| Copy requests | ~26k Deep Archive PUTs + multipart parts, twice yearly | ~$3/yr |
| Runner compute | One high-bandwidth instance sustaining ~9.6 Gbps for up to 12 h, twice yearly | ~$20–50/yr |
| Snapshot overlap | Two snapshots coexisting during verification and deferred cleanup | ~$25/yr |
| **Steady state** | | **≈$680/yr** |

Retrieval, for context and unchanged from the original analysis: bulk (48 h)
~$107 plus temporary copy storage; standard (12 h) ~$854. Full egress out of AWS
is roughly $3,700 and is not part of any routine procedure.

> The originating plan document's cost table used 42,670 GB and 25,842 objects
> while its summary stated ~51 TB across both buckets; those figures do not
> agree. The table appears to describe one bucket. All figures above are to be
> re-derived from measured object data during Preflight of the first run.

---

## 13. Open items

Four of the five original unknowns were settled by reading the source
infrastructure repository, which is stronger evidence than a one-off API probe.

| Item | Resolution | Evidence |
| --- | --- | --- |
| Source bucket region | **us-west-2** | `terraform/aws/projects/reflective.tfvars` |
| Source encryption | **SSE-S3**; no `kms:Decrypt` grant needed, as no `server_side_encryption_configuration` resource exists | `terraform/aws/buckets.tf` |
| Credential session lifetime | **12 hours** (`max_session_duration : 43200` on the `prod` role) | `terraform/aws/projects/reflective.tfvars` |
| Can 2i2c creds write to the archive? | **No.** Bucket access is granted purely by bucket policy; the role holds no S3 identity policy, so cross-account writes cannot be authorized. Streaming is confirmed as the only copy mode. | `terraform/aws/irsa.tf` |

One item remains, and it is a measurement rather than a decision:

| Item | Effect | Handling |
| --- | --- | --- |
| Object count, total bytes, size distribution | Verification thresholds and the real cost figures | Recorded during Preflight of the first run and written into `_manifest.json`; the cost table in [Section 12](#12-cost) is to be re-derived from it |

---

## 14. Risks

| Risk | Mitigation |
| --- | --- |
| Nobody runs the backup | Reminder 30 days ahead; zero-snapshot alarm; 6-month cadence gives repeated chances. This is the largest residual risk and is accepted deliberately — see [Section 2.6](#26-a-read-grant-is-closed-operationally-not-merely-politically) |
| 2i2c is slow to issue credentials | Each run requires a round trip to another organization. Request credentials when the 30-day reminder fires, not on the due date |
| Runner cannot sustain ~9.6 Gbps | Resumability into the same prefix makes a multi-window run safe; measure actual throughput on the first run and resize before relying on a single window |
| Point-in-time gaps between runs | Inherent to snapshotting; halved relative to annual cadence |
| Credentials expire mid-copy | Resumability into the same prefix; rerun after refresh |
| Semi-annual leaves ~2 days margin on the 180-day minimums | Conditional cleanup defers rather than failing or incurring early-deletion charges |
| Compliance-mode misconfiguration is irreversible | 200-day retention cap in bucket policy; retention applied only after verification |
| 51 TB routed through NAT Gateway | S3 Gateway VPC Endpoint; assert reachability in Preflight |
| Many-small-file datasets added later | Per-object fees begin to dominate above roughly a million objects; aggregate before archiving |
| Growth | Storage scales at about $1 per TB-month; request costs stay negligible while objects stay large |
