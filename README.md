# cloud-hub-bucket-backup

Infrastructure to backup the Cloud Hub buckets.

Two third-party source buckets (~51 TB) are copied into a COMPLIANCE-mode
Object Lock archive bucket in S3 Deep Archive, under one dated snapshot
prefix per run. The copy runs on a short-lived EC2 runner and is started by a
person, because the source credentials are temporary and cannot be held by a
scheduled job.

## Start here

| If you want to… | Read |
| --- | --- |
| Stand the account up for the first time | **[docs/bootstrap.md](docs/bootstrap.md)** — the one-time, administrator-only steps, in order |
| Take a snapshot | **[docs/runbook-snapshot.md](docs/runbook-snapshot.md)** — the per-run procedure |
| Understand why any of it is shaped this way | [docs/superpowers/specs/2026-08-13-glacier-deep-archive-backup-design.md](docs/superpowers/specs/2026-08-13-glacier-deep-archive-backup-design.md) |

**Before your first snapshot, read the runbook's opening.** The first object
that lands commits roughly $300 of Deep Archive minimum-duration charge that
deleting does not refund, and every command in that runbook needs an
administrator identity — CI deliberately cannot launch the runner.

## Layout

| Path | Contents |
| --- | --- |
| `bootstrap/` | The GitHub OIDC provider and **every IAM role** in the project. Applied by an administrator, local state, no CI. |
| `envs/prod/` | The one environment. Applied by CI through `apply.yml`, S3 backend. |
| `modules/` | `archive-bucket`, `log-bucket`, `copy-runner`, `observability`. |
| `scripts/` | The copy driver and its rclone config builder, embedded into the SSM document at plan time so the code the tests run is the code the runner executes. |
| `tests/` | pytest suites for `scripts/`, plus a repo-safety suite. Each module carries its own `tofu test` suite under `tests/`. |

## Checks

```bash
tofu fmt -recursive -check
python3 -m pytest tests/ -v
pre-commit run --all-files
```

`tofu test` runs per root: in `bootstrap/` and in each directory under
`modules/`. `envs/prod` is validated with `tofu init -backend=false && tofu
validate` — never a bare `init` or `plan` there, which would reach for real
state.
