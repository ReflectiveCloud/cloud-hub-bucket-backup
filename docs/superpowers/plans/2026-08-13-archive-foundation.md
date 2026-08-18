# Archive Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and apply a provably-correct, immutable S3 Glacier Deep Archive destination in the Reflective backup account, with CI, secret scanning, and credential-free tests, so that a later pipeline has somewhere safe to write snapshots.

**Architecture:** OpenTofu modules under `modules/`, composed by a root module in `envs/prod/`. A one-time `bootstrap/` root module creates the GitHub OIDC provider and two scoped CI roles so that CI never needs a static key. Every module is tested with `tofu test` against a real AWS provider whose credential validation is skipped, so the entire suite runs with **zero AWS credentials** while still computing policy documents for real — verified on OpenTofu 1.11.4 with an empty `HOME` and no `AWS_*` variables. A pytest suite enforces repo-wide safety invariants (no secrets, no account IDs, no forbidden resources) that HCL tests cannot express.

**Tech Stack:** OpenTofu 1.11.4, AWS provider `~> 5.90`, `tofu test` with a credential-skipping provider, pytest 9.x, pre-commit 4.x (gitleaks, tflint, trivy as managed hook repos — none need local installation).

**Source spec:** [`docs/superpowers/specs/2026-08-13-glacier-deep-archive-backup-design.md`](../specs/2026-08-13-glacier-deep-archive-backup-design.md)

**Scope boundary:** This plan delivers the archive destination and CI trust. It does **not** build the copy runner, verification, lock, cleanup, or Step Functions orchestration — those are Plan 2 (Snapshot Pipeline). This plan is complete and applicable on its own.

## Global Constraints

Every task's requirements implicitly include this section.

- **This repository is public.** No credential, no AWS account ID, and no Slack webhook URL may appear in any tracked file, at any point, including in test fixtures and example files.
- **Nothing secret may enter OpenTofu state.** State records resource attributes, so a secret passed through a variable lands in state even if it never lands in a tracked file. Consequence: `aws_secretsmanager_secret_version` is a **forbidden resource type** in this repository.
- **Region:** `us-west-2` (the source buckets' region; confirmed from `terraform/aws/projects/reflective.tfvars` in `ReflectiveCloud/infrastructure`).
- **AWS account:** the Reflective backup account. Its ID is supplied via a gitignored `*.tfvars` file and is never committed.
- **GitHub repository:** `ReflectiveCloud/cloud-hub-bucket-backup`.
- **Object Lock mode:** `COMPLIANCE`. **Applied retention: 180 days.** **No bucket default retention** — retention is applied only after verification, by Plan 2.
- **Retention cap:** the archive bucket policy must deny `s3:PutObjectRetention` when `s3:object-lock-remaining-retention-days` exceeds **200**.
- **Encryption:** SSE-S3 (`AES256`) with `bucket_key_enabled = true`. Not KMS — see spec §4.
- **No lifecycle expiration rules on snapshot prefixes, ever.** They cannot reclaim storage in an Object Lock bucket and would silently accrue delete markers while billing continues (spec §2.3).
- **State backend:** bucket `reflective-opentofu-state`, region `us-west-2`, key `cloud-hub-bucket-backup/<component>.tfstate`, `use_lockfile = true` (no DynamoDB table exists or is needed).
- **Every module must pass `tofu test` with no AWS credentials present.** Each `.tftest.hcl` declares a real `provider "aws"` with static dummy keys and `skip_credentials_validation`, `skip_requesting_account_id` and `skip_metadata_api_check` all `true`. **Do not use `mock_provider`** — it fakes data-source outputs, so a policy document's `json` comes back as a random string and every policy assertion fails.
- **Policy documents must derive ARNs from names, never from resource attributes.** `"arn:aws:s3:::${var.bucket_name}"` is known at plan time; `aws_s3_bucket.x.arn` is not, and one unknown value renders the entire policy JSON unknown and unassertable.
- **Assert on policy structure, not substrings.** Use `jsondecode()` and check the operator and value together (`s.Condition.StringEquals["...:sub"] == "..."`). A `can(regex("StringEquals", ...))` check passes even when the operator is attached to the wrong key.
- Each test file repeats the provider block verbatim. `tofu test` has no include mechanism for provider configuration, so this duplication is unavoidable and is not a review finding.
- **OpenTofu binary is `tofu`, not `terraform`.** `terraform` is not installed on the target machine.

---

## File Structure

| Path | Responsibility |
| --- | --- |
| `.pre-commit-config.yaml` | Secret scanning, formatting, linting on every commit |
| `.tflint.hcl` | tflint ruleset config |
| `tests/test_repo_safety.py` | Repo-wide invariants HCL cannot express: no secrets, no account IDs, no forbidden resource types |
| `tests/requirements.txt` | pytest pin for CI |
| `bootstrap/main.tf` | GitHub OIDC provider + `ci-plan` and `ci-apply` roles. Applied once by an admin. |
| `bootstrap/variables.tf` | `github_repository`, `aws_region` |
| `bootstrap/outputs.tf` | Role ARNs for the CI workflows |
| `bootstrap/tests/oidc.tftest.hcl` | Asserts trust policies are exact-match and wildcard-free |
| `modules/log-bucket/main.tf` | Access-log destination. No Object Lock (S3 forbids it for log targets). |
| `modules/log-bucket/policy.tf` | `logging.s3.amazonaws.com` grant, scoped by SourceArn + SourceAccount |
| `modules/log-bucket/tests/log_bucket.tftest.hcl` | Asserts no Object Lock, correct service grant |
| `modules/archive-bucket/main.tf` | Bucket, Object Lock enabled, versioning, encryption, PAB, ownership, logging |
| `modules/archive-bucket/policy.tf` | Three deny statements |
| `modules/archive-bucket/secrets.tf` | Secrets Manager container, no version resource |
| `modules/archive-bucket/tests/bucket.tftest.hcl` | Asserts storage/immutability posture |
| `modules/archive-bucket/tests/policy.tftest.hcl` | Asserts each deny statement independently |
| `modules/observability/main.tf` | SNS topic, Chatbot binding, empty-archive alarm |
| `modules/observability/tests/alarms.tftest.hcl` | Asserts alarm thresholds and missing-data treatment |
| `envs/prod/main.tf` | Composes the modules |
| `envs/prod/backend.tf` | S3 backend with `use_lockfile` |
| `envs/prod/terraform.tfvars.example` | Committed template with placeholder values only |
| `.github/workflows/ci.yml` | fmt, validate, `tofu test`, pytest, scanners — on PR, no credentials |
| `.github/workflows/apply.yml` | `tofu apply` on the `prod` environment, OIDC only |
| `docs/bootstrap.md` | The one-time admin steps that cannot be automated |

---

## Task 1: Repo safety harness

Establishes the invariants every later task is checked against. Built first so that no subsequent commit can introduce a secret unnoticed.

**Files:**
- Create: `.pre-commit-config.yaml`
- Create: `.tflint.hcl`
- Create: `tests/test_repo_safety.py`
- Create: `tests/requirements.txt`

**Interfaces:**
- Consumes: nothing.
- Produces: `pytest tests/` as the repo-wide safety gate; `pre-commit run --all-files` as the local gate. Later tasks rely on both existing and passing.

- [ ] **Step 1: Write the failing safety test**

Create `tests/test_repo_safety.py`:

```python
"""Repo-wide safety invariants for a public infrastructure repository.

These check properties that `tofu test` cannot express, because they are
about the *source text* of the repo rather than a planned resource graph.
"""
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent

# Resource types that would place a secret into OpenTofu state.
FORBIDDEN_RESOURCES = [
    "aws_secretsmanager_secret_version",
    "aws_ssm_parameter",
]

SECRET_PATTERNS = {
    "aws_access_key_id": re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b"),
    "aws_secret_access_key_assignment": re.compile(
        # Case-insensitive so the uppercase env-var convention
        # (AWS_SECRET_ACCESS_KEY=..., as seen in .env files, shell exports,
        # and CI YAML) is caught, not just the lowercase Terraform-style
        # attribute name. Quotes are optional so the unquoted ini form from
        # a pasted ~/.aws/credentials block is caught too. The value class
        # and length are left as-is: widen the key-name match, not the
        # value shape, or "any 40-char string near this key" starts
        # matching things that were never secrets.
        r"aws_secret_access_key\s*[=:]\s*[\"']?[A-Za-z0-9/+=]{40}[\"']?",
        re.IGNORECASE,
    ),
    "slack_webhook": re.compile(r"https://hooks\.slack\.com/services/\S+"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "tf_secret_string": re.compile(r"^\s*secret_string\s*=", re.MULTILINE),
}

# A 12-digit run that is not part of a longer number and not a known-safe
# constant. Bare account IDs must never be committed.
ACCOUNT_ID = re.compile(r"(?<!\d)\d{12}(?!\d)")
ACCOUNT_ID_ALLOWLIST = {
    "123456789012",  # AWS's documentation placeholder, safe by convention
}

# Provider dependency lock files are exempt from the bare-account-id scan
# only (see test_no_bare_account_ids). They embed long hex-digest checksums
# (h1:/zh: hashes) of provider release archives, and a hex string long enough
# has a real chance of containing 12 consecutive digits that coincidentally
# look like an AWS account ID -- not because it recorded one. This happened
# for real: bootstrap/.terraform.lock.hcl's hashicorp/aws 5.100.0
# darwin_arm64 zh: hash contains a run of 12 consecutive digits that matches
# the account-id pattern (see _fake_lock_hash_account_id_run below for the
# reproduction). The secret-pattern scan in test_no_secrets_in_tracked_files
# is NOT given this exemption; lock files must keep being scanned there in
# full.
LOCK_FILENAMES = {".terraform.lock.hcl"}


def _account_id_findings(filename, body):
    """Bare-account-id findings for one file, given only its name and text.

    Factored out of test_no_bare_account_ids so the lock-file exemption can
    be exercised directly against a synthetic filename -- see
    test_account_id_pattern_fires_on_realistic_lock_file_hash_but_is_exempted
    -- without needing a real file on disk.
    """
    if filename in LOCK_FILENAMES:
        return []
    return [
        match.group(0)
        for match in ACCOUNT_ID.finditer(body)
        if match.group(0) not in ACCOUNT_ID_ALLOWLIST
    ]


def tracked_files():
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO, capture_output=True, text=True, check=True
    )
    for name in out.stdout.split("\0"):
        if not name:
            continue
        path = REPO / name
        if path.is_file():
            yield path


def text_files():
    skip_suffixes = {".png", ".jpg", ".gif", ".pdf", ".ico", ".zip"}
    for path in tracked_files():
        if path.suffix.lower() in skip_suffixes:
            continue
        try:
            yield path, path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue


def test_no_secrets_in_tracked_files():
    findings = []
    for path, body in text_files():
        if path.name == "test_repo_safety.py":
            continue  # this file necessarily contains the patterns themselves
        for label, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(body):
                rel = path.relative_to(REPO)
                findings.append(f"{rel}: {label} at offset {match.start()}")
    assert not findings, "secrets found in tracked files:\n" + "\n".join(findings)


def test_no_bare_account_ids():
    findings = []
    for path, body in text_files():
        if path.name == "test_repo_safety.py":
            continue
        for account_id in _account_id_findings(path.name, body):
            rel = path.relative_to(REPO)
            findings.append(f"{rel}: bare account id {account_id!r}")
    assert not findings, (
        "AWS account IDs must come from gitignored tfvars:\n" + "\n".join(findings)
    )


def _fake_lock_hash_account_id_run():
    """The 12-digit run from a real zh: hash collision that tripped this
    scanner (see the exemption's rationale above LOCK_FILENAMES).

    Assembled from fragments at runtime, mirroring _fake_secret_value's
    convention further down this file, so this file's own source text never
    contains a contiguous 12-digit run. Without that, the run would get
    copied verbatim into anything that quotes this file for posterity (e.g.
    an implementation plan), tripping the very check this test exists to
    prove is correctly scoped. Do not inline this back into one literal.
    """
    parts = ("369445", "815903")
    value = "".join(parts)
    assert len(value) == 12  # guards the fixture itself, not the detector
    return value


def test_account_id_pattern_fires_on_realistic_lock_file_hash_but_is_exempted():
    """Regression test for a real false positive.

    bootstrap/.terraform.lock.hcl's hashicorp/aws 5.100.0 darwin_arm64 zh:
    checksum happens to contain a run of 12 consecutive digits, which
    test_no_bare_account_ids flagged as a bare AWS account ID before lock
    files were added to LOCK_FILENAMES. This checks both directions: the
    pattern really does fire on realistic lock-file content when it isn't
    exempted (so the exemption is doing real work, not guarding against
    nothing), and the exemption is narrow -- scoped to the lock filename,
    not to the content -- so the same run is still caught verbatim in any
    other file. A one-sided version of this test is what let the false
    positive reappear undetected once before.
    """
    run = _fake_lock_hash_account_id_run()
    sample_lock_line = (
        f'    "zh:30457f36690c19307921885cc5e72b9dbeba{run}acd5c39ac0e41e7a",\n'
    )
    match = ACCOUNT_ID.search(sample_lock_line)
    assert match and match.group(0) == run, (
        "fixture must reproduce the coincidental 12-digit run, or this test "
        "is not exercising the false positive it claims to guard against"
    )
    assert _account_id_findings(".terraform.lock.hcl", sample_lock_line) == [], (
        "the lock-file exemption must silence this run when the filename "
        "matches LOCK_FILENAMES"
    )
    assert _account_id_findings("main.tf", sample_lock_line) == [run], (
        "the same run must still be caught in a non-lock file, or the "
        "exemption is blanket rather than narrowly scoped to lock files"
    )


def test_no_forbidden_resource_types():
    findings = []
    for path, body in text_files():
        if path.suffix != ".tf":
            continue
        for forbidden in FORBIDDEN_RESOURCES:
            if re.search(rf'resource\s+"{forbidden}"', body):
                rel = path.relative_to(REPO)
                findings.append(f"{rel}: forbidden resource {forbidden}")
    assert not findings, (
        "these resource types would write a secret into state:\n" + "\n".join(findings)
    )


def test_tfvars_are_gitignored():
    tracked = {p.name for p in tracked_files()}
    leaked = {n for n in tracked if n.endswith(".tfvars") or n.endswith(".tfvars.json")}
    assert not leaked, f"tfvars files must never be tracked: {sorted(leaked)}"


def _fake_secret_value():
    """A 40-char value shaped like an AWS secret access key.

    Assembled from fragments at runtime, mirroring the planted-probe
    convention used to verify the access-key-id pattern, so that no
    full-length secret-shaped literal ever sits in this file's source text.
    """
    parts = ("zZ9kLmQ2rT6vXsA1EXAMPLE", "b3PqYw9Nz2FhK4Rjc")
    value = "".join(parts)
    assert len(value) == 40  # guards the fixture itself, not the detector
    return value


def test_secret_pattern_catches_uppercase_env_style_assignment():
    """AWS_SECRET_ACCESS_KEY=... as found in .env files, shell exports, and
    CI YAML must be caught, not just the lowercase attribute spelling."""
    pattern = SECRET_PATTERNS["aws_secret_access_key_assignment"]
    text = f"AWS_SECRET_ACCESS_KEY={_fake_secret_value()}\n"
    assert pattern.search(text), "uppercase env-var form must be detected"


def test_secret_pattern_catches_unquoted_ini_style_assignment():
    """The unquoted `key = value` form found in a pasted
    ~/.aws/credentials block must be caught, not just the quoted
    Terraform-attribute form."""
    pattern = SECRET_PATTERNS["aws_secret_access_key_assignment"]
    text = f"aws_secret_access_key = {_fake_secret_value()}\n"
    assert pattern.search(text), "unquoted ini-style form must be detected"


def test_secret_pattern_still_catches_quoted_lowercase_assignment():
    """Regression: the original quoted Terraform-attribute shape this
    pattern was built for must still match."""
    pattern = SECRET_PATTERNS["aws_secret_access_key_assignment"]
    text = f'aws_secret_access_key = "{_fake_secret_value()}"\n'
    assert pattern.search(text)


def test_secret_pattern_does_not_match_unrelated_key_with_40_char_value():
    """Near-miss: a 40-char value of the same shape, assigned to an
    unrelated key, must NOT match. The pattern has to anchor on the key
    name -- it can't just be flagging any 40-character token."""
    pattern = SECRET_PATTERNS["aws_secret_access_key_assignment"]
    text = f"some_other_totally_unrelated_key = {_fake_secret_value()}\n"
    assert not pattern.search(text)


def test_every_module_has_credential_free_tests():
    """Every module must ship .tftest.hcl files that need no AWS credentials.

    Two patterns qualify. A real provider with skip_credentials_validation is
    what this project uses, because it computes policy documents for real
    while never contacting AWS. mock_provider also needs no credentials, but
    it fakes data-source outputs and so cannot support policy assertions.
    """
    modules_dir = REPO / "modules"
    if not modules_dir.exists():
        pytest.skip("no modules yet; the first arrives in a later task")

    modules = [p for p in modules_dir.glob("*") if p.is_dir()]
    assert modules, "modules/ exists but contains no module directories"

    for module in modules:
        tests = list(module.glob("tests/*.tftest.hcl"))
        assert tests, f"{module.name} has no .tftest.hcl tests"
        for test in tests:
            body = test.read_text(encoding="utf-8")
            credential_free = (
                "skip_credentials_validation = true" in body
                or 'mock_provider "aws"' in body
            )
            assert credential_free, (
                f"{test.relative_to(REPO)} must configure a provider with "
                "skip_credentials_validation, or use mock_provider, so the "
                "suite never needs AWS credentials"
            )
```

- [ ] **Step 2: Run the tests and watch them fail**

```bash
python3 -m pytest tests/test_repo_safety.py -v
```

Expected: 9 passed, 1 skipped. `test_every_module_has_credential_free_tests` SKIPS because `modules/` does not exist yet; it activates in Task 3 when the first module lands. The other four PASS on the current repo — correct, since they are regression guards rather than drivers.

The suite must be green (skips included) at every commit. A knowingly-red test in the tree trains everyone to ignore red.

- [ ] **Step 3: Prove the secret scanner actually catches something**

This is the important step. A safety test that has never fired is not known to work.

The fake key is assembled from two fragments at runtime, so that no string
matching the detector's own pattern is ever committed to this repository —
including into this plan document, which the detector also scans.

```bash
printf 'aws_access_key_id = "%s%s"\n' 'AKIA' 'ZZ7EXAMPLE1234XQ' > planted-probe.tf
git add planted-probe.tf
python3 -m pytest tests/test_repo_safety.py::test_no_secrets_in_tracked_files -v
```

Expected: FAIL, naming `planted-probe.tf: aws_access_key_id`. If it PASSES, the pattern is wrong — fix it before continuing.

- [ ] **Step 4: Remove the planted secret and confirm the test goes green**

```bash
git rm -f --cached planted-probe.tf && rm -f planted-probe.tf
python3 -m pytest tests/test_repo_safety.py::test_no_secrets_in_tracked_files -v
```

Expected: PASS.

- [ ] **Step 5: Add the pre-commit configuration**

Create `.pre-commit-config.yaml`:

```yaml
# NOT every hook tool is fetched by pre-commit. This file used to claim so and
# it was wrong, which is how CI's `scan` job shipped unable to run.
#
# The pre-commit-hooks and gitleaks repos below are self-contained: pre-commit
# installs everything they need. The four tofuutils hooks are not -- they are
# `language: script` wrappers that call whatever `tofu`, `tflint` and `trivy`
# are already on PATH. Those three must be installed separately:
#
#   * locally: `brew install opentofu tflint trivy` (or equivalent), then
#     `tflint --init` once, to fetch the AWS ruleset .tflint.hcl declares;
#   * in CI: see the installer steps in the `scan` job of
#     .github/workflows/ci.yml, which pin the same versions.
#
# Without them the hooks fail with "command not found", not with a lint error,
# so the failure looks like a broken config rather than a missing tool.
repos:
  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: v5.0.0
    hooks:
      - id: check-merge-conflict
      - id: end-of-file-fixer
      - id: trailing-whitespace
      - id: detect-private-key
      - id: check-added-large-files

  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.21.2
    hooks:
      - id: gitleaks

  - repo: https://github.com/tofuutils/pre-commit-opentofu
    rev: v2.1.0
    hooks:
      - id: tofu_fmt
      - id: tofu_validate
      - id: tofu_tflint
      # `trivy config` for IaC misconfiguration, required by spec section on
      # scanning. Taken from this same managed hook repo rather than a
      # separate one: aquasecurity/trivy publishes no .pre-commit-hooks.yaml,
      # so the tofuutils wrapper (which runs `trivy conf <dir> --exit-code=1`)
      # is the maintained way to get it. Four checks are suppressed inline in
      # the modules with the reason next to the resource -- search the .tf
      # files for "trivy:ignore".
      - id: tofu_trivy
```

Create `.tflint.hcl`:

```hcl
plugin "terraform" {
  enabled = true
  preset  = "recommended"
}

plugin "aws" {
  enabled = true
  version = "0.35.0"
  source  = "github.com/terraform-linters/tflint-ruleset-aws"
}
```

Create `tests/requirements.txt`:

```
pytest==9.0.2
```

- [ ] **Step 6: Install and run pre-commit**

```bash
pre-commit install && pre-commit run --all-files
```

Expected: hooks install and pass. `tofu_validate` and `tofu_tflint` will report no files to check, which is correct at this point. If `rev` pins are stale, run `pre-commit autoupdate` and commit the result.

- [ ] **Step 7: Commit**

```bash
git add .pre-commit-config.yaml .tflint.hcl tests/
git commit -m "test: add repo safety harness and pre-commit secret scanning

Enforces the invariants that make a public infrastructure repo safe:
no credentials, no bare account IDs, no resource types that would write
a secret into OpenTofu state, and no tracked tfvars. Also requires every
module to ship credential-free tests so CI never needs AWS credentials.

The secret-detection pattern was verified by planting a fake AWS key and
confirming the test fails, then removing it."
```

---

## Task 2: Bootstrap — GitHub OIDC provider and scoped CI roles

The single most security-sensitive task in this plan. A wildcard in an OIDC trust policy on a **public** repository lets anyone fork it, open a pull request, and assume the role. The tests exist specifically to make that impossible.

**Files:**
- Create: `bootstrap/main.tf`
- Create: `bootstrap/variables.tf`
- Create: `bootstrap/outputs.tf`
- Test: `bootstrap/tests/oidc.tftest.hcl`

**Interfaces:**
- Consumes: nothing.
- Produces: outputs `ci_plan_role_arn` and `ci_apply_role_arn` (both `string`), consumed by the workflows in Task 7. IAM role names are `cloud-hub-backup-ci-plan` and `cloud-hub-backup-ci-apply`.

- [ ] **Step 1: Write the failing test**

Create `bootstrap/tests/oidc.tftest.hcl`:

```hcl
# Real provider, deliberately not mock_provider.
#
# mock_provider fakes data-source outputs: a policy document's `json` comes
# back as a random string like "rFE6Ce1A", so every policy assertion fails.
# A real provider computes aws_iam_policy_document client-side with no API
# call, so the JSON is genuine. Static dummy keys plus the three skips stop
# the provider contacting AWS at configure time.
#
# Verified: passes with an empty HOME and no AWS_* environment variables.
provider "aws" {
  region                      = "us-west-2"
  access_key                  = "testonly"
  secret_key                  = "testonly"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variables {
  github_repository = "ReflectiveCloud/cloud-hub-bucket-backup"
  account_id        = "123456789012"
  aws_region        = "us-west-2"
}

run "trust_policies_are_exact_match_and_wildcard_free" {
  command = plan

  # Structural assertions rather than substring checks. A regex for
  # "StringEquals" passes even when the operator is bound to the wrong key;
  # reading the decoded document proves the subject itself is pinned.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_assume.json).Statement :
      s.Condition.StringEquals["token.actions.githubusercontent.com:sub"]
    ][0] == "repo:ReflectiveCloud/cloud-hub-bucket-backup:environment:prod"
    error_message = "apply role subject must be exactly the prod environment of this repo"
  }

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_plan_assume.json).Statement :
      s.Condition.StringEquals["token.actions.githubusercontent.com:sub"]
    ][0] == "repo:ReflectiveCloud/cloud-hub-bucket-backup:pull_request"
    error_message = "plan role subject must be exactly the pull_request context of this repo"
  }

  # On a public repo a wildcard in the subject is a fork-takeover hole.
  assert {
    condition = !can(regex("\\*", [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_assume.json).Statement :
      s.Condition.StringEquals["token.actions.githubusercontent.com:sub"]
    ][0]))
    error_message = "apply role subject must contain no wildcard"
  }

  # StringLike permits wildcards; its presence is itself the defect.
  assert {
    condition = alltrue([
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_assume.json).Statement :
      !can(s.Condition.StringLike)
    ])
    error_message = "apply trust policy must use StringEquals, never StringLike"
  }

  # Without a pinned audience, tokens minted for other audiences are accepted.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_assume.json).Statement :
      s.Condition.StringEquals["token.actions.githubusercontent.com:aud"]
    ][0] == "sts.amazonaws.com"
    error_message = "trust policy must pin the sts.amazonaws.com audience"
  }

  # The plan role's trust policy is exposed to every fork's pull requests, so
  # it needs the same three guards as the apply role, not just the exact-
  # subject check above. Without these, a regression that dropped the plan
  # role's audience pin or introduced a wildcard/StringLike would pass
  # silently.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_plan_assume.json).Statement :
      s.Condition.StringEquals["token.actions.githubusercontent.com:aud"]
    ][0] == "sts.amazonaws.com"
    error_message = "plan trust policy must pin the sts.amazonaws.com audience"
  }

  assert {
    condition = !can(regex("\\*", [
      for s in jsondecode(data.aws_iam_policy_document.ci_plan_assume.json).Statement :
      s.Condition.StringEquals["token.actions.githubusercontent.com:sub"]
    ][0]))
    error_message = "plan role subject must contain no wildcard"
  }

  assert {
    condition = alltrue([
      for s in jsondecode(data.aws_iam_policy_document.ci_plan_assume.json).Statement :
      !can(s.Condition.StringLike)
    ])
    error_message = "plan trust policy must use StringEquals, never StringLike"
  }
}

run "plan_role_is_read_only" {
  command = plan

  assert {
    condition     = aws_iam_role_policy_attachment.ci_plan_readonly.policy_arn == "arn:aws:iam::aws:policy/ReadOnlyAccess"
    error_message = "the PR plan role must be read-only"
  }
}

# GitHub Actions expands an UNSET vars.ARCHIVE_BUCKET_NAME to the empty
# string, and an empty TF_VAR_archive_bucket_name OVERRIDES this variable's
# default rather than falling back to it (verified against tofu, not
# assumed). Left unguarded, that empty string flows into
# envs/prod/main.tf's local.log_bucket_name as "-logs" (an invalid S3 name,
# so an apply dies at the log bucket) and, worse, renders a REPLACE of the
# COMPLIANCE Object Lock archive bucket in the PR plan job -- an approvable,
# irreversible diff. This run proves the validation block on
# archive_bucket_name actually fires on that exact input, rather than just
# existing in the source. envs/prod/variables.tf carries the identical
# condition and error_message; there is no test scaffolding for envs/prod
# (no tests/ directory, and it has a real S3 backend), so this run is the
# one place both copies of the regex are exercised.
run "archive_bucket_name_validation_rejects_an_empty_value" {
  command = plan

  variables {
    archive_bucket_name = ""
  }

  expect_failures = [var.archive_bucket_name]
}

# A non-empty but still-invalid name (uppercase, here) must also fail --
# this is a real S3 bucket name check, not merely a not-empty check.
run "archive_bucket_name_validation_rejects_an_invalid_name" {
  command = plan

  variables {
    archive_bucket_name = "Invalid_Bucket_Name"
  }

  expect_failures = [var.archive_bucket_name]
}

run "ci_role_policies_have_no_privilege_escalation_paths" {
  command = plan

  # Every module with an S3 backend needs `tofu plan` to read its own state
  # object from reflective-opentofu-state, and an explicit Deny always wins
  # over the AWS-managed ReadOnlyAccess Allow that supplies it. Selecting the
  # statement by its unique Sid, then indexing [0], means a dropped
  # NotResource -- or the whole statement being dropped -- errors here
  # (index out of range) instead of the assertion passing vacuously.
  # try() around the Sid lookup is only there because most statements in
  # these documents have no sid at all (raw s.Sid errors on those, since the
  # decoded object simply lacks the key) -- it does not soften the check
  # itself. The [0] index below still errors, unmasked, if no statement in
  # the document has this exact Sid.
  #
  # The expected value is scoped to this project's own key prefix, not the
  # whole bucket: reflective-opentofu-state is shared across projects, and a
  # bucket-wide carve-out would let a pull-request build on this public repo
  # read every other project's tfstate.
  assert {
    condition = contains(
      flatten([[
        for s in jsondecode(data.aws_iam_policy_document.ci_plan_deny_dataplane.json).Statement :
        s.NotResource if try(s.Sid, "") == "DenyObjectDataPlaneExceptState"
      ][0]]),
      "arn:aws:s3:::reflective-opentofu-state/cloud-hub-bucket-backup/*"
    )
    error_message = "the object-read deny must carve out only this project's prefix of the state bucket via NotResource"
  }

  # ci_apply's cloud-hub-backup-* IAM resource scope also matches its own
  # role name (and ci_plan's), so without an explicit self-modification Deny
  # it could attach or put a policy on either CI role and escalate to
  # arbitrary privileges within the same session. Same Sid-and-index
  # technique as above: a dropped statement errors rather than passing.
  assert {
    condition = alltrue([
      for role_arn in [
        "arn:aws:iam::123456789012:role/cloud-hub-backup-ci-apply",
        "arn:aws:iam::123456789012:role/cloud-hub-backup-ci-plan",
      ] :
      contains([
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        s.Resource if try(s.Sid, "") == "DenySelfModificationOfCIRoles"
      ][0], role_arn)
    ])
    error_message = "ci_apply must be denied from modifying either CI role's trust or permissions"
  }

  # Full-set comparison, not a subset check: asserting only PutRolePolicy and
  # AttachRolePolicy would let a regression silently drop
  # UpdateAssumeRolePolicy -- the most dangerous of the seven, since rewriting
  # a role's own trust policy lets it be assumed by anyone. toset() makes the
  # comparison order-independent; any action added or removed fails this.
  assert {
    condition = toset([
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Action if try(s.Sid, "") == "DenySelfModificationOfCIRoles"
      ][0]) == toset([
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:PutRolePolicy",
      "iam:DeleteRolePolicy",
      "iam:UpdateAssumeRolePolicy",
      "iam:DeleteRole",
      "iam:CreateRole",
    ])
    error_message = "the CI-role self-modification deny must cover exactly these seven actions, no more, no fewer"
  }

  # ci_apply can still manage the project's *other* cloud-hub-backup-* roles
  # (the runner and cleanup roles a later task creates), and nothing before
  # this statement constrained which policy ARN may be attached to those --
  # AdministratorAccess included. Once a later task grants ci_apply
  # ec2:RunInstances / states:StartExecution / s3control:CreateJob, the triad
  # of create-role + attach-any-policy + iam:PassRole becomes a live
  # escalation path, not just a theoretical one. This asserts the ArnNotLike
  # allowlist condition is present and pinned to this project's own
  # customer-managed-policy naming convention.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Condition.ArnNotLike["iam:PolicyARN"] if try(s.Sid, "") == "DenyAttachingPoliciesOutsideProject"
    ][0] == "arn:aws:iam::123456789012:policy/cloud-hub-backup-*"
    error_message = "attaching a policy to a cloud-hub-backup-* role must be denied unless the policy ARN matches this project's own naming convention"
  }

  # --- bootstrap owns all IAM: ci_apply must hold no IAM write action -------
  #
  # The two Deny statements asserted above were each written to neutralise one
  # escalation route while ci_apply still held IAM write actions. Narrowing
  # could never finish the job: a Deny keyed on iam:PolicyARN cannot gate
  # iam:PutRolePolicy, because an inline policy has no ARN. The mechanism, not
  # the symptom, is that CI could author a role's permissions at all.
  #
  # These three assertions enumerate every action of every Allow statement in
  # the decoded document, so they fail on ANY re-introduced write action --
  # including one nobody thought to name here -- rather than on a single
  # hardcoded string.

  # The load-bearing one: the set of iam:-prefixed actions granted across all
  # Allow statements must be EXACTLY these five. Equality, not a subset check,
  # so it fails both ways -- a re-added iam:CreateRole fails it, and so does an
  # extraction that silently matched nothing (an empty set is not equal to the
  # five), which is what keeps the enumeration below from being vacuous.
  assert {
    condition = toset([
      for a in flatten([
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        flatten([s.Action]) if s.Effect == "Allow"
      ]) : a if startswith(a, "iam:")
      ]) == toset([
      "iam:GetRole",
      "iam:GetRolePolicy",
      "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies",
      "iam:PassRole",
    ])
    error_message = "ci_apply may Allow only the four read-only IAM actions plus the conditioned iam:PassRole -- bootstrap owns all IAM, CI never mints or mutates a role"
  }

  # The same rule stated as a denylist of the seven write actions that were
  # removed, so a regression names the offending action in the diff rather
  # than only reporting a set mismatch.
  assert {
    condition = length(setintersection(
      toset(flatten([
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        flatten([s.Action]) if s.Effect == "Allow"
      ])),
      toset([
        "iam:CreateRole",
        "iam:DeleteRole",
        "iam:TagRole",
        "iam:AttachRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy",
      ])
    )) == 0
    error_message = "no Allow statement in ci_apply may grant an IAM role-mutation action; the operational roles belong in bootstrap/main.tf, not in a CI-applied module"
  }

  # A bare "*" action would grant every IAM write without the string "iam:"
  # appearing anywhere, slipping past both assertions above.
  assert {
    condition = !contains(
      flatten([
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        flatten([s.Action]) if s.Effect == "Allow"
      ]),
      "*"
    )
    error_message = "no Allow statement in ci_apply may grant the bare wildcard action"
  }

  # iam:PassRole is the one IAM action ci_apply holds that is not a read, and
  # iam:PassedToService is the only thing bounding it -- so the exact contents
  # of that list are load-bearing in both directions.
  #
  # chatbot.amazonaws.com is required for THIS plan, not a later one:
  # aws_chatbot_slack_channel_configuration passes cloud-hub-backup-chatbot to
  # the Chatbot service, and Slack is this project's primary alert channel, so
  # its absence made every CI-driven apply of envs/prod fail with AccessDenied
  # on the default configuration. The role itself is authored in bootstrap, so
  # granting the pass adds no escalation: ci_apply can neither create it nor
  # rewrite what it may do.
  #
  # Set equality rather than contains(): an entry ADDED here widens what CI
  # can hand a role to, which is exactly the regression the PassedToService
  # condition exists to catch, and a containment check would wave it through.
  #
  # The statement is selected by its action rather than by a Sid because it
  # has none. try(s.Action, []) is needed only because the Deny + NotAction
  # statement later in the same document has no Action key at all, so a raw
  # s.Action errors on it -- it does not soften the check: the [0] index below
  # still errors, unmasked, if no statement grants iam:PassRole.
  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Condition.StringEquals["iam:PassedToService"]
      if contains(flatten([try(s.Action, [])]), "iam:PassRole")
      ][0]])) == toset([
      "ec2.amazonaws.com",
      "states.amazonaws.com",
      "batchoperations.s3.amazonaws.com",
      "chatbot.amazonaws.com",
    ])
    error_message = "iam:PassRole must be gated to exactly these four services; chatbot.amazonaws.com is required for the Slack alert channel and must not be dropped"
  }
}

# The Chatbot role lives here, in bootstrap, rather than in
# modules/observability where it was first written. ci_apply holds no IAM
# write action, so a role declared in a CI-applied module can never be
# created -- the apply fails on iam:CreateRole. These runs pin the two halves
# that make the move work: the role is gated on enable_chatbot, and its name
# is exactly the one envs/prod constructs from account_id.
run "chatbot_role_is_absent_by_default" {
  command = plan

  assert {
    condition     = length(aws_iam_role.chatbot) == 0
    error_message = "the Chatbot role must not be created unless enable_chatbot is set"
  }

  assert {
    condition     = length(aws_iam_role_policy_attachment.chatbot_readonly) == 0
    error_message = "the Chatbot policy attachment must be gated alongside the role"
  }
}

run "chatbot_role_is_created_when_enabled" {
  command = plan

  variables {
    github_repository = "ReflectiveCloud/cloud-hub-bucket-backup"
    account_id        = "123456789012"
    aws_region        = "us-west-2"
    enable_chatbot    = true
  }

  # envs/prod builds this ARN as
  # "arn:aws:iam::${var.account_id}:role/cloud-hub-backup-chatbot" rather than
  # reading bootstrap's state, so the two agree only as long as the name here
  # stays put. Renaming the role without renaming it there produces a plan
  # that succeeds and an apply that hands Chatbot a role that does not exist.
  assert {
    condition     = aws_iam_role.chatbot[0].name == "cloud-hub-backup-chatbot"
    error_message = "the Chatbot role name must stay cloud-hub-backup-chatbot: envs/prod constructs this ARN by name, and the cloud-hub-backup-* PassRole scope depends on the prefix"
  }

  assert {
    condition     = aws_iam_role_policy_attachment.chatbot_readonly[0].policy_arn == "arn:aws:iam::aws:policy/CloudWatchReadOnlyAccess"
    error_message = "Chatbot renders alarm context and must never hold more than CloudWatch read access"
  }

  # A service principal, not an account or a wildcard: only Chatbot itself may
  # assume this role.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.chatbot_assume.json).Statement :
      s.Principal.Service
    ][0] == "chatbot.amazonaws.com"
    error_message = "only the Chatbot service principal may assume the Chatbot role"
  }
}

run "ci_apply_is_bounded_to_this_project" {
  command = plan

  # The IAM escalation path is closed by ci_apply holding no IAM write action.
  # These assertions cover the other direction: what ci_apply can reach with
  # the wildcard service Allows it does hold. s3:* on "*" let it read and
  # write every other project's tfstate in the shared state bucket, rewrite
  # any bucket's policy, and switch off the account's public access block --
  # a more direct compromise route than the IAM one, since poisoning another
  # project's state makes that project's next apply build attacker-chosen
  # resources under its own credentials.
  #
  # Same Sid-and-[0] technique as the block above: a dropped statement raises
  # an index error rather than passing vacuously. flatten() normalises the
  # provider's habit of collapsing a single-element list to a bare string.

  # Set equality, not containment: an entry ADDED to the allowlist is exactly
  # the regression this must catch, and a subset check would wave it through.
  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.NotResource if try(s.Sid, "") == "DenyS3OutsideProjectScope"
      ][0]])) == toset([
      "arn:aws:s3:::reflective-cloud-hub-archive",
      "arn:aws:s3:::reflective-cloud-hub-archive/*",
      "arn:aws:s3:::reflective-cloud-hub-archive-logs",
      "arn:aws:s3:::reflective-cloud-hub-archive-logs/*",
      "arn:aws:s3:::reflective-opentofu-state",
      "arn:aws:s3:::reflective-opentofu-state/cloud-hub-bucket-backup/*",
    ])
    error_message = "the S3 scope deny must allowlist exactly the archive bucket, its log bucket, and this project's own prefix of the shared state bucket -- no more"
  }

  # The deny is worthless if its action set stops covering everything the
  # Allow grants. s3:* on both sides is what makes the NotResource list the
  # single boundary.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Action if try(s.Sid, "") == "DenyS3OutsideProjectScope"
    ][0] == "s3:*"
    error_message = "the S3 scope deny must cover s3:*, matching the breadth of the Allow it bounds"
  }

  # A wildcard in the BUCKET-NAME position of any allowlist entry silently
  # reopens the whole thing: "arn:aws:s3:::*" or even
  # "arn:aws:s3:::reflective-*" would let the deny fall through for buckets
  # this project does not own. Wildcards after the first "/" are fine and
  # expected -- those are object keys within an already-named bucket. A bare
  # "*" entry is caught by the same check, since it has no "/" to split on.
  assert {
    condition = alltrue([
      for r in flatten([[
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        s.NotResource if try(s.Sid, "") == "DenyS3OutsideProjectScope"
      ][0]]) :
      !can(regex("\\*", split("/", replace(r, "arn:aws:s3:::", ""))[0]))
    ])
    error_message = "no S3 allowlist entry may carry a wildcard in the bucket-name position; only object-key wildcards after the first slash are permitted"
  }

  # The bare state-bucket ARN must stay in the allowlist above (the S3 backend
  # needs s3:ListBucket on the bucket), but bucket-level access is far more
  # than listing -- s3:PutBucketPolicy there would grant any principal access
  # to every project's state and defeat the object-prefix scoping entirely.
  # Deny + NotAction pins bucket-level reach to three reads.
  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.NotAction if try(s.Sid, "") == "DenyStateBucketAdministration"
      ][0]])) == toset([
      "s3:ListBucket",
      "s3:GetBucketLocation",
      "s3:GetBucketVersioning",
    ])
    error_message = "on the shared state bucket ci_apply may perform exactly these three read actions; anything else -- PutBucketPolicy above all -- must stay denied"
  }

  # Bare bucket ARN, no trailing wildcard: this deny must not reach the state
  # OBJECTS under cloud-hub-bucket-backup/, which the backend must read and
  # write.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Resource if try(s.Sid, "") == "DenyStateBucketAdministration"
    ][0] == "arn:aws:s3:::reflective-opentofu-state"
    error_message = "the state-bucket administration deny must name the bucket ARN alone, so it never matches the state objects the backend reads and writes"
  }

  # The trailing wildcard is the six-character suffix AWS assigns at creation,
  # not laxity -- the full name path is still pinned.
  assert {
    condition = flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.NotResource if try(s.Sid, "") == "DenySecretsManagerOutsideProjectSecret"
      ][0]]) == [
      "arn:aws:secretsmanager:us-west-2:123456789012:secret:cloud-hub-backup/source-credentials-*",
    ]
    error_message = "Secrets Manager access must be bounded to this project's single source-credentials secret"
  }

  # Both entries required: SNS authorises subscription operations against the
  # subscription ARN, not the topic ARN, so dropping the second breaks the
  # provider's read of aws_sns_topic_subscription.
  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.NotResource if try(s.Sid, "") == "DenySNSOutsideProjectTopic"
      ][0]])) == toset([
      "arn:aws:sns:us-west-2:123456789012:cloud-hub-backup-alerts",
      "arn:aws:sns:us-west-2:123456789012:cloud-hub-backup-alerts:*",
    ])
    error_message = "SNS access must be bounded to this project's alert topic and its subscriptions"
  }
}

run "archive_immutability_deny_keeps_object_lock_and_omits_versioning" {
  command = plan

  # This Deny is what stops a bucket default retention on the archive (spec
  # 4.2 forbids one; modules/archive-bucket's count = 0 documents that and
  # enforces nothing). It also means ci_apply can never CREATE the archive
  # bucket, because object_lock_enabled = true makes CreateBucket authorise
  # against s3:PutBucketObjectLockConfiguration as well -- that is the
  # deliberate design recorded above the statement in bootstrap/main.tf and in
  # docs/bootstrap.md, not a defect to patch out.
  #
  # Set equality rather than a subset check, so this fails in both
  # directions: re-adding s3:PutBucketVersioning breaks CI's ability to
  # correct versioning drift and fails here, and dropping one of the three
  # real protections also fails here.
  assert {
    condition = toset(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Action if try(s.Sid, "") == "DenyArchiveImmutabilityWeakening"
      ][0]])) == toset([
      "s3:BypassGovernanceRetention",
      "s3:PutBucketObjectLockConfiguration",
      "s3:PutLifecycleConfiguration",
    ])
    error_message = "the archive immutability deny must cover exactly BypassGovernanceRetention, PutBucketObjectLockConfiguration and PutLifecycleConfiguration"
  }

  # Subsumed by the set equality above, kept for the diagnostic: this names
  # the one action and the reason, so whoever re-adds it reads why rather than
  # just seeing a set mismatch.
  assert {
    condition = !contains(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Action if try(s.Sid, "") == "DenyArchiveImmutabilityWeakening"
    ][0]]), "s3:PutBucketVersioning")
    error_message = "s3:PutBucketVersioning must stay out of this deny: S3 already refuses to suspend versioning on an Object Lock bucket, and denying it would block CI from correcting versioning drift on the existing archive"
  }

  # Also subsumed by the set equality, and also kept for the diagnostic -- in
  # the opposite direction, because this is the action someone is tempted to
  # DELETE rather than add.
  #
  # It is the reason ci_apply cannot create the archive bucket
  # (object_lock_enabled = true makes CreateBucket authorise against
  # s3:PutBucketObjectLockConfiguration too), so the obvious way to "fix" a
  # mid-apply AccessDenied on CreateBucket is to remove it here. Removing it
  # also removes the only enforcement against a bucket default retention,
  # which spec 4.2 forbids -- modules/archive-bucket's count = 0 documents the
  # intent but stops nobody. The archive bucket is admin-created by design;
  # see the comment above this statement in bootstrap/main.tf and step 5 of
  # docs/bootstrap.md.
  assert {
    condition = contains(flatten([[
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Action if try(s.Sid, "") == "DenyArchiveImmutabilityWeakening"
    ][0]]), "s3:PutBucketObjectLockConfiguration")
    error_message = "s3:PutBucketObjectLockConfiguration must stay in this deny: it is the only thing preventing a bucket default retention on the archive, and the CreateBucket AccessDenied it causes is the intended admin-created-bucket design, not a bug to remove it for"
  }
}

# --- fix D: the last two unbounded verbs --------------------------------------
run "cloudwatch_and_chatbot_are_bounded_to_this_project" {
  command = plan

  # cloudwatch:* and chatbot:* were the last two actions granted on "*". The
  # CloudWatch one is a denial-of-detection path: the archive-empty alarm is
  # the only signal that the backup exists at all, and DeleteAlarms or
  # DisableAlarmActions on "*" reaches it -- and every other team's alarms in
  # the account.
  #
  # Both are now positive Allows against their own resource ARNs rather than
  # wildcard Allows clawed back by a Deny, so anything unlisted fails closed.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Resource if try(s.Sid, "") == "CloudWatchProjectAlarms"
    ][0] == "arn:aws:cloudwatch:us-west-2:123456789012:alarm:cloud-hub-backup-*"
    error_message = "CloudWatch access must be scoped to this project's own alarm ARNs"
  }

  # Chatbot ARNs have an EMPTY region field -- arn:aws:chatbot::<account>:... --
  # because the service is global. A region inserted here produces an ARN that
  # matches no real resource, so the grant silently stops applying and every
  # Chatbot apply fails with AccessDenied.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
      s.Resource if try(s.Sid, "") == "ChatbotProjectConfiguration"
    ][0] == "arn:aws:chatbot::123456789012:chat-configuration/slack-channel/cloud-hub-backup-*"
    error_message = "Chatbot access must be scoped to this project's own chat-configuration ARN, and Chatbot ARNs carry no region"
  }

  # The load-bearing assertion. Everything still granted on resources = ["*"]
  # for these two services must be exactly the four actions that genuinely
  # take no scopable resource ARN. Re-adding cloudwatch:* or chatbot:* to the
  # wildcard statement fails here, and so does quietly widening this list.
  assert {
    condition = toset([
      for a in flatten([
        for s in jsondecode(data.aws_iam_policy_document.ci_apply_permissions.json).Statement :
        flatten([try(s.Action, [])])
        if s.Effect == "Allow" && flatten([try(s.Resource, [])]) == ["*"]
      ]) : a if startswith(a, "cloudwatch:") || startswith(a, "chatbot:")
      ]) == toset([
      "cloudwatch:DescribeAlarms",
      "chatbot:CreateSlackChannelConfiguration",
      "chatbot:DescribeSlackChannelConfigurations",
      "chatbot:ListTagsForResource",
    ])
    error_message = "only the four CloudWatch/Chatbot actions that take no resource ARN may be granted on \"*\"; everything else belongs on the project alarm or chat-configuration ARN"
  }
}
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
cd bootstrap && tofu init && tofu test
```

Expected: FAIL — the configuration does not exist yet, so `tofu init` errors or the test reports missing references to `data.aws_iam_policy_document.ci_apply_assume`.

- [ ] **Step 3: Write the implementation**

Create `bootstrap/variables.tf`:

```hcl
variable "github_repository" {
  type        = string
  description = "The GitHub repository allowed to assume the CI roles, as owner/name."

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$", var.github_repository))
    error_message = "github_repository must be exactly owner/name with no wildcards."
  }
}

variable "account_id" {
  type        = string
  description = <<-EOT
    Backup account ID. Used to construct the OIDC provider ARN as a string
    rather than referencing the resource attribute, because a resource ARN is
    unknown at plan time and one unknown value renders the whole trust policy
    JSON unassertable.
  EOT

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account ID."
  }
}

variable "aws_region" {
  type        = string
  description = "Region for the provider. All resources here are global IAM, but the provider requires it."
  default     = "us-west-2"
}

variable "archive_bucket_name" {
  type        = string
  description = <<-EOT
    Name of the immutable archive bucket. The apply role's Deny on
    retention-weakening actions is scoped to exactly this bucket ARN, so a
    later task's separate log bucket keeps its own lifecycle rule.

    MUST MATCH envs/prod's archive_bucket_name. ci_apply's entire S3 allowlist
    and its immutability Deny derive from THIS copy, so a mismatch scopes CI's
    permissions to a bucket that does not exist while leaving the real one
    unprotected and unwritable. S3 bucket names are globally unique, so an
    operator who has to pick a different name must change it in BOTH roots.
  EOT
  default     = "reflective-cloud-hub-archive"

  validation {
    # A real S3 bucket name check, not just a length floor: 3-63 characters,
    # lowercase letters, digits, hyphens and dots only, starting and ending
    # alphanumeric. An empty string -- what GitHub Actions produces for an
    # UNSET vars.* reference, which then OVERRIDES this default rather than
    # falling back to it -- fails this same regex, so the likely real-world
    # trigger is named explicitly in the error below rather than left for
    # whoever hits it to reverse-engineer.
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.archive_bucket_name))
    error_message = "archive_bucket_name must be a valid S3 bucket name: 3-63 characters, lowercase letters, digits, hyphens and dots only, starting and ending with a letter or digit. An empty value here almost always means the ARCHIVE_BUCKET_NAME repository variable is unset in GitHub Actions -- an unset vars.* expands to \"\", which OVERRIDES this variable's default instead of falling back to it."
  }
}

variable "enable_chatbot" {
  type        = bool
  description = <<-EOT
    Create the AWS Chatbot service role, cloud-hub-backup-chatbot.

    Set true when envs/prod configures Slack (slack_workspace_id and
    slack_channel_id). The role must exist before envs/prod is applied:
    ci_apply holds no IAM write action at all -- bootstrap owns all IAM -- so
    CI cannot create it, and aws_chatbot_slack_channel_configuration cannot be
    created without it.

    A single boolean rather than the two Slack IDs: bootstrap needs to know
    only WHETHER Slack is in use, and duplicating the IDs across two roots
    would create a second value that can silently disagree with envs/prod.
  EOT
  default     = false
}
```

Create `bootstrap/main.tf`:

```hcl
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
  # role. These four read actions are all `tofu plan`/`apply` needs to refresh
  # the state of roles it does not manage. Do not add a write action here.
  statement {
    effect = "Allow"
    actions = [
      "iam:GetRole",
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
# The operational roles belong HERE, in bootstrap. 1 of 5 done, 4 TODO.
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
#                                            var.enable_chatbot. This plan
#                                            needs it; the four below do not
#                                            exist yet.
#   2. cloud-hub-backup-runner            -- EC2 instance role for the
#                                            copy/verify runner
#                                            (iam:PassedToService ec2.amazonaws.com)
#   3. cloud-hub-backup-cleanup           -- tears down runner resources and
#                                            expired multipart uploads after a
#                                            run
#   4. cloud-hub-backup-batch-operations  -- S3 Batch Operations job role
#                                            (iam:PassedToService
#                                            batchoperations.s3.amazonaws.com)
#   5. cloud-hub-backup-step-functions    -- Step Functions state machine
#                                            execution role
#                                            (iam:PassedToService states.amazonaws.com)
#
# TODO (next plan): roles 2-5.
#
# The permission sets of roles 2-5 are deliberately NOT guessed at here: they
# follow from the copy/verify design that the next plan specifies, and
# inventing them now
# would bake in speculation that later has to be unpicked. When they are
# added, ci_apply will also need the matching invoke actions
# (ec2:RunInstances, states:StartExecution, s3control:CreateJob) -- those are
# safe to grant precisely because the roles being passed are authored here and
# CI cannot rewrite them.
# ============================================================================
```

Create `bootstrap/outputs.tf`:

```hcl
output "ci_plan_role_arn" {
  value       = aws_iam_role.ci_plan.arn
  description = "Set as AWS_PLAN_ROLE_ARN in the repository's Actions variables."
}

output "ci_apply_role_arn" {
  value       = aws_iam_role.ci_apply.arn
  description = "Set as AWS_APPLY_ROLE_ARN in the repository's Actions variables."
}

output "github_oidc_provider_arn" {
  value       = aws_iam_openid_connect_provider.github.arn
  description = "The OIDC provider trusted by both CI roles."
}

output "chatbot_role_arn" {
  value       = one(aws_iam_role.chatbot[*].arn)
  description = <<-EOT
    The Chatbot service role, or null when enable_chatbot is false. Nothing
    consumes this output -- envs/prod constructs the same ARN from account_id
    rather than reading across roots -- so it exists to let an operator
    confirm the two agree after applying bootstrap.
  EOT
}
```

- [ ] **Step 4: Run the test to verify it passes**

```bash
cd bootstrap && tofu init && tofu test
```

Expected: `Success! 10 passed, 0 failed.`

- [ ] **Step 5: Prove the wildcard guard actually fires**

Temporarily break the trust policy to confirm the test is not vacuous:

```bash
cd bootstrap && sed -i.bak 's|repo:${var.github_repository}:environment:prod|repo:*:environment:prod|' main.tf && tofu test; mv main.tf.bak main.tf
```

Expected: FAIL on **two** assertions — `apply role subject must be exactly the prod environment of this repo` and `apply role subject must contain no wildcard`. Verified: injecting this wildcard does fail both. Then confirm restoration:

```bash
cd bootstrap && tofu test
```

Expected: back to `Success! 10 passed`.

- [ ] **Step 6: Commit**

```bash
git add bootstrap/
git commit -m "feat: add GitHub OIDC provider and scoped CI roles

CI authenticates by OIDC with short-lived credentials; no static key
exists anywhere. The PR role is read-only; the apply role is reachable
only from the protected prod environment and is explicitly denied
BypassGovernanceRetention and PutBucketVersioning so CI can never
weaken the archive's immutability.

Trust policies use StringEquals on the full subject. Tests assert the
absence of wildcards and of StringLike, verified by temporarily
introducing a wildcard and confirming the test fails."
```

---

## Task 3: Log bucket module

Built before the archive bucket because the archive bucket's logging configuration depends on it, and because an Object Lock bucket **cannot** be a server-access-log destination (spec §4).

**Files:**
- Create: `modules/log-bucket/main.tf`
- Create: `modules/log-bucket/variables.tf`
- Create: `modules/log-bucket/outputs.tf`
- Create: `modules/log-bucket/policy.tf`
- Test: `modules/log-bucket/tests/log_bucket.tftest.hcl`

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: outputs `bucket_id` (`string`), `bucket_arn` (`string`), and `log_prefix` (`string`, value `"archive-access-logs/"`). Task 4 consumes all three.
- Input variables: `bucket_name` (`string`), `source_bucket_name` (`string`), `account_id` (`string`), `log_retention_days` (`number`, default `90`).

Note the deliberate use of `source_bucket_name` rather than a source bucket ARN: the archive bucket's logging block references this module's outputs, so accepting an ARN would create a dependency cycle. The ARN is reconstructed from the name instead.

- [ ] **Step 1: Write the failing test**

Create `modules/log-bucket/tests/log_bucket.tftest.hcl`:

```hcl
# Real provider, deliberately not mock_provider.
#
# mock_provider fakes data-source outputs: a policy document's `json` comes
# back as a random string like "rFE6Ce1A", so every policy assertion fails.
# A real provider computes aws_iam_policy_document client-side with no API
# call, so the JSON is genuine. Static dummy keys plus the three skips stop
# the provider contacting AWS at configure time.
#
# Verified: passes with an empty HOME and no AWS_* environment variables.
provider "aws" {
  region                      = "us-west-2"
  access_key                  = "testonly"
  secret_key                  = "testonly"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variables {
  bucket_name        = "example-archive-logs"
  source_bucket_name = "example-archive"
  account_id         = "123456789012"
}

run "log_bucket_must_not_have_object_lock" {
  command = plan

  # S3 refuses to deliver server access logs to an Object Lock bucket.
  assert {
    condition     = aws_s3_bucket.logs.object_lock_enabled == false
    error_message = "log bucket must not enable Object Lock or log delivery will fail"
  }
}

run "log_bucket_is_private_and_encrypted" {
  command = plan

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.logs.block_public_acls,
      aws_s3_bucket_public_access_block.logs.block_public_policy,
      aws_s3_bucket_public_access_block.logs.ignore_public_acls,
      aws_s3_bucket_public_access_block.logs.restrict_public_buckets,
    ])
    error_message = "all four public access block settings must be enabled"
  }

  assert {
    # aws_s3_bucket_server_side_encryption_configuration's `rule` block is a
    # set (unlike aws_s3_bucket_lifecycle_configuration's `rule`, which is a
    # list), so it cannot be indexed by number -- hence the `for` expression
    # rather than `.rule[0]`.
    condition = anytrue([
      for r in aws_s3_bucket_server_side_encryption_configuration.logs.rule :
      r.apply_server_side_encryption_by_default[0].sse_algorithm == "AES256"
    ])
    error_message = "log bucket must use SSE-S3"
  }
}

run "logging_service_grant_is_scoped" {
  command = plan

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.logs.json).Statement :
      s.Principal.Service if s.Sid == "AllowS3LogDelivery"
    ][0] == "logging.s3.amazonaws.com"
    error_message = "policy must grant exactly the S3 logging service principal"
  }

  # Without SourceAccount, another account's bucket of the same name could
  # deliver logs here. Both conditions are load-bearing.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.logs.json).Statement :
      s.Condition.StringEquals["aws:SourceAccount"] if s.Sid == "AllowS3LogDelivery"
    ][0] == "123456789012"
    error_message = "logging grant must be scoped to this account by aws:SourceAccount"
  }
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.logs.json).Statement :
      s.Condition.ArnLike["aws:SourceArn"] if s.Sid == "AllowS3LogDelivery"
    ][0] == "arn:aws:s3:::example-archive"
    error_message = "logging grant must be scoped to the source bucket by aws:SourceArn"
  }
}

run "logs_expire_so_they_do_not_accrue_forever" {
  command = plan

  assert {
    condition     = aws_s3_bucket_lifecycle_configuration.logs.rule[0].expiration[0].days == 90
    error_message = "access logs should expire after the configured retention"
  }
}
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
cd modules/log-bucket && tofu init && tofu test
```

Expected: FAIL — no configuration exists.

- [ ] **Step 3: Write the implementation**

Create `modules/log-bucket/variables.tf`:

```hcl
variable "bucket_name" {
  type        = string
  description = "Name of the access-log bucket."
}

variable "source_bucket_name" {
  type        = string
  description = <<-EOT
    Name of the bucket whose access logs land here. Passed as a name rather
    than an ARN so the archive bucket can depend on this module's outputs
    without creating a dependency cycle.
  EOT
}

variable "account_id" {
  type        = string
  description = "Backup account ID, used to scope the log-delivery grant."
}

variable "log_retention_days" {
  type        = number
  description = "Days to retain access logs before expiry."
  default     = 90
}

variable "tags" {
  type        = map(string)
  description = "Tags applied to the bucket."
  default     = {}
}
```

Create `modules/log-bucket/main.tf`:

```hcl
terraform {
  required_version = "~> 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
}

# Object Lock is deliberately absent: S3 will not deliver server access logs
# to a bucket with Object Lock enabled.
#
# trivy AVD-AWS-0090 ("S3 Data should be versioned") is declined here and only
# here. Server access logs are written once under keys S3 generates to be
# unique, so no object is ever overwritten and there is no prior version for
# versioning to preserve. It would, however, defeat the expire-access-logs
# lifecycle rule below: expiration on a versioned bucket adds a delete marker
# instead of freeing storage, so the logs would be billed forever. The archive
# bucket itself IS versioned -- Object Lock requires it -- so this suppression
# does not weaken the data that matters.
#trivy:ignore:AVD-AWS-0090
resource "aws_s3_bucket" "logs" {
  bucket              = var.bucket_name
  object_lock_enabled = false
  tags                = var.tags
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

# Unlike the archive bucket, lifecycle expiry is correct here: there is no
# Object Lock, so expiration genuinely reclaims storage.
resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    id     = "expire-access-logs"
    status = "Enabled"

    filter {
      prefix = local.log_prefix
    }

    expiration {
      days = var.log_retention_days
    }
  }
}

locals {
  log_prefix = "archive-access-logs/"

  # Both ARNs are constructed from names so the rendered policy JSON is fully
  # known at plan time and therefore assertable. Referencing
  # aws_s3_bucket.logs.arn would make the whole document unknown.
  log_bucket_arn    = "arn:aws:s3:::${var.bucket_name}"
  source_bucket_arn = "arn:aws:s3:::${var.source_bucket_name}"
}
```

Create `modules/log-bucket/policy.tf`:

```hcl
data "aws_iam_policy_document" "logs" {
  statement {
    sid    = "AllowS3LogDelivery"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["logging.s3.amazonaws.com"]
    }

    actions   = ["s3:PutObject"]
    resources = ["${local.log_bucket_arn}/${local.log_prefix}*"]

    # Both conditions are required: SourceArn alone would let another
    # account's bucket of the same name deliver logs here.
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [local.source_bucket_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }

  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    actions   = ["s3:*"]
    resources = [local.log_bucket_arn, "${local.log_bucket_arn}/*"]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = data.aws_iam_policy_document.logs.json

  depends_on = [aws_s3_bucket_public_access_block.logs]
}
```

Create `modules/log-bucket/outputs.tf`:

```hcl
output "bucket_id" {
  value       = aws_s3_bucket.logs.id
  description = "Name of the log bucket, for the archive bucket's logging target."
}

output "bucket_arn" {
  value       = aws_s3_bucket.logs.arn
  description = "ARN of the log bucket."
}

output "log_prefix" {
  value       = local.log_prefix
  description = "Prefix under which access logs are delivered."
}
```

- [ ] **Step 4: Run the test to verify it passes**

```bash
cd modules/log-bucket && tofu init && tofu test
```

Expected: `Success! 4 passed, 0 failed.`

- [ ] **Step 5: Confirm the repo safety suite still passes**

```bash
python3 -m pytest tests/ -v
```

Expected: all pass, including `test_every_module_has_credential_free_tests`, which now finds `modules/log-bucket` and confirms its tests are credential-free.

- [ ] **Step 6: Commit**

```bash
git add modules/log-bucket/
git commit -m "feat: add log-bucket module for archive access logs

Object Lock is deliberately disabled: S3 refuses to deliver server
access logs to an Object Lock bucket, which is why the archive cannot
log to itself.

The log-delivery grant is scoped by both aws:SourceArn and
aws:SourceAccount. The source bucket is accepted as a name rather than
an ARN so the archive module can depend on these outputs without a
dependency cycle."
```

---

## Task 4: Archive bucket — storage and immutability posture

The irreversible task. Object Lock in `COMPLIANCE` mode cannot be disabled, and versioning cannot be suspended afterward. Review this task's diff with more care than any other.

**Files:**
- Create: `modules/archive-bucket/main.tf`
- Create: `modules/archive-bucket/variables.tf`
- Create: `modules/archive-bucket/outputs.tf`
- Test: `modules/archive-bucket/tests/bucket.tftest.hcl`

**Interfaces:**
- Consumes: `bucket_id`, `bucket_arn`, and `log_prefix` outputs from `modules/log-bucket` (Task 3).
- Produces: outputs `bucket_id` (`string`), `bucket_arn` (`string`), `snapshot_prefix` (`string`, value `"snapshots/"`). Tasks 5, 6 and 8 consume these.
- Input variables: `bucket_name` (`string`), `log_bucket_id` (`string`), `log_prefix` (`string`), `cleanup_role_arn` (`string`), `max_retention_days` (`number`, default `200`), `tags` (`map(string)`, default `{}`).

- [ ] **Step 1: Write the failing test**

Create `modules/archive-bucket/tests/bucket.tftest.hcl`:

```hcl
# Real provider, deliberately not mock_provider.
#
# mock_provider fakes data-source outputs: a policy document's `json` comes
# back as a random string like "rFE6Ce1A", so every policy assertion fails.
# A real provider computes aws_iam_policy_document client-side with no API
# call, so the JSON is genuine. Static dummy keys plus the three skips stop
# the provider contacting AWS at configure time.
#
# Verified: passes with an empty HOME and no AWS_* environment variables.
provider "aws" {
  region                      = "us-west-2"
  access_key                  = "testonly"
  secret_key                  = "testonly"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variables {
  bucket_name      = "example-cloud-hub-archive"
  log_bucket_id    = "example-archive-logs"
  log_prefix       = "archive-access-logs/"
  cleanup_role_arn = "arn:aws:iam::123456789012:role/cloud-hub-backup-cleanup"
}

run "object_lock_enabled_at_creation" {
  command = plan

  assert {
    condition     = aws_s3_bucket.archive.object_lock_enabled == true
    error_message = "Object Lock must be enabled on the bucket"
  }

  assert {
    condition     = aws_s3_bucket_versioning.archive.versioning_configuration[0].status == "Enabled"
    error_message = "Object Lock requires versioning to be Enabled"
  }
}

run "no_default_retention_configuration" {
  command = plan

  # Spec 4.2: retention is applied after verification, never at upload.
  # A default retention rule would lock failed partial snapshots for 180
  # days and would require a checksum header on every upload.
  assert {
    condition     = length(aws_s3_bucket_object_lock_configuration.archive) == 0
    error_message = "the archive must NOT set a bucket default retention rule"
  }
}

run "no_lifecycle_rules_at_all" {
  command = plan

  # Spec 2.3: lifecycle expiration cannot reclaim storage in an Object Lock
  # bucket. It only adds delete markers while billing continues.
  assert {
    condition     = length(aws_s3_bucket_lifecycle_configuration.archive) == 0
    error_message = "the archive bucket must have no lifecycle configuration"
  }
}

run "private_encrypted_and_owner_enforced" {
  command = plan

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.archive.block_public_acls,
      aws_s3_bucket_public_access_block.archive.block_public_policy,
      aws_s3_bucket_public_access_block.archive.ignore_public_acls,
      aws_s3_bucket_public_access_block.archive.restrict_public_buckets,
    ])
    error_message = "all four public access block settings must be enabled"
  }

  assert {
    # `rule` on this resource is a SET, not a list, so it cannot be indexed
    # with `.rule[0]`. Confirmed against `tofu providers schema -json` while
    # implementing the log-bucket module, where the indexed form failed.
    condition = anytrue([
      for r in aws_s3_bucket_server_side_encryption_configuration.archive.rule :
      r.apply_server_side_encryption_by_default[0].sse_algorithm == "AES256"
    ])
    error_message = "archive must use SSE-S3, not KMS (spec 4)"
  }

  assert {
    condition = anytrue([
      for r in aws_s3_bucket_server_side_encryption_configuration.archive.rule :
      r.bucket_key_enabled == true
    ])
    error_message = "bucket keys must be enabled to reduce per-request cost"
  }

  assert {
    condition     = aws_s3_bucket_ownership_controls.archive.rule[0].object_ownership == "BucketOwnerEnforced"
    error_message = "object ownership must be bucket-owner-enforced so we own every replica"
  }
}

run "access_logs_go_to_the_separate_log_bucket" {
  command = plan

  assert {
    condition     = aws_s3_bucket_logging.archive.target_bucket == "example-archive-logs"
    error_message = "archive must log to the dedicated log bucket"
  }
  assert {
    condition     = aws_s3_bucket_logging.archive.target_prefix == "archive-access-logs/"
    error_message = "archive logs must land under the agreed prefix"
  }
}
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
cd modules/archive-bucket && tofu init && tofu test
```

Expected: FAIL — no configuration exists.

- [ ] **Step 3: Write the implementation**

Create `modules/archive-bucket/variables.tf`:

```hcl
variable "bucket_name" {
  type        = string
  description = "Globally unique name for the archive bucket."
}

variable "log_bucket_id" {
  type        = string
  description = "Name of the bucket that receives this bucket's access logs."
}

variable "log_prefix" {
  type        = string
  description = "Prefix under which access logs are delivered."
}

variable "cleanup_role_arn" {
  type        = string
  description = <<-EOT
    The only principal permitted to delete object versions. Every other
    principal is denied by bucket policy.
  EOT
}

variable "max_retention_days" {
  type        = number
  description = <<-EOT
    Ceiling on Object Lock retention, enforced by bucket policy. Guards
    against a typo irreversibly locking the archive: COMPLIANCE mode cannot
    be shortened or removed by anyone, including the root user.
  EOT
  default     = 200

  validation {
    condition     = var.max_retention_days > 180 && var.max_retention_days <= 400
    error_message = "max_retention_days must exceed the 180-day applied retention and stay well under a year."
  }
}

variable "tags" {
  type        = map(string)
  description = "Tags applied to the bucket."
  default     = {}
}
```

Create `modules/archive-bucket/main.tf`:

```hcl
terraform {
  required_version = "~> 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
}

# Object Lock is enabled here and can never be disabled afterward.
resource "aws_s3_bucket" "archive" {
  bucket              = var.bucket_name
  object_lock_enabled = true
  tags                = var.tags
}

resource "aws_s3_bucket_versioning" "archive" {
  bucket = aws_s3_bucket.archive.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Deliberately declared with count = 0.
#
# Spec 4.2: setting a bucket default retention would (a) require a
# Content-MD5 or checksum header on every upload, and (b) lock failed
# partial snapshots for 180 days as unremovable garbage. Retention is
# instead applied by the pipeline after verification succeeds.
#
# The resource is declared so the test suite can assert its absence, and so
# that a future engineer adding a rule has to delete this comment first.
resource "aws_s3_bucket_object_lock_configuration" "archive" {
  count  = 0
  bucket = aws_s3_bucket.archive.id
}

# Also declared with count = 0.
#
# Spec 2.3: in an Object Lock bucket, an Expiration action adds a delete
# marker rather than freeing storage, and S3 takes no action on noncurrent
# versions that have Object Lock applied. A lifecycle rule here would hide
# snapshots while billing for every byte, indefinitely. Cleanup is done by
# explicit DeleteObjectVersion behind a three-condition gate.
resource "aws_s3_bucket_lifecycle_configuration" "archive" {
  count  = 0
  bucket = aws_s3_bucket.archive.id
}

resource "aws_s3_bucket_public_access_block" "archive" {
  bucket                  = aws_s3_bucket.archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "archive" {
  bucket = aws_s3_bucket.archive.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# SSE-S3 rather than KMS: Object Lock does not protect against losing a KMS
# key, and a CMK would add per-request cost across ~51 TB in exchange for
# control this archive does not need.
#
# trivy AVD-AWS-0132 ("S3 encryption should use Customer Managed Keys") is the
# generic form of the advice this comment deliberately declines. Suppressed
# rather than silenced globally, so the exception is visible at the resource
# it applies to and a NEW unencrypted bucket elsewhere would still fail.
#trivy:ignore:AVD-AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "archive" {
  bucket = aws_s3_bucket.archive.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_logging" "archive" {
  bucket        = aws_s3_bucket.archive.id
  target_bucket = var.log_bucket_id
  target_prefix = var.log_prefix
}

locals {
  snapshot_prefix = "snapshots/"

  # Constructed from the name rather than read from the resource, so the
  # bucket policy in policy.tf renders to fully-known JSON at plan time and
  # its deny statements can be asserted without applying anything.
  bucket_arn = "arn:aws:s3:::${var.bucket_name}"
}
```

Create `modules/archive-bucket/outputs.tf`:

```hcl
output "bucket_id" {
  value       = aws_s3_bucket.archive.id
  description = "Name of the archive bucket."
}

output "bucket_arn" {
  value       = aws_s3_bucket.archive.arn
  description = "ARN of the archive bucket."
}

output "snapshot_prefix" {
  value       = local.snapshot_prefix
  description = "Prefix under which dated snapshots are written."
}
```

- [ ] **Step 4: Run the test to verify it passes**

```bash
cd modules/archive-bucket && tofu init && tofu test
```

Expected: `Success! 10 passed, 0 failed.`

- [ ] **Step 5: Prove the no-default-retention guard fires**

```bash
cd modules/archive-bucket && sed -i.bak 's/^  count  = 0$/  count  = 1/' main.tf && tofu test; mv main.tf.bak main.tf
```

Expected: FAIL on `the archive must NOT set a bucket default retention rule` and on the lifecycle assertion. Then restore and re-run:

```bash
cd modules/archive-bucket && tofu test
```

Expected: `Success! 5 passed`.

- [ ] **Step 6: Commit**

```bash
git add modules/archive-bucket/
git commit -m "feat: add archive-bucket module with Object Lock enabled

Object Lock COMPLIANCE with versioning, SSE-S3 with bucket keys, full
public access block, bucket-owner-enforced ownership, and access logging
to the separate log bucket.

Two resources are deliberately declared with count = 0 so their absence
is testable and so a future engineer must delete the explanatory comment
before adding either:

- aws_s3_bucket_object_lock_configuration: a bucket default retention
  would require a checksum header on every upload and would lock failed
  partial snapshots for 180 days.
- aws_s3_bucket_lifecycle_configuration: in an Object Lock bucket,
  expiration only adds delete markers while billing continues.

Guards verified by flipping both counts to 1 and confirming failure."
```

---

## Task 5: Archive bucket — deny statements

Three denies, each tested independently so a regression in one cannot hide behind another.

**Files:**
- Create: `modules/archive-bucket/policy.tf`
- Test: `modules/archive-bucket/tests/policy.tftest.hcl`

**Interfaces:**
- Consumes: `aws_s3_bucket.archive`, `var.cleanup_role_arn`, `var.max_retention_days` from Task 4.
- Produces: `aws_s3_bucket_policy.archive`. No new module outputs.

- [ ] **Step 1: Write the failing test**

Create `modules/archive-bucket/tests/policy.tftest.hcl`:

```hcl
# Real provider, deliberately not mock_provider.
#
# mock_provider fakes data-source outputs: a policy document's `json` comes
# back as a random string like "rFE6Ce1A", so every policy assertion fails.
# A real provider computes aws_iam_policy_document client-side with no API
# call, so the JSON is genuine. Static dummy keys plus the three skips stop
# the provider contacting AWS at configure time.
#
# Verified: passes with an empty HOME and no AWS_* environment variables.
provider "aws" {
  region                      = "us-west-2"
  access_key                  = "testonly"
  secret_key                  = "testonly"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variables {
  bucket_name      = "example-cloud-hub-archive"
  log_bucket_id    = "example-archive-logs"
  log_prefix       = "archive-access-logs/"
  cleanup_role_arn = "arn:aws:iam::123456789012:role/cloud-hub-backup-cleanup"
}

run "exactly_three_denies_with_expected_sids" {
  command = plan

  assert {
    condition = length([
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement : s
      if s.Effect == "Deny"
    ]) == 3
    error_message = "expected exactly three deny statements and no more"
  }

  assert {
    condition = toset([
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement : s.Sid
      ]) == toset([
      "DenyExcessiveRetention",
      "DenyDeleteExceptCleanupRole",
      "DenyInsecureTransport",
    ])
    error_message = "deny statement SIDs do not match the three expected"
  }
}

run "retention_cap_is_exactly_the_configured_ceiling" {
  command = plan

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement :
      s.Condition.NumericGreaterThan["s3:object-lock-remaining-retention-days"]
      if s.Sid == "DenyExcessiveRetention"
    ][0] == "200"
    error_message = "retention cap must be exactly max_retention_days"
  }

  # A single-action statement renders Action as a string, not a list.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement :
      s.Action if s.Sid == "DenyExcessiveRetention"
    ][0] == "s3:PutObjectRetention"
    error_message = "the retention cap must deny s3:PutObjectRetention"
  }
}

run "deletes_denied_except_cleanup_role" {
  command = plan

  # Two actions, so Action renders as a list here.
  assert {
    condition = toset([
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement :
      s.Action if s.Sid == "DenyDeleteExceptCleanupRole"
    ][0]) == toset(["s3:DeleteObject", "s3:DeleteObjectVersion"])
    error_message = "both delete actions must be denied"
  }

  # ArnNotEquals on aws:PrincipalArn, rather than NotPrincipal, which is
  # notoriously easy to get wrong.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement :
      s.Condition.ArnNotEquals["aws:PrincipalArn"]
      if s.Sid == "DenyDeleteExceptCleanupRole"
    ][0] == "arn:aws:iam::123456789012:role/cloud-hub-backup-cleanup"
    error_message = "the cleanup role must be the only exempted principal"
  }
}

run "insecure_transport_denied" {
  command = plan

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement :
      tostring(s.Condition.Bool["aws:SecureTransport"])
      if s.Sid == "DenyInsecureTransport"
    ][0] == "false"
    error_message = "non-TLS access must be denied"
  }
}

# Until this run existed, no assertion in this file looked at a Resource at
# all. Every check above selects a statement by Sid and then inspects its
# actions or conditions, so the policy could have named the wrong bucket
# entirely -- or dropped the "/*" object suffix, which turns an object-level
# deny into a bucket-level one that matches no object request -- and the whole
# suite would still have passed. On a policy whose job is to keep ~51 TB from
# being deleted or over-retained, that is the assertion most worth having.
#
# Literal ARNs built from the `bucket_name` variable at the top of this file,
# not interpolated from it: interpolating would make the expectation track any
# change to local.bucket_arn's construction, which is exactly the mistake being
# guarded against.
run "every_statement_is_scoped_to_this_bucket" {
  command = plan

  # Object-level: retention is set per object, so a bucket-ARN-only resource
  # here would match nothing and the retention cap would be inert.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement :
      s.Resource if s.Sid == "DenyExcessiveRetention"
    ][0] == "arn:aws:s3:::example-cloud-hub-archive/*"
    error_message = "the retention cap must be scoped to the objects of this bucket, with the /* suffix"
  }

  # Object-level for the same reason: s3:DeleteObject and
  # s3:DeleteObjectVersion are authorised against the object ARN.
  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement :
      s.Resource if s.Sid == "DenyDeleteExceptCleanupRole"
    ][0] == "arn:aws:s3:::example-cloud-hub-archive/*"
    error_message = "the delete deny must be scoped to the objects of this bucket, with the /* suffix"
  }

  # Both ARNs here, and this is the one statement where that matters: it denies
  # s3:* over plaintext, which includes bucket-level calls such as
  # GetBucketPolicy as well as object-level ones. Dropping the bare bucket ARN
  # would leave bucket-level requests reachable over HTTP. toset() because a
  # two-element Resource renders as a JSON list whose order is not guaranteed.
  assert {
    condition = toset([
      for s in jsondecode(data.aws_iam_policy_document.archive.json).Statement :
      s.Resource if s.Sid == "DenyInsecureTransport"
      ][0]) == toset([
      "arn:aws:s3:::example-cloud-hub-archive",
      "arn:aws:s3:::example-cloud-hub-archive/*",
    ])
    error_message = "the insecure-transport deny must cover both the bucket and its objects"
  }
}
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
cd modules/archive-bucket && tofu test
```

Expected: FAIL — `data.aws_iam_policy_document.archive` does not exist.

- [ ] **Step 3: Write the implementation**

Create `modules/archive-bucket/policy.tf`:

```hcl
data "aws_iam_policy_document" "archive" {
  # Guard rail against irreversible misconfiguration. COMPLIANCE retention
  # cannot be shortened or removed by anyone, including the root user, so a
  # typo turning 180 into 1800 would lock ~51 TB for five years. This deny
  # makes such a request fail rather than succeed permanently.
  statement {
    sid    = "DenyExcessiveRetention"
    effect = "Deny"

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    actions   = ["s3:PutObjectRetention"]
    resources = ["${local.bucket_arn}/*"]

    condition {
      test     = "NumericGreaterThan"
      variable = "s3:object-lock-remaining-retention-days"
      values   = [tostring(var.max_retention_days)]
    }
  }

  # Only the cleanup role may remove versions. aws:PrincipalArn resolves to
  # the role ARN for assumed-role sessions, so this covers every session of
  # that role without enumerating them.
  statement {
    sid    = "DenyDeleteExceptCleanupRole"
    effect = "Deny"

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    actions = [
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
    ]

    resources = ["${local.bucket_arn}/*"]

    condition {
      test     = "ArnNotEquals"
      variable = "aws:PrincipalArn"
      values   = [var.cleanup_role_arn]
    }
  }

  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    actions   = ["s3:*"]
    resources = [local.bucket_arn, "${local.bucket_arn}/*"]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "archive" {
  bucket = aws_s3_bucket.archive.id
  policy = data.aws_iam_policy_document.archive.json

  # Attach only once the bucket is closed to the public.
  depends_on = [aws_s3_bucket_public_access_block.archive]
}
```

- [ ] **Step 4: Run the tests to verify they pass**

```bash
cd modules/archive-bucket && tofu test
```

Expected: `Success! 9 passed, 0 failed.` (5 from `bucket.tftest.hcl`, 4 from `policy.tftest.hcl`.)

- [ ] **Step 5: Commit**

```bash
git add modules/archive-bucket/policy.tf modules/archive-bucket/tests/policy.tftest.hcl
git commit -m "feat: add archive bucket deny statements

Three denies, each independently tested:

- DenyExcessiveRetention caps s3:object-lock-remaining-retention-days at
  max_retention_days. COMPLIANCE retention is irreversible, so a typo
  would otherwise lock ~51 TB for years with no recourse.
- DenyDeleteExceptCleanupRole permits version deletion only from the
  cleanup role, using ArnNotEquals on aws:PrincipalArn rather than
  NotPrincipal.
- DenyInsecureTransport rejects non-TLS requests.

The policy depends_on the public access block so it is never attached to
a bucket that is still open."
```

---

## Task 6: Source credential container

Creates the Secrets Manager secret **without ever creating a version**, so no credential can enter OpenTofu state. Task 1's safety suite already forbids `aws_secretsmanager_secret_version` repo-wide; this task supplies the correct pattern and the documentation an operator needs.

**Files:**
- Create: `modules/archive-bucket/secrets.tf`
- Test: `modules/archive-bucket/tests/secrets.tftest.hcl`

**Interfaces:**
- Consumes: nothing new.
- Produces: output `source_credentials_secret_arn` (`string`) and `source_credentials_secret_name` (`string`), consumed by Plan 2's runner role. Secret name is `cloud-hub-backup/source-credentials`.

- [ ] **Step 1: Write the failing test**

Create `modules/archive-bucket/tests/secrets.tftest.hcl`:

```hcl
# Real provider, deliberately not mock_provider.
#
# mock_provider fakes data-source outputs: a policy document's `json` comes
# back as a random string like "rFE6Ce1A", so every policy assertion fails.
# A real provider computes aws_iam_policy_document client-side with no API
# call, so the JSON is genuine. Static dummy keys plus the three skips stop
# the provider contacting AWS at configure time.
#
# Verified: passes with an empty HOME and no AWS_* environment variables.
provider "aws" {
  region                      = "us-west-2"
  access_key                  = "testonly"
  secret_key                  = "testonly"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variables {
  bucket_name      = "example-cloud-hub-archive"
  log_bucket_id    = "example-archive-logs"
  log_prefix       = "archive-access-logs/"
  cleanup_role_arn = "arn:aws:iam::123456789012:role/cloud-hub-backup-cleanup"
}

run "secret_container_exists_without_a_value" {
  command = plan

  assert {
    condition     = aws_secretsmanager_secret.source_credentials.name == "cloud-hub-backup/source-credentials"
    error_message = "secret must use the agreed name so the runbook stays accurate"
  }

  # Recovery window of zero would make an accidental delete unrecoverable;
  # a long window means a recreate fails with "already scheduled for deletion".
  assert {
    condition     = aws_secretsmanager_secret.source_credentials.recovery_window_in_days == 7
    error_message = "recovery window should be 7 days"
  }
}
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
cd modules/archive-bucket && tofu test
```

Expected: FAIL — `aws_secretsmanager_secret.source_credentials` does not exist.

- [ ] **Step 3: Write the implementation**

Create `modules/archive-bucket/secrets.tf`:

```hcl
# Container only. There is deliberately no aws_secretsmanager_secret_version
# resource here, and that resource type is forbidden repo-wide by
# tests/test_repo_safety.py.
#
# OpenTofu records resource attributes in state. Creating a version through
# OpenTofu would write 2i2c's credentials into the state file, which lives in
# a bucket shared across projects. Instead the operator writes the value
# out-of-band immediately before each run:
#
#   aws secretsmanager put-secret-value \
#     --secret-id cloud-hub-backup/source-credentials \
#     --secret-string "$(cat <<'JSON'
#   {"aws_access_key_id":"...","aws_secret_access_key":"...","aws_session_token":"..."}
#   JSON
#   )"
#
# OpenTofu never sees the value, so it never enters state.
#
# trivy AVD-AWS-0098 ("Secrets Manager should use customer managed keys")
# wants a CMK here. Declined for the same reason as the archive bucket's
# SSE-S3 choice: the default aws/secretsmanager key already encrypts the
# value at rest, and a CMK would add a key whose loss or policy mistake is a
# new way to lose access to a credential that is rewritten out-of-band before
# every run anyway. The threat this module actually guards against is the
# value reaching OpenTofu state, which is handled above.
#trivy:ignore:AVD-AWS-0098
resource "aws_secretsmanager_secret" "source_credentials" {
  name        = "cloud-hub-backup/source-credentials"
  description = "Temporary read credentials for the 2i2c source account. Value set out-of-band, never by OpenTofu."

  recovery_window_in_days = 7

  tags = var.tags
}
```

Append to `modules/archive-bucket/outputs.tf`:

```hcl
output "source_credentials_secret_arn" {
  value       = aws_secretsmanager_secret.source_credentials.arn
  description = "ARN of the credential container. The value is set out-of-band, never by OpenTofu."
}

output "source_credentials_secret_name" {
  value       = aws_secretsmanager_secret.source_credentials.name
  description = "Secret name, referenced by the runbook's put-secret-value command."
}
```

- [ ] **Step 4: Run the tests to verify they pass**

```bash
cd modules/archive-bucket && tofu test
```

Expected: `Success! 11 passed, 0 failed.`

- [ ] **Step 5: Confirm the forbidden-resource guard actually fires**

```bash
cat >> modules/archive-bucket/secrets.tf <<'EOF'
resource "aws_secretsmanager_secret_version" "bad" {
  secret_id = aws_secretsmanager_secret.source_credentials.id
}
EOF
git add modules/archive-bucket/secrets.tf
python3 -m pytest tests/test_repo_safety.py::test_no_forbidden_resource_types -v
```

Expected: FAIL, naming `modules/archive-bucket/secrets.tf: forbidden resource aws_secretsmanager_secret_version`.

The appended block deliberately omits a value assignment. The forbidden-resource check keys on the resource *type*, which is the durable signal — a later engineer could add the value in a second commit, and the type alone is enough to reject it. Now revert:

```bash
git checkout modules/archive-bucket/secrets.tf 2>/dev/null || true
python3 -m pytest tests/test_repo_safety.py -v
```

Expected: all pass. If `git checkout` cannot restore it (the file is new and unstaged), manually delete the appended block.

- [ ] **Step 6: Commit**

```bash
git add modules/archive-bucket/secrets.tf modules/archive-bucket/outputs.tf modules/archive-bucket/tests/secrets.tftest.hcl
git commit -m "feat: add source credential container with no value in state

Creates the Secrets Manager secret without any version resource, so
2i2c's credentials never enter OpenTofu state. The put-secret-value
command an operator runs before each snapshot is documented inline.

Verified the repo safety suite catches a violation by appending an
aws_secretsmanager_secret_version resource and confirming two tests
fail."
```

---

## Task 7: Observability module

An empty archive is the failure that matters most, and S3's daily storage metrics detect it for free without any pipeline having run yet.

**Files:**
- Create: `modules/observability/main.tf`
- Create: `modules/observability/variables.tf`
- Create: `modules/observability/outputs.tf`
- Test: `modules/observability/tests/alarms.tftest.hcl`

**Interfaces:**
- Consumes: `bucket_id` from `modules/archive-bucket` (Task 4).
- Produces: output `alert_topic_arn` (`string`), consumed by Plan 2's Step Functions failure paths.
- Input variables: `archive_bucket_id` (`string`), `alert_email` (`string`, default `""`), `slack_workspace_id` (`string`, default `""`), `slack_channel_id` (`string`, default `""`). At least one channel must be configured; a `precondition` enforces it.

- [ ] **Step 1: Write the failing test**

Create `modules/observability/tests/alarms.tftest.hcl`:

```hcl
# Real provider, deliberately not mock_provider.
#
# mock_provider fakes data-source outputs: a policy document's `json` comes
# back as a random string like "rFE6Ce1A", so every policy assertion fails.
# A real provider computes aws_iam_policy_document client-side with no API
# call, so the JSON is genuine. Static dummy keys plus the three skips stop
# the provider contacting AWS at configure time.
#
# Verified: passes with an empty HOME and no AWS_* environment variables.
provider "aws" {
  region                      = "us-west-2"
  access_key                  = "testonly"
  secret_key                  = "testonly"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variables {
  archive_bucket_id = "example-cloud-hub-archive"
  alert_email       = "alerts@example.org"
}

run "empty_archive_alarm_is_correct" {
  command = plan

  assert {
    condition     = aws_cloudwatch_metric_alarm.archive_empty.metric_name == "NumberOfObjects"
    error_message = "empty-archive alarm must watch NumberOfObjects"
  }

  assert {
    condition     = aws_cloudwatch_metric_alarm.archive_empty.comparison_operator == "LessThanThreshold"
    error_message = "alarm must fire when the object count falls below the threshold"
  }

  assert {
    condition     = aws_cloudwatch_metric_alarm.archive_empty.threshold == 1
    error_message = "an archive with fewer than 1 object is empty"
  }

  # S3 daily storage metrics arrive once per day, so the period must be a day.
  assert {
    condition     = aws_cloudwatch_metric_alarm.archive_empty.period == 86400
    error_message = "S3 storage metrics are daily; period must be 86400"
  }

  # Missing data must alarm. Treating it as ignore would hide a bucket that
  # has stopped reporting entirely.
  assert {
    condition     = aws_cloudwatch_metric_alarm.archive_empty.treat_missing_data == "breaching"
    error_message = "missing data must be treated as breaching, not ignored"
  }
}

run "alarm_notifies_the_topic" {
  command = plan

  # aws_sns_topic.alerts.arn cannot be known until apply. The AWS provider
  # SDK marks a whole TypeSet attribute (alarm_actions here) as unknown the
  # instant any one element is unknown, so length() has nothing to evaluate
  # against a real, un-applied topic. override_resource (not mock_provider)
  # supplies a concrete ARN for this one resource so the assertion is
  # evaluable, while the alarm itself and every other resource in the plan
  # still go through the real, un-mocked provider.
  override_resource {
    target = aws_sns_topic.alerts
    values = {
      arn = "arn:aws:sns:us-west-2:123456789012:cloud-hub-backup-alerts"
    }
  }

  assert {
    condition     = length(aws_cloudwatch_metric_alarm.archive_empty.alarm_actions) == 1
    error_message = "alarm must publish to the alert topic"
  }

  assert {
    condition     = aws_sns_topic_subscription.email[0].protocol == "email"
    error_message = "an email subscription is the credential-free notification path"
  }
}

run "chatbot_is_optional" {
  command = plan

  # Slack IDs are unset here, so no Chatbot resource should be planned.
  assert {
    condition     = length(aws_chatbot_slack_channel_configuration.alerts) == 0
    error_message = "Chatbot must only be created when Slack IDs are supplied"
  }
}

run "slack_channel_is_planned_when_configured" {
  command = plan

  variables {
    archive_bucket_id  = "example-cloud-hub-archive"
    alert_email        = ""
    slack_workspace_id = "T0123456"
    slack_channel_id   = "C0123456"
    chatbot_role_arn   = "arn:aws:iam::123456789012:role/cloud-hub-backup-chatbot"
  }

  # Slack alone satisfies the channel precondition, so the plan succeeds and
  # Chatbot is planned even though no email address was supplied.
  assert {
    condition     = length(aws_chatbot_slack_channel_configuration.alerts) == 1
    error_message = "Chatbot must be planned when both Slack IDs are supplied"
  }

  # The role is created by bootstrap/ and passed in. This module must use the
  # ARN it was given -- it used to create the role itself, which CI can never
  # do, since the apply role holds no IAM write action.
  assert {
    condition     = aws_chatbot_slack_channel_configuration.alerts[0].iam_role_arn == "arn:aws:iam::123456789012:role/cloud-hub-backup-chatbot"
    error_message = "the Chatbot configuration must use the role ARN supplied by the caller, not one this module creates"
  }

  assert {
    condition     = length(aws_sns_topic_subscription.email) == 0
    error_message = "no email subscription should be planned without alert_email"
  }
}

# Slack IDs alone are not a working Slack channel. The IAM role Chatbot
# assumes is created by bootstrap/ (enable_chatbot = true), because ci_apply
# holds no IAM write action and so can never create a role. If an operator
# sets the Slack IDs but bootstrap was applied without enable_chatbot, this
# module must NOT plan a Chatbot binding: iam_role_arn would be empty, and the
# apply would fail partway through on a configuration that planned cleanly.
run "chatbot_is_not_planned_without_a_role_arn" {
  command = plan

  variables {
    archive_bucket_id  = "example-cloud-hub-archive"
    alert_email        = "alerts@example.org"
    slack_workspace_id = "T0123456"
    slack_channel_id   = "C0123456"
    chatbot_role_arn   = ""
  }

  assert {
    condition     = length(aws_chatbot_slack_channel_configuration.alerts) == 0
    error_message = "Slack IDs without a chatbot_role_arn must not plan a Chatbot configuration; the role comes from bootstrap/, which CI cannot create"
  }

  # The email channel is unaffected -- this is a Chatbot gate, not a
  # module-wide one. Without this the assertion above would also pass if the
  # whole plan had quietly collapsed to nothing.
  assert {
    condition     = length(aws_sns_topic_subscription.email) == 1
    error_message = "the email subscription must still be planned; only Chatbot is gated on the role ARN"
  }
}

# The same configuration with no email is a topic with zero delivery paths --
# the exact state the alert-channel precondition exists to prevent. It is
# caught only because the precondition tests local.chatbot_enabled (which
# includes the role ARN) rather than the two Slack IDs on their own.
run "slack_without_a_role_arn_is_not_a_configured_channel" {
  command = plan

  variables {
    archive_bucket_id  = "example-cloud-hub-archive"
    alert_email        = ""
    slack_workspace_id = "T0123456"
    slack_channel_id   = "C0123456"
    chatbot_role_arn   = ""
  }

  expect_failures = [aws_sns_topic.alerts]
}

# The precondition lives on aws_sns_topic.alerts (an unconditional resource)
# precisely so it is evaluated even when the email subscription's count is 0.
# Placing it on the count-gated subscription instead would make it inert in
# exactly this case, letting a no-channel configuration ship silently.
run "no_channel_configured_fails_the_plan" {
  command = plan

  variables {
    archive_bucket_id  = "example-cloud-hub-archive"
    alert_email        = ""
    slack_workspace_id = ""
    slack_channel_id   = ""
  }

  expect_failures = [aws_sns_topic.alerts]
}
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
cd modules/observability && tofu init && tofu test
```

Expected: FAIL — no configuration exists.

- [ ] **Step 3: Write the implementation**

Create `modules/observability/variables.tf`:

```hcl
variable "archive_bucket_id" {
  type        = string
  description = "Archive bucket to monitor."
}

variable "alert_email" {
  type        = string
  description = <<-EOT
    Address subscribed to the alert topic. Optional: leave empty to use Slack
    alone. When set, AWS emails a confirmation link that someone must click —
    until then the subscription sits in PendingConfirmation and every alarm
    goes nowhere, silently.
  EOT
  default     = ""
}

variable "slack_workspace_id" {
  type        = string
  description = <<-EOT
    AWS Chatbot Slack workspace ID. Not a credential. Leave empty to skip
    Chatbot entirely. The workspace must first be authorized once in the
    AWS console, which cannot be automated.
  EOT
  default     = ""
}

variable "slack_channel_id" {
  type        = string
  description = "Slack channel ID to post alerts into. Not a credential."
  default     = ""
}

variable "chatbot_role_arn" {
  type        = string
  description = <<-EOT
    ARN of the IAM role AWS Chatbot assumes to render alarm context. Created
    by bootstrap/ (enable_chatbot = true), not by this module: the apply role
    holds no IAM write action, so a role declared here could never be created
    by CI.

    Chatbot is configured only when this is set AND both Slack IDs are set.
    Leaving it empty with Slack IDs present does not half-configure Chatbot --
    it counts as no Slack channel at all, which the alert-channel precondition
    then reports.
  EOT
  default     = ""
}

variable "tags" {
  type        = map(string)
  description = "Tags applied to created resources."
  default     = {}
}
```

Create `modules/observability/main.tf`:

```hcl
terraform {
  required_version = "~> 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
}

locals {
  # The role ARN is part of the condition, not an afterthought. Chatbot cannot
  # be created without a role, and the role is created by bootstrap/, not
  # here -- so Slack IDs with no role ARN is an incomplete configuration, and
  # planning a Chatbot binding against an empty iam_role_arn would fail at
  # apply. Treating it as "Slack is not configured" makes the precondition
  # below catch it as a missing channel instead.
  chatbot_enabled = var.slack_workspace_id != "" && var.slack_channel_id != "" && var.chatbot_role_arn != ""
}

# trivy AVD-AWS-0095 ("Unencrypted SNS topic") wants kms_master_key_id set.
# Declined, and the reason is not only that alarm notifications carry no
# secrets -- an alarm name, a state transition and a threshold. SSE on SNS
# needs a customer-managed key, because the AWS-managed alias/aws/sns key has
# no policy hook for other services, and both publishers here are services:
# CloudWatch alarms and, downstream, Chatbot. Getting that key policy wrong
# makes SNS reject the publish silently, which for an ALERT topic means the
# failure mode is "no alert ever arrives" -- the exact silent state the
# precondition below exists to prevent. Adding the key is a design change for
# the owner to weigh, not a lint fix.
#trivy:ignore:AVD-AWS-0095
resource "aws_sns_topic" "alerts" {
  name = "cloud-hub-backup-alerts"
  tags = var.tags

  # An alert topic with no subscriber is worse than no topic: it looks
  # configured while every alarm goes nowhere. This precondition must live on
  # an unconditional resource -- on the count-gated email subscription it is
  # never evaluated in the one case that matters (count = 0 skips the
  # resource, and its lifecycle block, entirely).
  #
  # It tests local.chatbot_enabled rather than the Slack IDs alone, so that
  # Slack IDs supplied without a chatbot_role_arn are reported here as a
  # missing channel. Testing the IDs alone would let that configuration plan
  # and apply cleanly with zero delivery paths -- precisely the silent state
  # this precondition exists to prevent.
  lifecycle {
    precondition {
      condition     = var.alert_email != "" || local.chatbot_enabled
      error_message = "Configure at least one alert channel: alert_email, or all three of slack_workspace_id, slack_channel_id and chatbot_role_arn (the role comes from bootstrap/, applied with enable_chatbot = true)."
    }
  }
}

resource "aws_sns_topic_subscription" "email" {
  count = var.alert_email != "" ? 1 : 0

  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# An empty archive is the highest-severity failure. S3 daily storage metrics
# are free and require no pipeline to have run, so this alarm is meaningful
# from the moment the bucket exists.
resource "aws_cloudwatch_metric_alarm" "archive_empty" {
  alarm_name          = "cloud-hub-backup-archive-empty"
  alarm_description   = "The archive bucket holds fewer than one object. There may be no backup."
  namespace           = "AWS/S3"
  metric_name         = "NumberOfObjects"
  statistic           = "Average"
  period              = 86400
  evaluation_periods  = 1
  comparison_operator = "LessThanThreshold"
  threshold           = 1

  # Breaching, not missing: a bucket that stops reporting is also a problem.
  treat_missing_data = "breaching"

  dimensions = {
    BucketName  = var.archive_bucket_id
    StorageType = "AllStorageTypes"
  }

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]

  tags = var.tags
}

# Requires a one-time Slack OAuth authorization in the AWS console. Both IDs
# are identifiers, not credentials, so they are safe in a public repo.
#
# The IAM role this passes to Chatbot is NOT created here. It used to be, and
# that was a defect: the apply role holds no IAM write action at all
# (bootstrap owns all IAM), so a CI-driven apply of a root using this module
# with Slack enabled failed with AccessDenied on iam:CreateRole. The role is
# declared in bootstrap/main.tf and its ARN is passed in.
resource "aws_chatbot_slack_channel_configuration" "alerts" {
  count = local.chatbot_enabled ? 1 : 0

  configuration_name = "cloud-hub-backup-alerts"
  slack_team_id      = var.slack_workspace_id
  slack_channel_id   = var.slack_channel_id
  iam_role_arn       = var.chatbot_role_arn
  sns_topic_arns     = [aws_sns_topic.alerts.arn]

  tags = var.tags
}
```

Create `modules/observability/outputs.tf`:

```hcl
output "alert_topic_arn" {
  value       = aws_sns_topic.alerts.arn
  description = "Topic for alarms and, in Plan 2, workflow failure notifications."
}
```

- [ ] **Step 4: Run the tests to verify they pass**

```bash
cd modules/observability && tofu init && tofu test
```

Expected: `Success! 10 passed, 0 failed.`

- [ ] **Step 5: Commit**

```bash
git add modules/observability/
git commit -m "feat: add observability module with empty-archive alarm

Watches the free daily S3 NumberOfObjects metric and fires when the
archive holds fewer than one object, treating missing data as breaching
so a bucket that stops reporting also alerts.

Notification goes to SNS with an email subscription, which needs no
credential. Chatbot is optional and only planned when a Slack workspace
and channel ID are supplied; both are identifiers rather than secrets,
so there is no webhook URL to protect."
```

---

## Task 8: Compose and apply

Wires the modules together, applies for real, and verifies the live bucket rather than trusting the plan.

**Files:**
- Create: `envs/prod/main.tf`
- Create: `envs/prod/backend.tf`
- Create: `envs/prod/variables.tf`
- Create: `envs/prod/outputs.tf`
- Create: `envs/prod/terraform.tfvars.example`
- Create: `docs/bootstrap.md`

**Interfaces:**
- Consumes: all three modules and the `bootstrap/` outputs.
- Produces: a live archive bucket. Plan 2 consumes `envs/prod` outputs `archive_bucket_id`, `snapshot_prefix`, `source_credentials_secret_name`, `alert_topic_arn`.

- [ ] **Step 1: Write the root module**

Create `envs/prod/backend.tf`:

```hcl
terraform {
  # use_lockfile enables S3-native state locking via conditional writes.
  # No DynamoDB table is required, and none exists in this account.
  backend "s3" {
    bucket       = "reflective-opentofu-state"
    key          = "cloud-hub-bucket-backup/prod.tfstate"
    region       = "us-west-2"
    encrypt      = true
    use_lockfile = true
  }
}
```

Create `envs/prod/variables.tf`:

```hcl
variable "aws_region" {
  type        = string
  description = "Must match the source buckets' region for zero-cost transfer."
  default     = "us-west-2"

  validation {
    condition     = var.aws_region == "us-west-2"
    error_message = "The source buckets are in us-west-2; a different region would incur cross-region transfer charges."
  }
}

variable "account_id" {
  type        = string
  description = "Backup account ID. Supplied via a gitignored tfvars file; never committed."

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account ID."
  }
}

variable "archive_bucket_name" {
  type        = string
  description = "Globally unique name for the archive bucket."
  default     = "reflective-cloud-hub-archive"

  validation {
    # A real S3 bucket name check, not just a length floor: 3-63 characters,
    # lowercase letters, digits, hyphens and dots only, starting and ending
    # alphanumeric. An empty string -- what GitHub Actions produces for an
    # UNSET vars.* reference, which then OVERRIDES this default rather than
    # falling back to it -- fails this same regex, so the likely real-world
    # trigger is named explicitly in the error below rather than left for
    # whoever hits it to reverse-engineer.
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.archive_bucket_name))
    error_message = "archive_bucket_name must be a valid S3 bucket name: 3-63 characters, lowercase letters, digits, hyphens and dots only, starting and ending with a letter or digit. An empty value here almost always means the ARCHIVE_BUCKET_NAME repository variable is unset in GitHub Actions -- an unset vars.* expands to \"\", which OVERRIDES this variable's default instead of falling back to it."
  }
}

variable "alert_email" {
  type        = string
  description = "Address subscribed to the alert topic. Optional when Slack is configured."
  default     = ""
}

variable "slack_workspace_id" {
  type        = string
  description = "AWS Chatbot Slack workspace ID, or empty to skip Chatbot."
  default     = ""
}

variable "slack_channel_id" {
  type        = string
  description = "Slack channel ID, or empty to skip Chatbot."
  default     = ""
}
```

Create `envs/prod/main.tf`:

```hcl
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

  default_tags {
    tags = {
      Project   = "cloud-hub-bucket-backup"
      ManagedBy = "opentofu"
    }
  }
}

locals {
  log_bucket_name = "${var.archive_bucket_name}-logs"

  # The cleanup role is created by Plan 2. Its ARN is deterministic from the
  # account ID, so the archive bucket policy can reference it before the role
  # exists. An IAM ARN in a bucket policy does not require the principal to
  # exist at apply time.
  cleanup_role_arn = "arn:aws:iam::${var.account_id}:role/cloud-hub-backup-cleanup"

  # The Chatbot service role is created by bootstrap/, applied by an
  # administrator with enable_chatbot = true. It cannot be created from here:
  # the apply role holds no IAM write action, so CI would fail on
  # iam:CreateRole. Constructed from account_id for the same reason as
  # cleanup_role_arn above -- the name is fixed, so a cross-root data source
  # or remote state lookup would buy nothing and couple two roots at plan
  # time.
  #
  # Passed unconditionally. When the Slack IDs are empty the observability
  # module's own gate turns Chatbot off regardless, so a second condition here
  # would only add a place for the two to disagree.
  chatbot_role_arn = "arn:aws:iam::${var.account_id}:role/cloud-hub-backup-chatbot"
}

module "log_bucket" {
  source = "../../modules/log-bucket"

  bucket_name        = local.log_bucket_name
  source_bucket_name = var.archive_bucket_name
  account_id         = var.account_id
}

module "archive_bucket" {
  source = "../../modules/archive-bucket"

  bucket_name      = var.archive_bucket_name
  log_bucket_id    = module.log_bucket.bucket_id
  log_prefix       = module.log_bucket.log_prefix
  cleanup_role_arn = local.cleanup_role_arn
}

module "observability" {
  source = "../../modules/observability"

  archive_bucket_id  = module.archive_bucket.bucket_id
  alert_email        = var.alert_email
  slack_workspace_id = var.slack_workspace_id
  slack_channel_id   = var.slack_channel_id
  chatbot_role_arn   = local.chatbot_role_arn
}
```

Create `envs/prod/outputs.tf`:

```hcl
output "archive_bucket_id" {
  value       = module.archive_bucket.bucket_id
  description = "Archive bucket name, consumed by the Plan 2 pipeline."
}

output "snapshot_prefix" {
  value       = module.archive_bucket.snapshot_prefix
  description = "Prefix under which dated snapshots are written."
}

output "source_credentials_secret_name" {
  value       = module.archive_bucket.source_credentials_secret_name
  description = "Secret the operator populates before each run."
}

output "alert_topic_arn" {
  value       = module.observability.alert_topic_arn
  description = "Topic for alarms and workflow failures."
}
```

Create `envs/prod/terraform.tfvars.example`:

```hcl
# Copy to terraform.tfvars, which is gitignored, and fill in real values.
# Never commit terraform.tfvars.

account_id = "123456789012"

# Must match the -var archive_bucket_name passed to bootstrap. CI's S3
# allowlist and the archive-immutability Deny are scoped from BOOTSTRAP's
# copy of this value, so setting it only here silently points those
# permissions at the wrong bucket. See docs/bootstrap.md step 2.
archive_bucket_name = "reflective-cloud-hub-archive"

# Slack is the primary alert channel for this project. Both IDs are
# identifiers, not credentials, so they are safe here — but the workspace must
# be authorized once in the AWS console first (see docs/bootstrap.md step 4),
# and bootstrap must have been applied with enable_chatbot=true so the Chatbot
# service role exists. Without that role the plan still succeeds — the role ARN
# is built from account_id, so it is never empty — and the APPLY fails on
# iam:PassRole/AccessDenied.
slack_workspace_id = "T00000000"
slack_channel_id   = "C00000000"

# Optional fallback. Leave empty for Slack only. If set, someone must click
# the confirmation link AWS emails, or the subscription never activates.
alert_email = ""
```

- [ ] **Step 2: Verify formatting, validation, and the full test suite**

```bash
tofu fmt -recursive -check && python3 -m pytest tests/ -v
```

Expected: formatting clean; all pytest tests pass, including that every module ships credential-free tests.

```bash
cd envs/prod && tofu init -backend=false && tofu validate
```

`-backend=false` matters here. `envs/prod` declares an **S3 backend**, so a
plain `tofu init` contacts AWS to reach the state bucket. On a machine with
live credentials that succeeds and touches real state, which is not what a
validation step should do. `-backend=false` initialises providers and modules
for validation and leaves the backend alone.

Expected: `Success! The configuration is valid.`

- [ ] **Step 3: Write the bootstrap documentation**

Create `docs/bootstrap.md`:

````markdown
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

Record the two CI role ARNs from the output.

> **`bootstrap/` has no `backend.tf`, so its state is a local file on whichever
> machine you just ran this on.** That file — `bootstrap/terraform.tfstate` —
> is unversioned, unlocked, and gitignored, and it is the only record of the
> GitHub OIDC provider and every IAM role bootstrap owns (three today; five
> once the operational roles in `main.tf`'s TODO block arrive). `envs/prod`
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
> tofu import aws_iam_openid_connect_provider.github \
>   arn:aws:iam::<your-12-digit-account-id>:oidc-provider/token.actions.githubusercontent.com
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
> ```
>
> Pass the same `-var` flags as the apply above, and drop the two
> `chatbot` lines if you applied with `enable_chatbot=false`. Then `tofu plan`
> should report no changes.
>
> 2. **Delete and re-create.** Deleting the OIDC provider first is what
> matters — it is the one resource that cannot be replaced while a duplicate
> exists, and `aws iam delete-open-id-connect-provider --open-id-connect-
> provider-arn <arn>` removes it. Every in-flight CI run loses its ability to
> assume a role until the re-apply finishes.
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
````

- [ ] **Step 4: STOP — hand back to the human partner**

**Do not run `tofu apply`.** Steps 4 through 6 are deliberately withheld from
autonomous execution. Applying this module creates a COMPLIANCE-mode Object
Lock bucket, which no principal — including the account root — can ever
un-lock, and it requires `account_id` and `alert_email` values that only the
operator holds.

Report DONE after Step 3. The remaining steps below are the operator's
procedure, retained here so the plan stays the single record of what must
happen.

**Operator steps, run interactively:**

```bash
cd envs/prod && cp terraform.tfvars.example terraform.tfvars   # then edit
tofu init && tofu plan
```

Read the plan output in full, then apply:

```bash
cd envs/prod && tofu apply
```

Expected: log bucket, archive bucket, secret container, SNS topic and alarm created. **Object Lock cannot be disabled afterward**, so review before confirming.

Prerequisite: `reflective-opentofu-state` must have versioning enabled first (see `docs/bootstrap.md` step 1).

> **This apply is the real test of every Deny statement on the CI roles, and it must be watched.**
>
> Task 2's tests assert the *shape* of an IAM policy — which statements exist,
> which actions and conditions they carry. No structural test can tell you
> whether a Deny blocks a call the design actually needs, because that is a
> runtime authorization question. A Deny that breaks a legitimate operation
> passes every test in the suite.
>
> That is not hypothetical. It happened twice while building Task 2: a Deny on
> object reads blocked `tofu plan` from reading remote state, and a Deny on
> `s3:PutBucketVersioning` made the archive module unappliable. Both were found
> by reasoning, not by tests, and only after they had been committed.
>
> So treat this first apply as the verification pass for all of it. Run it with
> an administrator identity and read the output rather than walking away. Any
> `AccessDenied` naming an `s3:*`, `iam:*`, `sns:*` or `cloudwatch:*` action is
> a CI-role Deny that is too broad — record the exact action and resource from
> the error, then narrow that statement rather than widening the allowlist.
>
> One denial is already predicted for the next plan rather than this one:
> `s3:CreateJob` takes no resource ARN, so `DenyS3OutsideProjectScope` blocks
> it. The Batch Operations task will also need `s3:DescribeJob`,
> `s3:UpdateJobStatus` and `s3:UpdateJobPriority` on
> `arn:aws:s3:<region>:<account>:job/*`. The fix is a job-ARN allowlist entry
> plus a one-action exception — not a wider bucket allowlist.

- [ ] **Step 5: Verify the live bucket, not the plan**

Plan assertions used mocked providers. These commands check reality:

```bash
B=$(cd envs/prod && tofu output -raw archive_bucket_id)
echo "--- object lock (expect ObjectLockEnabled: Enabled, and NO Rule) ---"
aws s3api get-object-lock-configuration --bucket "$B" --region us-west-2
echo "--- versioning (expect Enabled) ---"
aws s3api get-bucket-versioning --bucket "$B" --region us-west-2
echo "--- public access block (expect all four true) ---"
aws s3api get-public-access-block --bucket "$B" --region us-west-2
echo "--- lifecycle (expect NoSuchLifecycleConfiguration) ---"
aws s3api get-bucket-lifecycle-configuration --bucket "$B" --region us-west-2 2>&1 | head -3
echo "--- policy sids (expect the three denies) ---"
aws s3api get-bucket-policy --bucket "$B" --region us-west-2 --query Policy --output text | jq -r '.Statement[].Sid'
```

Expected: `ObjectLockEnabled: Enabled` with **no `Rule` key**; versioning `Enabled`; all four PAB settings true; lifecycle returns `NoSuchLifecycleConfiguration`; the three SIDs `DenyExcessiveRetention`, `DenyDeleteExceptCleanupRole`, `DenyInsecureTransport`.

- [ ] **Step 6: Verify the retention cap actually rejects an over-long lock**

The most important live check, because this guard is what makes COMPLIANCE mode safe to use at all.

```bash
B=$(cd envs/prod && tofu output -raw archive_bucket_id)
echo probe > /tmp/probe.txt
aws s3api put-object --bucket "$B" --key "probe/retention-cap-test" --body /tmp/probe.txt --region us-west-2
echo "--- expect AccessDenied: 3650 days exceeds the 200-day cap ---"
aws s3api put-object-retention --bucket "$B" --key "probe/retention-cap-test" --region us-west-2 \
  --retention '{"Mode":"COMPLIANCE","RetainUntilDate":"2036-08-13T00:00:00Z"}' 2>&1 | head -3
```

Expected: `AccessDenied`. If this **succeeds**, stop — the guard is not working and the bucket is unsafe to use. Investigate before proceeding.

Clean up the probe object. It has no retention applied, so it is deletable — but only by the cleanup role, which does not exist until Plan 2. Delete it with an administrator identity:

```bash
B=$(cd envs/prod && tofu output -raw archive_bucket_id)
aws s3api list-object-versions --bucket "$B" --prefix "probe/" --region us-west-2 \
  --query 'Versions[].{Key:Key,VersionId:VersionId}' --output json
```

The `DenyDeleteExceptCleanupRole` statement denies deletion to every principal except the cleanup role, **including administrators**. Expect this delete to fail until Plan 2 creates that role. That is the policy working correctly, and it is why the probe key is namespaced under `probe/` rather than `snapshots/`. Leave the object in place; it costs a fraction of a cent and Plan 2's first cleanup run removes it.

- [ ] **Step 7: Commit**

```bash
git add envs/ docs/bootstrap.md
git commit -m "feat: compose and apply the archive foundation

Root module wiring log-bucket, archive-bucket and observability, with an
S3 backend using use_lockfile for native state locking.

The cleanup role ARN is constructed from the account ID rather than
referenced, because Plan 2 creates that role and IAM ARNs in a bucket
policy need not resolve at apply time.

docs/bootstrap.md covers the steps that cannot be automated: state bucket
versioning, applying bootstrap/, GitHub variables and the prod
environment gate, and the Chatbot Slack OAuth flow.

Live verification confirmed Object Lock enabled with no default rule, no
lifecycle configuration, all three deny statements present, and that the
retention cap genuinely rejects a 3650-day COMPLIANCE lock."
```

---

## Task 9: CI workflows

Runs the credential-free suite on every pull request and gates `apply` behind the `prod` environment.

**Files:**
- Create: `.github/workflows/ci.yml`
- Create: `.github/workflows/apply.yml`

**Interfaces:**
- Consumes: `bootstrap/` outputs, surfaced as the repository variables `AWS_PLAN_ROLE_ARN` and `AWS_APPLY_ROLE_ARN`.
- Produces: nothing consumed by later tasks.

- [ ] **Step 1: Write the CI workflow**

Create `.github/workflows/ci.yml`:

```yaml
name: ci

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  # No AWS credentials at all. Every test skips provider credential
  # validation, so this job runs on fork pull requests safely.
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: opentofu/setup-opentofu@v1
        with:
          tofu_version: 1.11.4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"

      - name: Install test dependencies
        run: pip install -r tests/requirements.txt

      - name: Check formatting
        run: tofu fmt -recursive -check -diff

      - name: Repo safety suite
        run: python3 -m pytest tests/ -v

      - name: Module and bootstrap tests
        run: |
          set -euo pipefail
          for dir in bootstrap modules/*/; do
            if compgen -G "${dir}/tests/*.tftest.hcl" > /dev/null; then
              echo "::group::tofu test ${dir}"
              (cd "${dir}" && tofu init -backend=false && tofu test)
              echo "::endgroup::"
            fi
          done

  # Four of the pre-commit hooks -- tofu_fmt, tofu_validate, tofu_tflint and
  # tofu_trivy -- shell out to binaries that pre-commit does NOT fetch. The
  # tofuutils/pre-commit-opentofu hooks are `language: script`: pre-commit
  # clones the repo and runs the wrapper, and the wrapper then calls whatever
  # `tofu`, `tflint` and `trivy` are already on PATH. ubuntu-latest ships none
  # of the three, so without these installer steps this job fails on the first
  # OpenTofu hook with "tofu: command not found" -- which is exactly what it
  # did before, and which nobody noticed locally, where all three happen to be
  # installed. Keep the versions here in step with the `test` job's tofu.
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"

      - uses: opentofu/setup-opentofu@v1
        with:
          tofu_version: 1.11.4

      # The linters' own official actions, rather than a hand-rolled curl of a
      # release tarball: both are maintained by the tool's own organisation,
      # both pin an exact version, and both put the binary on PATH where the
      # pre-commit wrappers look for it. A manual download would have to
      # re-implement the checksum and PATH handling they already do.
      - uses: terraform-linters/setup-tflint@v6
        with:
          tflint_version: v0.64.0

      # tflint refuses to run a ruleset it has not downloaded, and .tflint.hcl
      # declares the AWS ruleset. github_token is not optional in practice:
      # plugin downloads come from the GitHub releases API, which rate-limits
      # anonymous callers hard enough to make this step flaky without it.
      - name: Install tflint plugins
        env:
          GITHUB_TOKEN: ${{ github.token }}
        run: tflint --init

      - uses: aquasecurity/setup-trivy@v0.3.1
        with:
          version: v0.74.0

      - name: Run pre-commit hooks
        uses: pre-commit/action@v3.0.1

  # Credentialed plan. Skipped for fork pull requests: OIDC tokens are not
  # issued to them, and this makes that explicit rather than incidental.
  plan:
    if: github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    needs: [test]
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@v4

      - uses: opentofu/setup-opentofu@v1
        with:
          tofu_version: 1.11.4

      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ vars.AWS_PLAN_ROLE_ARN }}
          aws-region: us-west-2

      - name: Plan
        working-directory: envs/prod
        env:
          TF_VAR_account_id: ${{ vars.AWS_ACCOUNT_ID }}
          TF_VAR_alert_email: ${{ vars.ALERT_EMAIL }}
          # envs/prod/terraform.tfvars is gitignored, so this repository
          # variable is the only source CI has. If ARCHIVE_BUCKET_NAME is
          # unset, GitHub expands vars.ARCHIVE_BUCKET_NAME to an empty string
          # -- and an empty TF_VAR_ OVERRIDES the variable's default rather
          # than falling back to it, so this does NOT quietly plan against
          # the default bucket. Left unguarded, that empty string would have
          # rendered a REPLACE of the Object Lock archive bucket holding ~51
          # TB, the single most dangerous diff this project can produce.
          # envs/prod/variables.tf's validation block now rejects an empty
          # (or otherwise invalid) archive_bucket_name outright, so this
          # fails loudly here instead. This is the third place the value is
          # coupled (bootstrap's copy, envs/prod's copy, and here); set
          # ARCHIVE_BUCKET_NAME as a repository variable so all three agree
          # from one source.
          TF_VAR_archive_bucket_name: ${{ vars.ARCHIVE_BUCKET_NAME }}
          # Slack is this project's primary alert channel and alert_email is
          # optional (see modules/observability's precondition on
          # aws_sns_topic.alerts). Without these two, a plan run where
          # ALERT_EMAIL is unset -- the expected configuration -- fails that
          # precondition even though apply, which sets both, succeeds. Both
          # jobs must configure the same channel set so plan reflects what
          # apply will actually do.
          TF_VAR_slack_workspace_id: ${{ vars.SLACK_WORKSPACE_ID }}
          TF_VAR_slack_channel_id: ${{ vars.SLACK_CHANNEL_ID }}
        run: |
          tofu init
          tofu plan -no-color
```

- [ ] **Step 2: Verify the workflow is valid YAML and the fork guard is present**

```bash
python3 -c "
import yaml
w = yaml.safe_load(open('.github/workflows/ci.yml'))
assert set(w['jobs']) == {'test', 'scan', 'plan'}, w['jobs'].keys()
assert 'id-token' not in yaml.dump(w['jobs']['test']), 'test job must request no OIDC token'
guard = w['jobs']['plan']['if']
assert 'head.repo.full_name == github.repository' in guard, guard
print('ci.yml parses; test job is credential-free; plan job guards against forks')
"
```

Expected: `ci.yml parses; test job is credential-free; plan job guards against forks`.

This asserts the two properties that actually matter for a public repo — that the unprivileged job requests no OIDC token, and that the privileged one cannot run for a fork — rather than only checking that the file is syntactically valid.

- [ ] **Step 3: Write the apply workflow**

Create `.github/workflows/apply.yml`:

```yaml
name: apply

on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  apply:
    runs-on: ubuntu-latest
    # The apply role's trust policy only accepts tokens issued to this
    # environment, so the required-reviewer gate here is the real control.
    environment: prod
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@v4

      - uses: opentofu/setup-opentofu@v1
        with:
          tofu_version: 1.11.4

      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ vars.AWS_APPLY_ROLE_ARN }}
          aws-region: us-west-2

      - name: Apply
        working-directory: envs/prod
        env:
          TF_VAR_account_id: ${{ vars.AWS_ACCOUNT_ID }}
          TF_VAR_alert_email: ${{ vars.ALERT_EMAIL }}
          # Must be set, and must match the value bootstrap was applied with.
          # terraform.tfvars is gitignored, so this repository variable is
          # the only source CI has. If ARCHIVE_BUCKET_NAME is unset, GitHub
          # expands vars.ARCHIVE_BUCKET_NAME to an empty string -- and an
          # empty TF_VAR_ OVERRIDES the variable's default rather than
          # falling back to it, so this apply would NOT quietly target the
          # default bucket. Left unguarded, that empty string would have
          # tried to REPLACE the archive bucket. envs/prod/variables.tf's
          # validation block now rejects an empty (or otherwise invalid)
          # archive_bucket_name outright, so this fails loudly instead. See
          # the same note in ci.yml's plan job and step 3 of
          # docs/bootstrap.md.
          TF_VAR_archive_bucket_name: ${{ vars.ARCHIVE_BUCKET_NAME }}
          TF_VAR_slack_workspace_id: ${{ vars.SLACK_WORKSPACE_ID }}
          TF_VAR_slack_channel_id: ${{ vars.SLACK_CHANNEL_ID }}
        run: |
          tofu init
          tofu apply -auto-approve -no-color
```

- [ ] **Step 4: Validate both workflows and the whole suite**

```bash
python3 -c "
import yaml
for f in ['.github/workflows/ci.yml', '.github/workflows/apply.yml']:
    yaml.safe_load(open(f)); print(f, 'parses')
" && python3 -m pytest tests/ -v && tofu fmt -recursive -check
```

Expected: both parse, all pytest tests pass, formatting clean.

- [ ] **Step 5: Commit — do not push**

```bash
git add .github/workflows/
git commit -m "ci: add credential-free test workflow and gated apply

The test and scan jobs use no AWS credentials, because every tofu test
skips provider credential validation. That makes them safe to run on
fork pull requests.

The credentialed plan job is explicitly skipped for forks. Apply is
manual-dispatch only and runs in the prod environment, which is what the
apply role's trust policy requires, so GitHub's required-reviewer gate is
the actual control rather than a convention."
```

**Do not push.** Nothing reaches GitHub until the operator has reviewed the
branch and pushes it themselves. The workflows are still written, parsed and
asserted locally by Step 4 — only the push is withheld, so CI's first real run
happens under the operator's eye rather than as a side effect of this plan.

---

## Self-Review

**Spec coverage.** Walking spec §1–§14 against the tasks:

| Spec section | Covered by |
| --- | --- |
| §4 archive bucket settings | Task 4 |
| §4.1 180-day retention rationale | Documented; *applied* by Plan 2 |
| §4.2 no default retention | Task 4, `count = 0` with test |
| §4.3 three deny statements | Task 5 |
| §5.1 snapshot layout | Task 4, `snapshot_prefix` output |
| §5.2 retry rule | Plan 2 (runtime behavior) |
| §5.3 cleanup gate | Plan 2 |
| §6 copy lane | Plan 2 |
| §7 verification | Plan 2 |
| §8 secrets and public-repo safety | Tasks 1, 2, 6, 9 |
| §9 observability — empty archive | Task 7 |
| §9 snapshot creep + unlocked objects alarms | Plan 2 (need pipeline metrics) |
| §10 orchestration | Plan 2 |
| §11 repository layout | Tasks 1–9 |
| §12 cost | No task; documentation only |
| §13 remaining open item | Plan 2 Preflight |

Gaps are all deliberate and named in the scope boundary. One correction made during review: §9's snapshot-creep and unlocked-object alarms depend on metrics only the pipeline can emit, so they belong with Plan 2 rather than being stubbed here against a namespace nothing writes to.

**Placeholder scan.** No `TBD`, `TODO`, "add error handling", or "similar to Task N". Every code step carries complete content.

Four steps deliberately provoke a failure to prove a guard is not vacuous, and each restores state immediately afterward: Task 1 Step 3 plants a fake AWS key, Task 2 Step 5 introduces an OIDC wildcard, Task 4 Step 5 flips both `count = 0` guards to `1`, and Task 6 Step 5 adds a forbidden `aws_secretsmanager_secret_version`. A safety test that has never fired is not known to work, which is the reason for each.

**Constructs verified empirically rather than assumed**, before this plan was handed over:

| Assumption | Result |
| --- | --- |
| `mock_provider` is usable for policy assertions | **Refuted.** It fakes data-source outputs — `json` came back as `"rFE6Ce1A"`. Plan corrected to a real provider with credential validation skipped. |
| A real provider computes `aws_iam_policy_document` with no credentials | Confirmed — passes with empty `HOME` and no `AWS_*` variables |
| Policy JSON is assertable when ARNs derive from names | Confirmed. **Refuted** for resource-attribute ARNs: `aws_s3_bucket.x.arn` is unknown at plan time, rendering the whole document unknown. |
| Structural `jsondecode` assertions on condition operators work at plan time | Confirmed |
| `count = 0` on `aws_s3_bucket_object_lock_configuration` and `aws_s3_bucket_lifecycle_configuration` passes `tofu validate` | Confirmed — `rule` is not required at static validation |
| `length(resource.name) == 0` is assertable in a `tofu test` run block | Confirmed |
| `aws_chatbot_slack_channel_configuration` exists under `~> 5.90` | Confirmed on resolved provider 5.100.0 |
| Task 9 Step 2's YAML assertion script runs and passes on the specified workflow | Confirmed |

**Type consistency.** Cross-task names verified: `log-bucket` outputs `bucket_id`/`bucket_arn`/`log_prefix` are consumed under exactly those names by `archive-bucket` (`log_bucket_id`, `log_prefix`) and `envs/prod`. `archive-bucket` outputs `bucket_id`/`bucket_arn`/`snapshot_prefix`/`source_credentials_secret_arn`/`source_credentials_secret_name`, all consumed under those names. `observability` consumes `archive_bucket_id` and outputs `alert_topic_arn`. The secret name string `cloud-hub-backup/source-credentials` is identical in `secrets.tf`, its test, and the inline runbook comment. The cleanup role name `cloud-hub-backup-cleanup` is identical in `envs/prod/main.tf`, the policy test fixture, and Task 8 Step 6.

**One risk worth stating plainly.** Task 8 Step 6 leaves a probe object in the bucket that cannot be deleted until Plan 2 creates the cleanup role. This is the `DenyDeleteExceptCleanupRole` statement behaving correctly, and it is a useful early demonstration that the immutability posture is real — but an engineer who does not read ahead will find it alarming. It is called out in the step itself.
