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
