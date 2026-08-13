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
        r"aws_secret_access_key\s*[=:]\s*[\"'][A-Za-z0-9/+=]{40}[\"']"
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
        for match in ACCOUNT_ID.finditer(body):
            if match.group(0) in ACCOUNT_ID_ALLOWLIST:
                continue
            rel = path.relative_to(REPO)
            findings.append(f"{rel}: bare account id {match.group(0)!r}")
    assert not findings, (
        "AWS account IDs must come from gitignored tfvars:\n" + "\n".join(findings)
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
