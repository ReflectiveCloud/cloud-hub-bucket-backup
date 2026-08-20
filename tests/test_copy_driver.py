"""The copy driver's argument construction is where prefix discipline and
resumability actually live, so it is tested directly rather than through a
subprocess."""
import json
import os
import stat
import subprocess

import pytest

from scripts import copy_driver
from scripts.copy_driver import rclone_argv, snapshot_destination

# Assembled from fragments at runtime so no credential-shaped literal ever
# sits in this file's source text (mirrors tests/test_rclone_config.py).
FAKE_CREDS = {
    "aws_access_key_id": "ASIA" + "EXAMPLEKEYID1234",
    "aws_secret_access_key": "s3cr3t" + "0" * 34,
    "aws_session_token": "tok" + "e" * 200,
}

MAIN_ARGV = [
    "--snapshot-month",
    "2026-08",
    "--source-bucket",
    "src-bucket",
    "--archive-bucket",
    "arch-bucket",
    "--secret-name",
    "fake-secret",
    "--region",
    "us-west-2",
]


def make_fake_run(calls, creds=None, aws_returncode=0, aws_stderr="", rclone_returncode=0):
    """Build a subprocess.run replacement for tests that exercise main().

    main() now makes TWO subprocess calls -- the AWS CLI credential fetch
    and the rclone copy -- so a fake that only remembers the last one it saw
    would silently stop testing the fetch. This records every call, in
    order, into `calls`, and dispatches a plausible result by argv[0] so
    both calls actually get answered.
    """
    creds = FAKE_CREDS if creds is None else creds

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        if cmd[0] == "aws":
            if aws_returncode != 0:
                return subprocess.CompletedProcess(
                    cmd, aws_returncode, stdout="", stderr=aws_stderr
                )
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps(creds) + "\n", stderr=""
            )
        return subprocess.CompletedProcess(cmd, rclone_returncode)

    return fake_run


def _call_for(calls, program):
    """Pick out the one recorded call that invoked `program`, failing loudly
    if that assumption doesn't hold -- so a test cannot accidentally read
    the wrong call's argv without noticing."""
    matches = [c for c in calls if c[0] == program]
    assert len(matches) == 1, f"expected exactly one {program!r} call, got {matches}"
    return matches[0]


def test_destination_is_month_then_source_bucket():
    dest = snapshot_destination("arch", "2026-08", "reflective-persistent-prod")
    assert dest == "archive:arch/snapshots/2026-08/reflective-persistent-prod"


def test_two_source_buckets_land_under_one_snapshot_month():
    """A snapshot is both buckets as of one date, so it is a coherent point in
    time. They must share the month directory."""
    a = snapshot_destination("arch", "2026-08", "reflective-persistent-prod")
    b = snapshot_destination("arch", "2026-08", "reflective-persistent-prod-large")
    assert a.rsplit("/", 1)[0] == b.rsplit("/", 1)[0]


def test_argv_copies_from_source_remote_to_archive_remote():
    argv = rclone_argv("src-bucket", "arch", "2026-08", "/tmp/rclone.conf")
    assert argv[0] == "rclone"
    assert argv[1] == "copy"
    assert "source:src-bucket" in argv
    assert "archive:arch/snapshots/2026-08/src-bucket" in argv


def test_argv_uses_size_only_comparison():
    """Checksums cannot be computed against Deep Archive objects without
    restoring them first, so size is the only usable comparison."""
    assert "--size-only" in rclone_argv("s", "a", "2026-08", "/tmp/c")


def test_argv_sets_deep_archive_storage_class():
    argv = rclone_argv("s", "a", "2026-08", "/tmp/c")
    assert "--s3-storage-class" in argv
    assert argv[argv.index("--s3-storage-class") + 1] == "DEEP_ARCHIVE"


def test_argv_disables_the_post_upload_head_request():
    """Without --s3-no-head the copy fails on EVERY object, one round trip
    after each successful upload.

    rclone HEADs each object it has just written to confirm the PUT landed,
    and HeadObject authorises as s3:GetObject. The runner role has no
    s3:GetObject at all -- bootstrap/operational-roles.tf grants PutObject,
    AbortMultipartUpload and ListMultipartUploadParts and nothing that reads
    -- and modules/copy-runner/tests/compute.tftest.hcl treats that absence as
    a security property.

    So this assertion is one half of a pair that must move together. Deleting
    the flag to get rclone's integrity check back requires granting the runner
    read access to the archive, which is an IAM design decision that undoes
    the read-blind posture on purpose -- not a one-line edit to the driver.
    Reading back what landed belongs to the verification plan, running as a
    different principal.
    """
    assert "--s3-no-head" in rclone_argv("s", "a", "2026-08", "/tmp/c")


def test_argv_disables_multi_thread_copy():
    """The companion to --s3-no-head, for the path that flag cannot reach.

    Objects at or above --multi-thread-cutoff (256 MiB default) are copied by
    fs/operations/multithread.go, which calls f.NewObject() at line 250 --
    AFTER line 248 has already marked the upload durable -- to build the
    object it hands to verify. On s3 that is a HeadObject, authorised as
    s3:GetObject, which the runner role does not have. --s3-no-head does not
    and cannot suppress it: opt.NoHead is read at exactly one place in the s3
    backend, inside Object.Update, and the multi-thread path never enters
    Update.

    0 trips the first gate in doMultiThreadCopy (`if ci.MultiThreadStreams
    <= 1 { return false }`), routing every object through Put -> Update.

    Measured before this flag existed: 841 of 74,358 objects failed this way
    while landing intact. The run exited 0 only because the retry pass
    re-listed and --size-only skipped them.

    Do NOT satisfy this by switching to --s3-no-head-object: that silences
    the HEAD but yields Size() == 0, so verify fails "sizes differ" and
    rclone then attempts DeleteObject on correctly written archive data.
    """
    argv = rclone_argv("s", "a", "2026-08", "/tmp/c")
    assert "--multi-thread-streams" in argv
    assert argv[argv.index("--multi-thread-streams") + 1] == "0"
    assert "--s3-no-head-object" not in argv, (
        "--s3-no-head-object makes rclone attempt to delete good archive "
        "objects; disable the multi-thread path instead"
    )


def test_argv_never_deletes_at_the_destination():
    """`rclone copy` never deletes; `rclone sync` does. Using sync here could
    remove a prior snapshot. Guard against anyone 'improving' it."""
    argv = rclone_argv("s", "a", "2026-08", "/tmp/c")
    assert "sync" not in argv
    assert not any(a.startswith("--delete") for a in argv)


def test_argv_points_rclone_at_the_generated_config():
    argv = rclone_argv("s", "a", "2026-08", "/tmp/mine.conf")
    assert argv[argv.index("--config") + 1] == "/tmp/mine.conf"


def test_transfers_and_checkers_are_tunable():
    argv = rclone_argv("s", "a", "2026-08", "/tmp/c", transfers=8, checkers=4)
    assert argv[argv.index("--transfers") + 1] == "8"
    assert argv[argv.index("--checkers") + 1] == "4"


@pytest.mark.parametrize("bad", ["2026-8", "202608", "2026-08-01", "", "august"])
def test_malformed_snapshot_month_is_rejected(bad):
    """A malformed month would silently create a new prefix, orphaning every
    object already written under the correct one and billing six months of
    Deep Archive minimum for nothing."""
    with pytest.raises(ValueError, match="YYYY-MM"):
        snapshot_destination("arch", bad, "src")


def test_fetch_source_credentials_builds_the_expected_aws_cli_argv(monkeypatch):
    """--secret-id and --region must carry the values as their own argv
    entries (never shell-interpolated), and --query/--output must pull back
    just the secret string as plain text, so json.loads can parse it
    directly."""
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = list(cmd)
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(
            cmd, 0, stdout=json.dumps(FAKE_CREDS) + "\n", stderr=""
        )

    monkeypatch.setattr(copy_driver.subprocess, "run", fake_run)

    result = copy_driver.fetch_source_credentials("fake-secret", "us-west-2")

    assert captured["cmd"] == [
        "aws",
        "secretsmanager",
        "get-secret-value",
        "--secret-id",
        "fake-secret",
        "--region",
        "us-west-2",
        "--query",
        "SecretString",
        "--output",
        "text",
    ]
    # Never shell=True: argv is a list executed directly, not a string a
    # shell re-parses.
    assert captured["kwargs"].get("shell") is not True
    assert result == FAKE_CREDS


def test_fetch_source_credentials_raises_on_cli_failure_before_touching_json(monkeypatch):
    """A non-zero AWS CLI exit must fail loudly with the CLI's own stderr,
    before stdout (empty on failure) is ever handed to json.loads. Skipping
    that check would surface a bare json.JSONDecodeError several frames away
    from the actual cause instead of the real reason the fetch failed."""
    stderr = (
        "An error occurred (AccessDeniedException) when calling the "
        "GetSecretValue operation: not authorized"
    )

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 254, stdout="", stderr=stderr)

    monkeypatch.setattr(copy_driver.subprocess, "run", fake_run)

    with pytest.raises(RuntimeError, match="AccessDeniedException") as exc_info:
        copy_driver.fetch_source_credentials("fake-secret", "us-west-2")

    # RuntimeError, not json.JSONDecodeError (a ValueError subclass) --
    # pytest.raises(RuntimeError) above already forces this, but the point
    # of this test is exactly that distinction, so it is asserted directly.
    assert not isinstance(exc_info.value, ValueError)


def test_main_validates_month_before_fetching_credentials(monkeypatch):
    """Ordering matters: fetching credentials is a network round trip to AWS
    Secrets Manager via the AWS CLI. If a refactor ever hoisted that fetch
    above the month check, a typo'd month would cost a slow (and billable)
    API call before failing, instead of failing in under a second.

    Asserting that main() raises is not enough to pin this down -- if the
    fetch ran first and then something downstream also happened to raise a
    ValueError, the exception-type assertion alone would still pass. Only
    recording whether the AWS CLI call (and, for good measure, rclone
    itself) was ever invoked actually proves the ordering.
    """
    calls = []
    monkeypatch.setattr(copy_driver.subprocess, "run", make_fake_run(calls))

    bad_argv = list(MAIN_ARGV)
    bad_argv[bad_argv.index("2026-08")] = "not-a-month"

    with pytest.raises(ValueError, match="YYYY-MM"):
        copy_driver.main(bad_argv)

    assert calls == []


def test_main_never_puts_credential_values_in_either_subprocess_call(monkeypatch):
    """The credential values must reach rclone only through the generated
    config file's --config path, never as a bare argv token in EITHER
    subprocess call main() makes -- the AWS CLI fetch or the rclone copy.
    argv is visible to anything that can run `ps` on the box; a config file
    with mode 0600 is not."""
    calls = []
    monkeypatch.setattr(copy_driver.subprocess, "run", make_fake_run(calls))

    copy_driver.main(list(MAIN_ARGV))

    assert len(calls) == 2
    for cmd in calls:
        cmd_text = " ".join(str(arg) for arg in cmd)
        for value in FAKE_CREDS.values():
            assert value not in cmd_text


def test_main_passes_secret_name_via_secret_id_flag_not_interpolated(monkeypatch):
    """The secret name must reach the AWS CLI as its own --secret-id argv
    entry, appearing nowhere else in that command -- not folded into a
    larger string. argv entries built by string interpolation are exactly
    how a value with an unexpected character breaks out of the structure it
    was meant to sit inside (see ssm.tf's SourceBucket allowedPattern for
    the same concern one layer up)."""
    calls = []
    monkeypatch.setattr(copy_driver.subprocess, "run", make_fake_run(calls))

    copy_driver.main(list(MAIN_ARGV))

    aws_cmd = _call_for(calls, "aws")
    secret_name = MAIN_ARGV[MAIN_ARGV.index("--secret-name") + 1]
    assert aws_cmd[aws_cmd.index("--secret-id") + 1] == secret_name
    assert sum(1 for arg in aws_cmd if arg == secret_name) == 1


def test_main_writes_config_file_with_mode_0600(monkeypatch):
    """Checking the file's mode after main() returns proves nothing: the
    TemporaryDirectory is deleted as soon as the `with` block exits, which
    happens before main() returns. The only point where the file can be
    inspected is from inside the monkeypatched subprocess.run, at the exact
    moment rclone would have been invoked against it."""
    observed = {}

    def fake_run(cmd, **kwargs):
        if cmd[0] == "aws":
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps(FAKE_CREDS) + "\n", stderr=""
            )
        config_path = cmd[cmd.index("--config") + 1]
        observed["mode"] = stat.S_IMODE(os.stat(config_path).st_mode)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(copy_driver.subprocess, "run", fake_run)

    copy_driver.main(list(MAIN_ARGV))

    assert observed["mode"] == 0o600


def test_main_resume_message_names_the_same_snapshot_month(monkeypatch, capsys):
    """On a non-zero rclone exit, the operator must be told to re-run with
    the SAME snapshot month -- a different one would orphan everything
    already written. A distinctive month, unlikely to appear anywhere else
    in the driver's source, guards against a hardcoded string passing this
    test by accident."""
    distinctive_month = "2031-11"
    calls = []
    monkeypatch.setattr(
        copy_driver.subprocess, "run", make_fake_run(calls, rclone_returncode=17)
    )

    argv = list(MAIN_ARGV)
    argv[argv.index("2026-08")] = distinctive_month

    returncode = copy_driver.main(argv)

    stderr = capsys.readouterr().err
    assert returncode == 17
    assert distinctive_month in stderr
    assert "--snapshot-month" in stderr
    # Sanity: rclone was in fact the call whose exit code propagated.
    assert _call_for(calls, "rclone")


def test_main_surfaces_a_clear_error_when_the_cli_fetch_fails(monkeypatch):
    """A failing AWS CLI call must surface as a clear error -- not a
    confusing JSON parse failure further along -- and rclone must never run
    off the back of a failed credential fetch."""
    calls = []
    stderr = (
        "An error occurred (ResourceNotFoundException) when calling the "
        "GetSecretValue operation: Secrets Manager can't find the "
        "specified secret."
    )
    monkeypatch.setattr(
        copy_driver.subprocess,
        "run",
        make_fake_run(calls, aws_returncode=254, aws_stderr=stderr),
    )

    with pytest.raises(RuntimeError, match="ResourceNotFoundException"):
        copy_driver.main(list(MAIN_ARGV))

    assert not any(cmd[0] == "rclone" for cmd in calls)
