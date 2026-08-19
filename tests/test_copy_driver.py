"""The copy driver's argument construction is where prefix discipline and
resumability actually live, so it is tested directly rather than through a
subprocess."""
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


def test_main_validates_month_before_fetching_credentials(monkeypatch):
    """Ordering matters: fetching credentials is a network round trip to AWS
    Secrets Manager. If a refactor ever hoisted that fetch above the month
    check, a typo'd month would cost a slow (and billable) API call before
    failing, instead of failing in under a second.

    Asserting that main() raises is not enough to pin this down -- if the
    fetch ran first and then something downstream also happened to raise a
    ValueError, the exception-type assertion alone would still pass. Only
    recording whether the fetch (and, for good measure, rclone itself) was
    ever invoked actually proves the ordering.
    """
    fetch_calls = []
    run_calls = []

    def fake_fetch(secret_name, region):
        fetch_calls.append((secret_name, region))
        return dict(FAKE_CREDS)

    def fake_run(cmd, **kwargs):
        run_calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(copy_driver, "fetch_source_credentials", fake_fetch)
    monkeypatch.setattr(copy_driver.subprocess, "run", fake_run)

    bad_argv = list(MAIN_ARGV)
    bad_argv[bad_argv.index("2026-08")] = "not-a-month"

    with pytest.raises(ValueError, match="YYYY-MM"):
        copy_driver.main(bad_argv)

    assert fetch_calls == []
    assert run_calls == []


def test_main_never_puts_credential_values_in_rclone_argv(monkeypatch):
    """The credentials must reach rclone only through the generated config
    file's --config path, never as a bare argv token -- argv is visible to
    anything that can run `ps` on the box, a config file with mode 0600 is
    not."""
    captured = {}

    def fake_fetch(secret_name, region):
        return dict(FAKE_CREDS)

    def fake_run(cmd, **kwargs):
        captured["cmd"] = list(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(copy_driver, "fetch_source_credentials", fake_fetch)
    monkeypatch.setattr(copy_driver.subprocess, "run", fake_run)

    copy_driver.main(list(MAIN_ARGV))

    cmd_text = " ".join(str(arg) for arg in captured["cmd"])
    for value in FAKE_CREDS.values():
        assert value not in cmd_text


def test_main_writes_config_file_with_mode_0600(monkeypatch):
    """Checking the file's mode after main() returns proves nothing: the
    TemporaryDirectory is deleted as soon as the `with` block exits, which
    happens before main() returns. The only point where the file can be
    inspected is from inside the monkeypatched subprocess.run, at the exact
    moment rclone would have been invoked against it."""
    observed = {}

    def fake_fetch(secret_name, region):
        return dict(FAKE_CREDS)

    def fake_run(cmd, **kwargs):
        config_path = cmd[cmd.index("--config") + 1]
        observed["mode"] = stat.S_IMODE(os.stat(config_path).st_mode)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(copy_driver, "fetch_source_credentials", fake_fetch)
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

    def fake_fetch(secret_name, region):
        return dict(FAKE_CREDS)

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 17)

    monkeypatch.setattr(copy_driver, "fetch_source_credentials", fake_fetch)
    monkeypatch.setattr(copy_driver.subprocess, "run", fake_run)

    argv = list(MAIN_ARGV)
    argv[argv.index("2026-08")] = distinctive_month

    returncode = copy_driver.main(argv)

    stderr = capsys.readouterr().err
    assert returncode == 17
    assert distinctive_month in stderr
    assert "--snapshot-month" in stderr
