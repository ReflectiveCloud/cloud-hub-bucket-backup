"""The copy driver's argument construction is where prefix discipline and
resumability actually live, so it is tested directly rather than through a
subprocess."""
import pytest

from scripts.copy_driver import rclone_argv, snapshot_destination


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
