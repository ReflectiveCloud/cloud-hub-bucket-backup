"""Run one snapshot copy from a source bucket into the archive.

Resumability is the whole design. 2i2c issues temporary credentials with a
12-hour ceiling, and 51 TB may not fit in one window. `rclone copy` with
--size-only lists the destination and skips what is already there, so a run
that dies on credential expiry can be restarted with fresh credentials and
picks up where it stopped.

The one rule that matters: a resumed run MUST reuse the same snapshot month.
Objects already written incur Deep Archive's 180-day minimum whether they are
kept or not, so retrying into a fresh prefix orphans them and bills roughly
six months for nothing.
"""
import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

# Two import paths on purpose. Under pytest from the repo root, `scripts` is a
# package. On the runner both files sit side by side in /opt/cloud-hub-backup
# with no package context, so the package import raises ModuleNotFoundError.
# Verified working both ways.
try:
    from scripts.rclone_config import build_rclone_config
except ModuleNotFoundError:  # standalone on the runner
    from rclone_config import build_rclone_config

SNAPSHOT_MONTH = re.compile(r"^\d{4}-\d{2}$")


def snapshot_destination(archive_bucket, snapshot_month, source_bucket):
    """Return the rclone destination path for one source bucket."""
    if not SNAPSHOT_MONTH.match(snapshot_month or ""):
        raise ValueError(
            f"snapshot month {snapshot_month!r} is not YYYY-MM. A malformed "
            "month creates a new prefix, which orphans everything already "
            "written and bills 180 days of Deep Archive minimum for nothing."
        )
    return f"archive:{archive_bucket}/snapshots/{snapshot_month}/{source_bucket}"


def rclone_argv(
    source_bucket,
    archive_bucket,
    snapshot_month,
    config_path,
    transfers=32,
    checkers=16,
):
    """Build the rclone command line.

    `copy`, never `sync`: sync deletes at the destination to make it match the
    source, which here could remove a prior snapshot.
    """
    return [
        "rclone",
        "copy",
        f"source:{source_bucket}",
        snapshot_destination(archive_bucket, snapshot_month, source_bucket),
        "--config",
        str(config_path),
        # Checksums cannot be computed against Deep Archive objects without
        # restoring them first, so size is the only usable comparison.
        "--size-only",
        "--s3-storage-class",
        "DEEP_ARCHIVE",
        # WITHOUT THIS FLAG EVERY OBJECT FAILS, one HTTP round trip after it
        # uploaded successfully. rclone HEADs each object it has just written
        # to confirm the PUT landed with the size and metadata it sent, and
        # HeadObject authorises as s3:GetObject -- which the runner role
        # deliberately does not have. bootstrap/operational-roles.tf grants it
        # PutObject, AbortMultipartUpload and ListMultipartUploadParts and
        # nothing that reads an object back.
        #
        # DO NOT DELETE THIS TO "RESTORE THE INTEGRITY CHECK". Making the HEAD
        # succeed means granting the runner s3:GetObject on the archive, which
        # dismantles the read-blind posture that IAM policy and
        # modules/copy-runner/tests/compute.tftest.hcl were both written to
        # enforce. Reading back what landed belongs to the verification plan,
        # running as a different principal. If you believe this flag has to
        # go, the change is an IAM design decision, not a one-line edit here.
        #
        # What is actually given up, per rclone's own help text for the flag:
        # for a source of known length -- every S3 object -- rclone builds the
        # object's metadata from the PUT response rather than re-reading it,
        # and "setting this flag increases the chance for undetected upload
        # failures, in particular an incorrect size", though "in practice the
        # chance ... is very small even with this flag". The multipart ETag
        # comparison is NOT lost: that ETag arrives on the
        # CompleteMultipartUpload response, so a corrupted multipart upload is
        # still caught. Only the single-part re-read goes away.
        "--s3-no-head",
        # A SECOND, DIFFERENT HeadObject on a DIFFERENT code path. The flag
        # above only covers the HEAD after a single-stream PUT; it cannot
        # touch this one. Verified against the v1.75.0 tree: opt.NoHead is
        # read at exactly one site in the 5,417-line s3 backend --
        # backend/s3/s3.go:5127, inside Object.Update, which the multi-thread
        # path never enters.
        #
        # For any object at or above --multi-thread-cutoff (256 MiB by
        # default) fs/operations/copy.go takes the multi-thread branch, and
        # after the upload has fully committed --
        # fs/operations/multithread.go:248 literally sets
        # `uploadedOK = true // file is definitely uploaded OK` -- line 250
        # calls an unguarded `f.NewObject(ctx, remote)` to build the object it
        # hands to the verify step. On s3 that resolves to HeadObject, which
        # authorises as s3:GetObject, which this role deliberately lacks. The
        # bytes are already durable; the copy is reported failed anyway:
        #   "multi-thread copy: failed to find object after copy: ...
        #    HeadObject ... StatusCode: 403"
        #
        # Measured on the 2026-08 run before this flag existed: 841 of 74,358
        # objects logged it, and all 841 were verified present at the correct
        # size afterwards. The run still exited 0, but only because the retry
        # pass re-listed the destination and --size-only skipped them -- an
        # accident of the retry default, not a designed property. The real
        # cost is that hundreds of false failures make a true one invisible.
        #
        # 0 trips the FIRST gate in doMultiThreadCopy
        # (fs/operations/multithread.go:29-32, `if ci.MultiThreadStreams <= 1
        # { return false }`, before any size or backend logic), so every
        # object routes through Put -> Update where --s3-no-head is honoured.
        # Upstream's own multithread_test.go asserts 0 and 1 disable and 2
        # enables. Multipart integrity is NOT lost: the composite ETag check
        # at s3.go:5152 still runs against the CompleteMultipartUpload
        # response.
        #
        # DO NOT substitute --s3-no-head-object. It is the only flag that
        # gates the HEAD at s3.go:2101, but it returns an object whose
        # metadata was never read, so Object.Size() is 0 (s3.go, `return
        # o.bytes`, no lazy read). copy.go's verify then compares src size
        # against 0, fails with "corrupted on transfer: sizes differ", and
        # calls removeFailedCopy -- a DeleteObject against the good archive
        # object it just wrote. Today that delete 403s harmlessly, but it
        # turns cosmetic errors into hard failures now and becomes
        # destructive the day this role gains s3:DeleteObject.
        #
        # This is permanent configuration, not a workaround pending an
        # upgrade: the defect is unchanged on rclone master, and upstream
        # issue rclone/rclone#8925 is open with no fix.
        "--multi-thread-streams",
        "0",
        "--transfers",
        str(transfers),
        "--checkers",
        str(checkers),
        "--stats",
        "1m",
        "--stats-log-level",
        "NOTICE",
    ]


def fetch_source_credentials(secret_name, region):
    """Read the 2i2c credentials the operator wrote out-of-band.

    Shells out to `aws secretsmanager get-secret-value` instead of
    importing boto3. AL2023's system python3 is 3.9, which no boto3 1.43.x
    release supports -- the highest version that actually installs there is
    1.42.97 -- so pinning a boto3 version here would need constant
    babysitting against a moving platform floor. The AWS CLI v2 binary is
    preinstalled on the runner AMI (verified on a live instance boot log),
    so this adds no pip install, no network fetch at boot, and no
    supply-chain dependency at all.

    The secret name and region reach the CLI only as their own --secret-id
    / --region argv entries, never interpolated into a string -- this never
    runs with shell=True. Only the secret VALUE comes back, read from
    stdout via --query SecretString --output text, so it never appears in
    argv or in a command line visible to `ps`.

    A non-zero exit is turned into a plain RuntimeError built from stderr
    (which the CLI uses for its own error text, never for echoing the
    secret value) before stdout is touched. Skipping that check and letting
    a failed call fall straight into json.loads would trade a clear "the
    CLI failed, here is why" for an opaque JSONDecodeError on empty stdout
    several frames away from the actual cause.
    """
    cmd = [
        "aws",
        "secretsmanager",
        "get-secret-value",
        "--secret-id",
        secret_name,
        "--region",
        region,
        "--query",
        "SecretString",
        "--output",
        "text",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            "aws secretsmanager get-secret-value failed for secret "
            f"{secret_name!r} in region {region!r} (exit {result.returncode}): "
            f"{result.stderr.strip()}"
        )
    return json.loads(result.stdout)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot-month", required=True)
    parser.add_argument("--source-bucket", required=True)
    parser.add_argument("--archive-bucket", required=True)
    parser.add_argument("--secret-name", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--transfers", type=int, default=32)
    parser.add_argument("--checkers", type=int, default=16)
    args = parser.parse_args(argv)

    # Validate before touching AWS, so a typo fails in a second rather than
    # after a credential fetch.
    destination = snapshot_destination(
        args.archive_bucket, args.snapshot_month, args.source_bucket
    )

    creds = fetch_source_credentials(args.secret_name, args.region)
    config = build_rclone_config(creds, region=args.region)

    # 0600 in a temp dir: the only place these credentials touch disk.
    with tempfile.TemporaryDirectory() as tmp:
        config_path = Path(tmp) / "rclone.conf"
        config_path.write_text(config)
        config_path.chmod(0o600)

        cmd = rclone_argv(
            args.source_bucket,
            args.archive_bucket,
            args.snapshot_month,
            config_path,
            transfers=args.transfers,
            checkers=args.checkers,
        )
        print(f"copying into {destination}", flush=True)
        result = subprocess.run(cmd, check=False)

    if result.returncode != 0:
        print(
            f"rclone exited {result.returncode}. Re-run with the SAME "
            f"--snapshot-month {args.snapshot_month} to resume; completed "
            "objects are skipped by --size-only.",
            file=sys.stderr,
        )
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
