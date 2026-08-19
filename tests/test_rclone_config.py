"""The rclone config is the only place the 2i2c credentials are written to
disk, so its shape is worth pinning down precisely."""
import configparser

import pytest

from scripts.rclone_config import build_rclone_config

FAKE_CREDS = {
    "aws_access_key_id": "ASIA" + "EXAMPLEKEYID1234",
    "aws_secret_access_key": "s3cr3t" + "0" * 34,
    "aws_session_token": "tok" + "e" * 200,
}


def parsed(**kwargs):
    cfg = configparser.ConfigParser()
    cfg.read_string(build_rclone_config(FAKE_CREDS, region="us-west-2", **kwargs))
    return cfg


def test_produces_exactly_two_remotes():
    cfg = parsed()
    assert sorted(cfg.sections()) == ["archive", "source"]


def test_source_remote_uses_the_supplied_static_credentials():
    src = parsed()["source"]
    assert src["type"] == "s3"
    assert src["provider"] == "AWS"
    assert src["access_key_id"] == FAKE_CREDS["aws_access_key_id"]
    assert src["secret_access_key"] == FAKE_CREDS["aws_secret_access_key"]
    assert src["session_token"] == FAKE_CREDS["aws_session_token"]


def test_archive_remote_uses_the_instance_role_not_static_keys():
    """The destination is written with the runner's own instance role. If it
    carried static keys we would have put a second credential on disk."""
    dst = parsed()["archive"]
    assert dst["env_auth"] == "true"
    assert "access_key_id" not in dst
    assert "secret_access_key" not in dst
    assert "session_token" not in dst


def test_archive_remote_writes_deep_archive():
    assert parsed()["archive"]["storage_class"] == "DEEP_ARCHIVE"


def test_source_remote_never_declares_a_storage_class():
    """A storage class on the read side would be meaningless and, if rclone
    ever honoured it, wrong."""
    assert "storage_class" not in parsed()["source"]


def test_region_is_applied_to_both_remotes():
    cfg = parsed()
    assert cfg["source"]["region"] == "us-west-2"
    assert cfg["archive"]["region"] == "us-west-2"


def test_missing_session_token_is_rejected():
    """2i2c issues temporary credentials. A payload without a session token is
    almost certainly a truncated paste, and would fail with an opaque 403
    hours into a run."""
    incomplete = {k: v for k, v in FAKE_CREDS.items() if k != "aws_session_token"}
    with pytest.raises(ValueError, match="aws_session_token"):
        build_rclone_config(incomplete, region="us-west-2")


def test_empty_credential_value_is_rejected():
    blank = dict(FAKE_CREDS, aws_secret_access_key="")
    with pytest.raises(ValueError, match="aws_secret_access_key"):
        build_rclone_config(blank, region="us-west-2")
