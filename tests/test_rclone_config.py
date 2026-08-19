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


def test_whitespace_only_credential_value_is_rejected():
    """A value of only spaces passes a truthiness check but is exactly as
    useless as an empty string, and would otherwise defer a confusing
    failure to rclone."""
    blank = dict(FAKE_CREDS, aws_secret_access_key="   ")
    with pytest.raises(ValueError, match="aws_secret_access_key"):
        build_rclone_config(blank, region="us-west-2")


def test_newline_in_credential_value_is_rejected():
    """A newline lets a credential value start a new line in the generated
    INI body -- the first step toward injecting a second section."""
    tampered = dict(FAKE_CREDS, aws_session_token="tok" + "e" * 20 + "\n" + "e" * 20)
    with pytest.raises(ValueError, match="aws_session_token"):
        build_rclone_config(tampered, region="us-west-2")


def test_carriage_return_in_credential_value_is_rejected():
    tampered = dict(FAKE_CREDS, aws_session_token="tok" + "e" * 20 + "\r" + "e" * 20)
    with pytest.raises(ValueError, match="aws_session_token"):
        build_rclone_config(tampered, region="us-west-2")


def test_square_bracket_in_credential_value_is_rejected():
    """A bracket lets a credential value open (or close) an INI section
    header, which a newline alone could not do from mid-line."""
    tampered = dict(FAKE_CREDS, aws_session_token="tok" + "e" * 20 + "[" + "e" * 20)
    with pytest.raises(ValueError, match="aws_session_token"):
        build_rclone_config(tampered, region="us-west-2")


def test_injection_attempt_cannot_produce_a_second_archive_section():
    """Prove the actual attack is closed, not just that a lone character is
    rejected. A corrupted or tampered session token that smuggles a second
    ``[archive]`` header ahead of the real one is exactly the shape that
    would let attacker-supplied static keys win over the real remote's
    ``env_auth`` -- a lenient INI reader (the kind rclone itself uses)
    merges same-named sections and keeps the first value seen for any key
    the two share, while adopting whichever new keys either one introduces.
    """
    hijack_key = "ASIA" + "HIJACKEDKEYID999"
    injected_token = "tok" + "e" * 20 + "\n[archive]\naccess_key_id = " + hijack_key

    # First, demonstrate the mechanism in isolation: if this string ever
    # reached a config body unchecked, a lenient parser would read the
    # attacker's access_key_id into the "archive" section alongside the
    # real section's env_auth, not a clean second section that some
    # stricter reader might reject outright.
    minimal_unvalidated_shape = (
        f"[source]\nsession_token = {injected_token}\n\n"
        "[archive]\nenv_auth = true\n"
    )
    lenient = configparser.ConfigParser(strict=False)
    lenient.read_string(minimal_unvalidated_shape)
    assert lenient["archive"]["access_key_id"] == hijack_key
    assert lenient["archive"]["env_auth"] == "true"

    # Now confirm build_rclone_config itself refuses this payload outright,
    # so no rclone.conf body -- corrupted or otherwise -- is ever produced
    # from it.
    injected = dict(FAKE_CREDS, aws_session_token=injected_token)
    with pytest.raises(ValueError, match="aws_session_token"):
        build_rclone_config(injected, region="us-west-2")
