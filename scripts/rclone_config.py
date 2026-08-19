"""Build the rclone configuration for one snapshot copy.

Two remotes, always. A server-side copy would need a single principal holding
read on the source and write on the destination. The source infrastructure
grants bucket access purely through bucket policies, and the role behind
2i2c's credentials carries no attached S3 identity policy, so a cross-account
write cannot be authorised no matter what the destination bucket policy says.
The bytes therefore stream through the runner.
"""

REQUIRED_KEYS = (
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
)

# Characters that would let a credential value break out of its `key = value`
# line and inject additional INI structure -- most importantly a second
# `[archive]` header ahead of the real one, which a lenient INI reader (the
# kind rclone itself uses) can merge in such a way that attacker-controlled
# static keys win over the real remote's `env_auth`. These values come from a
# third party's temporary credentials, so we reject shapes that could corrupt
# the file rather than trusting the content.
_STRUCTURAL_CHARS = ("\n", "\r", "[", "]")


def build_rclone_config(source_creds, region):
    """Return a complete rclone.conf body as a string.

    source_creds must carry all three keys, each a non-blank value free of
    characters that could inject additional INI structure. 2i2c issues
    temporary credentials, so a payload without a session token is almost
    certainly a truncated paste — failing here beats failing with an opaque
    403 hours into a run. A payload containing a newline, carriage return, or
    square bracket is rejected for the same reason: trusting it as-is would
    let a corrupted or tampered secret inject a second `[archive]` section
    and redirect the DEEP_ARCHIVE write to attacker-supplied static keys.
    """
    for key in REQUIRED_KEYS:
        value = source_creds.get(key)
        if not value or not value.strip():
            raise ValueError(
                f"source credentials are missing or empty for {key!r}; "
                "all three of "
                + ", ".join(REQUIRED_KEYS)
                + " are required because 2i2c issues temporary credentials"
            )
        if any(char in value for char in _STRUCTURAL_CHARS):
            raise ValueError(
                f"source credentials for {key!r} contain a newline, "
                "carriage return, or square bracket, any of which could "
                "inject additional structure into the generated "
                "rclone.conf; refusing to interpolate this value"
            )

    return f"""[source]
type = s3
provider = AWS
region = {region}
access_key_id = {source_creds['aws_access_key_id']}
secret_access_key = {source_creds['aws_secret_access_key']}
session_token = {source_creds['aws_session_token']}

[archive]
type = s3
provider = AWS
region = {region}
env_auth = true
storage_class = DEEP_ARCHIVE
"""
