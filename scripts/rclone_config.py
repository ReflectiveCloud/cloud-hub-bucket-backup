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


def build_rclone_config(source_creds, region):
    """Return a complete rclone.conf body as a string.

    source_creds must carry all three keys. 2i2c issues temporary credentials,
    so a payload without a session token is almost certainly a truncated
    paste — failing here beats failing with an opaque 403 hours into a run.
    """
    for key in REQUIRED_KEYS:
        if not source_creds.get(key):
            raise ValueError(
                f"source credentials are missing or empty for {key!r}; "
                "all three of "
                + ", ".join(REQUIRED_KEYS)
                + " are required because 2i2c issues temporary credentials"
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
