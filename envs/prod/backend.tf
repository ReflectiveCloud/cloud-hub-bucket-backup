terraform {
  # use_lockfile enables S3-native state locking via conditional writes.
  # No DynamoDB table is required, and none exists in this account.
  backend "s3" {
    bucket       = "reflective-opentofu-state"
    key          = "cloud-hub-bucket-backup/prod.tfstate"
    region       = "us-west-2"
    encrypt      = true
    use_lockfile = true
  }
}
