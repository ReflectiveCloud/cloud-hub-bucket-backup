output "bucket_id" {
  value       = aws_s3_bucket.archive.id
  description = "Name of the archive bucket."
}

output "bucket_arn" {
  value       = aws_s3_bucket.archive.arn
  description = "ARN of the archive bucket."
}

output "snapshot_prefix" {
  value       = local.snapshot_prefix
  description = "Prefix under which dated snapshots are written."
}

output "source_credentials_secret_arn" {
  value       = aws_secretsmanager_secret.source_credentials.arn
  description = "ARN of the credential container. The value is set out-of-band, never by OpenTofu."
}

output "source_credentials_secret_name" {
  value       = aws_secretsmanager_secret.source_credentials.name
  description = "Secret name, referenced by the runbook's put-secret-value command."
}
