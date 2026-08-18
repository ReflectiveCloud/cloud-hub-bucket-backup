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
