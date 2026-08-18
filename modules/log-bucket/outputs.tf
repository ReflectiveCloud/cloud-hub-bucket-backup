output "bucket_id" {
  value       = aws_s3_bucket.logs.id
  description = "Name of the log bucket, for the archive bucket's logging target."
}

output "bucket_arn" {
  value       = aws_s3_bucket.logs.arn
  description = "ARN of the log bucket."
}

output "log_prefix" {
  value       = local.log_prefix
  description = "Prefix under which access logs are delivered."
}
