output "archive_bucket_id" {
  value       = module.archive_bucket.bucket_id
  description = "Archive bucket name, consumed by the Plan 2 pipeline."
}

output "snapshot_prefix" {
  value       = module.archive_bucket.snapshot_prefix
  description = "Prefix under which dated snapshots are written."
}

output "source_credentials_secret_name" {
  value       = module.archive_bucket.source_credentials_secret_name
  description = "Secret the operator populates before each run."
}

output "alert_topic_arn" {
  value       = module.observability.alert_topic_arn
  description = "Topic for alarms and workflow failures."
}
