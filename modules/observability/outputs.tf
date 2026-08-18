output "alert_topic_arn" {
  value       = aws_sns_topic.alerts.arn
  description = "Topic for alarms and, in Plan 2, workflow failure notifications."
}
