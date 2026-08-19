output "vpc_id" {
  value       = aws_vpc.this.id
  description = "The runner VPC."
}

output "subnet_id" {
  value       = aws_subnet.runner.id
  description = "Subnet the runner launches into."
}

output "security_group_id" {
  value       = aws_security_group.runner.id
  description = "Outbound-only security group for the runner."
}

output "launch_template_id" {
  value       = aws_launch_template.runner.id
  description = "Launch template the operator starts the runner from."
}

output "ssm_document_name" {
  value       = aws_ssm_document.snapshot.name
  description = "SSM Command document that runs one snapshot copy."
}
