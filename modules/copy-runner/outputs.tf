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
