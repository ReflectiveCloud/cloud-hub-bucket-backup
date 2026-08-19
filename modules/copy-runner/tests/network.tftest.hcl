provider "aws" {
  region                      = "us-west-2"
  access_key                  = "testonly"
  secret_key                  = "testonly"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variables {
  aws_region = "us-west-2"
}

run "s3_gateway_endpoint_exists_and_is_routed" {
  command = plan

  assert {
    condition     = aws_vpc_endpoint.s3.vpc_endpoint_type == "Gateway"
    error_message = "the S3 endpoint must be a Gateway endpoint; an Interface endpoint bills per GB"
  }

  assert {
    condition     = aws_vpc_endpoint.s3.service_name == "com.amazonaws.us-west-2.s3"
    error_message = "endpoint must target S3 in the runner's region"
  }

  # An endpoint that exists but is not associated with the subnet's route
  # table does nothing, and the traffic silently takes the default route.
  assert {
    condition     = length(aws_vpc_endpoint_route_table_association.s3) == 1
    error_message = "the endpoint must be associated with the subnet's route table"
  }
}

run "no_nat_gateway_anywhere" {
  command = plan

  # 51 TB through a NAT Gateway is about $2,304 per run in processing charges.
  # This assertion is the guard against someone adding one to "fix" networking.
  assert {
    condition     = length(aws_nat_gateway.this) == 0
    error_message = "there must be no NAT gateway: 51 TB through one costs ~$2,304 per run"
  }
}

run "security_group_has_no_inbound_rules" {
  command = plan

  # Asserted against the standalone rule resource, not the security group's
  # inline `ingress` attribute: that attribute is a computed set and is
  # unknown at plan time, so length() on it cannot be evaluated at all.
  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.none) == 0
    error_message = "the runner must accept no inbound traffic on any port"
  }

  assert {
    condition     = aws_vpc_security_group_egress_rule.https.to_port == 443
    error_message = "outbound HTTPS is required for Systems Manager to reach the instance"
  }
}
