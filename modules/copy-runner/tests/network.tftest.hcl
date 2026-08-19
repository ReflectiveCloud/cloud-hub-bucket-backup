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

  # Both aws_route_table.runner.id and aws_vpc_endpoint.s3.id are
  # provider-assigned and therefore unknown at plan time -- and OpenTofu
  # 1.11.4 never resolves an `unknown == unknown` comparison to a concrete
  # true, even when both sides are literally the same expression (verified:
  # `aws_route_table.runner.id == aws_route_table.runner.id` alone still
  # errors "Unknown condition run"). Without overriding them to known
  # literals here, the wiring assertions below could not be evaluated at
  # all, for a correctly-wired config or a misdirected one alike.
  override_resource {
    target = aws_route_table.runner
    values = {
      id = "rtb-0000000000000aaaa"
    }
  }

  override_resource {
    target = aws_vpc_endpoint.s3
    values = {
      id = "vpce-0000000000000aaaa"
    }
  }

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
  #
  # Asserted against the actual wiring (which route table, which endpoint),
  # not against length(). Without count/for_each this resource reference is
  # a singleton object, and length() of an object counts its *attributes*
  # (3, matching this resource type's own schema), not instances -- it can
  # never be made to fail this way. A hard-coded count = 1 would "fix" the
  # symptom but make the assertion tautologically true on the resource's
  # mere presence, so a route_table_id typo pointing at the wrong route
  # table -- the actual $2,304-per-run failure mode -- would still pass.
  assert {
    condition     = aws_vpc_endpoint_route_table_association.s3.route_table_id == aws_route_table.runner.id
    error_message = "the S3 endpoint must be associated with the route table the runner's subnet actually uses"
  }

  assert {
    condition     = aws_vpc_endpoint_route_table_association.s3.vpc_endpoint_id == aws_vpc_endpoint.s3.id
    error_message = "the association must target the S3 gateway endpoint"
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
