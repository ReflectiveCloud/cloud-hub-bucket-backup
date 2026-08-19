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

  # 123456789012 is AWS's documentation placeholder. This repo is public and a
  # pytest guard fails the build on any other 12-digit run in a tracked file.
  flow_log_role_arn = "arn:aws:iam::123456789012:role/cloud-hub-backup-flow-logs"

  # Required by Task 5's compute.tf and ssm.tf, which this file's runs also
  # plan through (every resource in the module, not just network.tf's). Not
  # exercised by any assertion below -- just needed for the plan to succeed.
  runner_instance_profile_arn    = "arn:aws:iam::123456789012:instance-profile/cloud-hub-backup-runner"
  archive_bucket_name            = "example-cloud-hub-archive"
  source_credentials_secret_name = "cloud-hub-backup/source-credentials"
}

# Task 5 added compute.tf's data "aws_ssm_parameter" "al2023_arm64", which
# every plan in this root now evaluates, including the runs below that only
# assert on network.tf resources. It is a genuine SSM GetParameter call, so
# without this override every run here fails with UnrecognizedClientException
# instead of the assertions actually being exercised.
override_data {
  target = data.aws_ssm_parameter.al2023_arm64
  values = {
    value = "ami-000000000000000ff"
  }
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

run "flow_log_group_is_retained_rather_than_kept_forever" {
  command = plan

  # No override_resource in this run, deliberately: both values below are
  # literals in the configuration, so they are known at plan time. Overriding
  # the resource to make them "known" would be asserting against the override.
  assert {
    condition     = aws_cloudwatch_log_group.flow_logs.retention_in_days == 30
    error_message = "the flow-log group must set a retention: the CloudWatch default is Never Expire, which bills for an idle VPC's records forever"
  }

  # The delivery role's policy in bootstrap and ci_apply's logs grant are both
  # scoped to this literal path, in a root that does not share state with this
  # one. A rename here alone produces a flow log that delivers nothing, and
  # says so only in its own LogDeliveryStatus field.
  assert {
    condition     = aws_cloudwatch_log_group.flow_logs.name == "/aws/vpc/flow-logs/cloud-hub-backup-runner"
    error_message = "the flow-log group name must stay in step with bootstrap's local.flow_log_group_name"
  }
}

run "flow_logs_record_the_runner_vpc" {
  command = plan

  # aws_vpc.this.id and the log group's arn are provider-assigned, so they are
  # unknown at plan time, and OpenTofu 1.11.4 will not resolve an
  # `unknown == unknown` comparison even against itself -- the same gotcha
  # documented in the first run block. Overriding them to known literals is
  # what makes the wiring assertions evaluable at all.
  override_resource {
    target = aws_vpc.this
    values = {
      id = "vpc-0000000000000aaaa"
    }
  }

  override_resource {
    target = aws_cloudwatch_log_group.flow_logs
    values = {
      arn = "arn:aws:logs:us-west-2:123456789012:log-group:/aws/vpc/flow-logs/cloud-hub-backup-runner"
    }
  }

  # The whole point of the resource. A flow log attached to the subnet or to a
  # single ENI would look identical in a diff and would stop recording the
  # moment the runner is relaunched into a different interface.
  assert {
    condition     = aws_flow_log.runner.vpc_id == aws_vpc.this.id
    error_message = "the flow log must monitor the runner VPC itself, not a subnet or an individual interface"
  }

  assert {
    condition     = aws_flow_log.runner.log_destination == aws_cloudwatch_log_group.flow_logs.arn
    error_message = "the flow log must deliver into this module's own log group, which is the only destination the bootstrap delivery role can write to"
  }

  # ACCEPT-only would drop exactly the records that show something trying to
  # reach a box whose security group has no ingress rule at all.
  assert {
    condition     = aws_flow_log.runner.traffic_type == "ALL"
    error_message = "flow logs must capture rejected traffic as well as accepted"
  }

  assert {
    condition     = aws_flow_log.runner.iam_role_arn == "arn:aws:iam::123456789012:role/cloud-hub-backup-flow-logs"
    error_message = "the flow log must use the bootstrap-owned delivery role passed in as flow_log_role_arn"
  }
}

# ci_apply's ec2:, logs: and ssm: grants are conditioned on
# aws:RequestTag/Project == "cloud-hub-backup" for creates and
# ec2:ResourceTag/Project for mutations, because EC2 resources have no name to
# scope an ARN to. A taggable resource here that does not carry that exact tag
# is not a cosmetic inconsistency -- CI cannot create it, and the apply stops
# with AccessDenied on the create call.
#
# Asserted against `tags`, the configured map, rather than `tags_all`:
# `tags_all` folds in the caller's provider default_tags, and envs/prod sets
# Project to the REPO name (cloud-hub-bucket-backup) there. It is precisely
# because the resource-level tag overrides that one that this must be checked
# on the resource-level map.
run "every_taggable_resource_carries_the_project_tag" {
  command = plan

  assert {
    condition = alltrue([
      for t in [
        aws_vpc.this.tags,
        aws_internet_gateway.this.tags,
        aws_subnet.runner.tags,
        aws_route_table.runner.tags,
        aws_vpc_endpoint.s3.tags,
        aws_security_group.runner.tags,
        aws_vpc_security_group_egress_rule.https.tags,
        aws_cloudwatch_log_group.flow_logs.tags,
        aws_flow_log.runner.tags,
        aws_launch_template.runner.tags,
        aws_ssm_document.snapshot.tags,
      ] : try(t["Project"], "") == "cloud-hub-backup"
    ])
    error_message = "every taggable resource in this module must carry Project = cloud-hub-backup: ci_apply's EC2/logs/SSM grants are conditioned on that exact tag, so an untagged resource fails the apply with AccessDenied"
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
