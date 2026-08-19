terraform {
  required_version = "~> 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
}

# A VPC whose entire purpose is to give the runner an S3 Gateway Endpoint.
#
# Public subnet with an internet gateway, deliberately, rather than a private
# subnet. A private subnet with no NAT cannot reach Systems Manager, and the
# fix -- interface endpoints for ssm, ssmmessages and ec2messages -- costs
# about $21/month permanently against a ~$50/month storage bill, to run a job
# twice a year. Only SSM control traffic crosses the internet gateway, a few
# megabytes per run. The bulk 51 TB goes to the Gateway Endpoint, which the
# route table prefers, and never touches the IGW.
#
# trivy AVD-AWS-0178 ("VPC does not have VPC Flow Logs enabled") is
# suppressed here for now, but NOT because Gateway Endpoint traffic is
# exempt from flow logs -- it is not. A Gateway Endpoint has no ENI of its
# own; traffic to it is still recorded on the runner instance's own ENI,
# directed there by the endpoint's prefix-list route, and Flow Logs capture
# ENI traffic regardless of which route entry sent it. Meaning: right now
# this VPC has no audit trail at all for an instance that holds credentials
# to 51 TB of production data, during exactly the window it holds them.
# That is a real gap, not a reasoned exception, and this suppression should
# not exist once it is closed.
#
# What is blocking closing it: Flow Logs delivered to CloudWatch Logs need
# an IAM role for delivery, and this module is applied by ci_apply (via
# envs/prod -> apply.yml), which per this plan's Architecture section holds
# no IAM write action at all -- "bootstrap/ owns all IAM," so a role
# declared here would fail apply with AccessDenied on iam:CreateRole. That
# conflict is unresolved; see the Task 2 review fix report for the two
# options raised (a bootstrap-owned delivery role passed in the way
# cleanup_role_arn already is, vs. an S3 destination, which needs a bucket
# policy grant instead of a role) and escalate rather than pick one here.
#trivy:ignore:AVD-AWS-0178
resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(var.tags, { Name = "${var.name_prefix}-runner" })
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = merge(var.tags, { Name = "${var.name_prefix}-runner" })
}

# trivy AVD-AWS-0164 ("Subnet associates public IP address") is declined
# here, deliberately, not overlooked: this is the design decision explained
# above the VPC resource. The instance still accepts zero inbound
# connections -- the security group below has no ingress rule at all, on
# any port, from anywhere -- so the public IP is reachable but the door is
# not open. It exists only so the SSM agent can dial *out* to the Session
# Manager service; nothing can dial in.
#trivy:ignore:AVD-AWS-0164
resource "aws_subnet" "runner" {
  vpc_id                  = aws_vpc.this.id
  cidr_block              = var.vpc_cidr
  map_public_ip_on_launch = true

  tags = merge(var.tags, { Name = "${var.name_prefix}-runner" })
}

resource "aws_route_table" "runner" {
  vpc_id = aws_vpc.this.id
  tags   = merge(var.tags, { Name = "${var.name_prefix}-runner" })
}

resource "aws_route" "internet" {
  route_table_id         = aws_route_table.runner.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route_table_association" "runner" {
  subnet_id      = aws_subnet.runner.id
  route_table_id = aws_route_table.runner.id
}

# The resource that makes this project affordable. S3 traffic matches the
# service's prefix list, which is more specific than 0.0.0.0/0, so it goes to
# the endpoint rather than the internet gateway.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"

  tags = merge(var.tags, { Name = "${var.name_prefix}-s3" })
}

resource "aws_vpc_endpoint_route_table_association" "s3" {
  vpc_endpoint_id = aws_vpc_endpoint.s3.id
  route_table_id  = aws_route_table.runner.id
}

# Declared with count = 0 so its absence is testable, and so anyone adding one
# has to delete this comment first. A NAT gateway here would route the whole
# 51 TB through per-GB processing charges: roughly $2,304 per run, against $0
# via the Gateway Endpoint above.
resource "aws_nat_gateway" "this" {
  count         = 0
  allocation_id = ""
  subnet_id     = aws_subnet.runner.id
}

resource "aws_security_group" "runner" {
  name        = "${var.name_prefix}-runner"
  description = "Outbound only. Nothing may reach the runner."
  vpc_id      = aws_vpc.this.id

  # Rules live in the standalone resources below rather than in inline blocks.
  # An inline `ingress`/`egress` block becomes a computed set that is UNKNOWN
  # at plan time, so `length(...) == 0` cannot be evaluated and the
  # no-inbound property is untestable. Verified against OpenTofu 1.11.4.

  tags = merge(var.tags, { Name = "${var.name_prefix}-runner" })
}

# Declared with count = 0 so "the runner accepts no inbound traffic" is an
# asserted property rather than merely true today. The instance carries a
# public IP purely so SSM control traffic can reach the service; nothing
# should be able to reach the instance.
resource "aws_vpc_security_group_ingress_rule" "none" {
  count             = 0
  security_group_id = aws_security_group.runner.id
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

# trivy AVD-AWS-0104 ("Security group rule allows unrestricted egress to any
# IP address") is declined here. Both destinations this rule serves --
# Session Manager's service endpoint and S3 -- are AWS-managed services
# whose IP ranges are published and change without notice, so a "narrower"
# CIDR would mean maintaining an ip-ranges.json-derived allowlist for a
# security property this rule does not actually provide anyway: the real
# control is that the security group has no ingress rule at all (see
# aws_vpc_security_group_ingress_rule.none above), so nothing can be
# reached regardless of how wide the egress destination is. Restricting
# egress here would add fragility without reducing the runner's actual
# attack surface.
#trivy:ignore:AVD-AWS-0104
resource "aws_vpc_security_group_egress_rule" "https" {
  description       = "Outbound HTTPS for Systems Manager and S3"
  security_group_id = aws_security_group.runner.id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}
