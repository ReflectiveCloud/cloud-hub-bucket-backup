terraform {
  required_version = "~> 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }
}

locals {
  # THIS TAG IS LOAD-BEARING FOR THE APPLY. IT IS NOT DECORATION.
  #
  # ci_apply -- the role that applies this module through envs/prod -- has no
  # way to scope its EC2 permissions by name, because EC2 assigns IDs at create
  # time. Its grants are therefore conditioned on the Project tag:
  # aws:RequestTag/Project on creates, ec2:ResourceTag/Project on mutations
  # (see bootstrap/main.tf). A taggable resource in this module that does NOT
  # carry Project = "cloud-hub-backup" cannot be created by CI at all -- the
  # apply stops with AccessDenied on the create call itself.
  #
  # So: every taggable resource in this module merges local.tags. That includes
  # the launch template and the SSM document Task 5 adds. A new resource here
  # without it plans clean and fails the apply.
  #
  # MUST MATCH bootstrap/main.tf's local.project_tag exactly. The two roots do
  # not share state, so nothing checks the agreement except the tests on both
  # sides.
  #
  # WHY IT IS MERGED AFTER var.tags rather than left to the caller: envs/prod's
  # provider declares default_tags { Project = "cloud-hub-bucket-backup" } --
  # the REPO name, one word longer than the value ci_apply's condition tests
  # for. default_tags flow into the same TagSpecification that aws:RequestTag
  # reads, so inheriting it would deny every create in this module. A
  # resource-level tag wins over default_tags on a key collision, which is what
  # pinning it here relies on.
  project_tag = "cloud-hub-backup"

  tags = merge(var.tags, { Project = local.project_tag })

  # MUST MATCH bootstrap/operational-roles.tf's local.flow_log_group_name. The
  # delivery role's policy is scoped to this group's log streams and ci_apply's
  # logs grant is scoped to this group, both by literal name. Rename it in one
  # place only and the flow log is created but delivers nothing -- reported in
  # the flow log's own LogDeliveryStatus, never as an apply error.
  flow_log_group_name = "/aws/vpc/flow-logs/${var.name_prefix}-runner"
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
resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(local.tags, { Name = "${var.name_prefix}-runner" })
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = merge(local.tags, { Name = "${var.name_prefix}-runner" })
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

  tags = merge(local.tags, { Name = "${var.name_prefix}-runner" })
}

resource "aws_route_table" "runner" {
  vpc_id = aws_vpc.this.id
  tags   = merge(local.tags, { Name = "${var.name_prefix}-runner" })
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

  tags = merge(local.tags, { Name = "${var.name_prefix}-s3" })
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

  tags = merge(local.tags, { Name = "${var.name_prefix}-runner" })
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

  # Tagged despite count = 0, so that un-gating it does not silently produce
  # the one resource in this module CI cannot create. See local.tags.
  tags = merge(local.tags, { Name = "${var.name_prefix}-ingress" })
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

  tags = merge(local.tags, { Name = "${var.name_prefix}-https-egress" })
}

# --- the audit trail for all of the above -----------------------------------
#
# Enabled, not suppressed. The AVD-AWS-0178 finding that used to be silenced
# above the VPC was silenced on a false premise: an S3 Gateway Endpoint has no
# ENI of its own, so the 51 TB leaves on the runner instance's OWN network
# interface and Flow Logs record ENI traffic whatever route sent it. The
# suppression was claiming exemption from something that was never exempt,
# which left an instance holding credentials to 51 TB of production data --
# with egress open to 0.0.0.0/0 on 443, deliberately -- with no record of where
# any of it went.
#
# What this actually costs, because "flow logs on a 51 TB transfer" reads
# alarming and is not: CloudWatch Logs bills per GB of log data INGESTED, and a
# flow log emits one record per flow per aggregation window -- not per byte,
# not per packet. rclone streams over a small number of long-lived HTTPS
# connections, so a twelve-hour run at the ten-minute window below is on the
# order of hundreds to low thousands of records. Megabytes of logs, for a VPC
# that is idle between two runs a year.
# trivy AVD-AWS-0017 ("Log group is not encrypted", LOW) is declined here, and
# the reasoning is written out because the suppression this file just deleted
# was declined on a claim that turned out to be false.
#
# What is true: CloudWatch Logs already encrypts log data at rest by default,
# with AWS-managed keys. The finding is not "this is plaintext" -- it is "a
# customer-managed key would give you rotation control and the ability to
# revoke". What a flow log record contains is the five-tuple plus counters:
# source and destination address, ports, protocol, packet and byte counts,
# accept/reject, and a timestamp. No object keys, no credentials, no payload --
# the 2i2c credentials live in Secrets Manager and the objects themselves never
# appear here.
#
# What a CMK would cost, against that: a key policy granting
# logs.us-west-2.amazonaws.com use of the key, roughly $1/month plus per-request
# charges against a ~$50/month storage bill, kms: grants that ci_apply does not
# have -- and kms:CreateKey accepts NO resource ARN, so adding it would be a new
# unscopable write on a role this file has spent three rounds narrowing. Worst
# of all for this particular resource: if the key becomes unavailable,
# CloudWatch Logs can no longer read or ingest the group's data, so the failure
# mode of the encryption is the silent loss of the audit trail that the flow log
# exists to provide.
#
# Revisit if flow log records ever start carrying anything sensitive, or if this
# project acquires a CMK for another reason -- reusing an existing key would
# change the cost calculation entirely.
#trivy:ignore:AVD-AWS-0017
resource "aws_cloudwatch_log_group" "flow_logs" {
  name = local.flow_log_group_name

  # Long enough to investigate a run after the fact -- a snapshot takes about
  # twelve hours and runs twice a year, so 30 days covers the whole window plus
  # a month of hindsight -- and short enough that an idle VPC's records do not
  # accumulate a bill forever.
  retention_in_days = 30

  tags = merge(local.tags, { Name = local.flow_log_group_name })
}

resource "aws_flow_log" "runner" {
  vpc_id = aws_vpc.this.id

  # ALL, not ACCEPT: a rejected connection attempt is the more interesting half
  # of the record for a box that should be receiving none at all.
  traffic_type = "ALL"

  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.flow_logs.arn

  # Authored in bootstrap/, passed in by ARN. Declaring the role here would
  # fail the apply on iam:CreateRole -- ci_apply holds no IAM write action --
  # which is the same split modules/archive-bucket uses for cleanup_role_arn.
  iam_role_arn = var.flow_log_role_arn

  # Ten minutes rather than the one-minute alternative. A long-lived rclone
  # connection produces one record per window, so this is roughly a tenfold
  # reduction in records for the same visibility into who talked to whom.
  max_aggregation_interval = 600

  tags = merge(local.tags, { Name = "${var.name_prefix}-runner" })
}
