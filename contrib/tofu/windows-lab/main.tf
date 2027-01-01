# The Windows rows of SPEC 31's integration matrix (plan.md item 36, step
# 4): a Linux hub host, one Windows Server node per release in
# windows_versions, and one Linux node as a control, in a VPC of their own.
#
# # How the hosts are driven, and why not SSM
#
# The step was designed around SSM Run Command, with an instance profile
# made here. The profile this lab was first run with can do neither: on
# 2027-01-01 its role was refused ssm:SendCommand, ssm:GetParameter and
# iam:CreateRole and iam:PassRole (DIVERGENCE 5.1016). So every instance
# runs a small agent from its user data instead. It polls this lab's
# bucket for `cmd/<name>/<n>`, runs it, and writes `out/<name>/<n>`. The bucket is
# reached only through the VPC's S3 gateway endpoint, and its policy
# grants only requests that came through that endpoint.
#
# What that keeps from the SSM design: no RDP, no SSH, no port open to
# anything outside the VPC, and no credentials on any instance. What it
# costs: anything that can reach the endpoint from inside this VPC can
# post a command, and that is only these instances. It is a lab mailbox,
# not a management channel, and nothing here is meant to outlive the run.
#
# # The network
#
# No internet gateway and no NAT: no instance has a route to the
# internet. The security group opens everything between its own members
# and nothing else inbound. Egress is left open, because without a route
# it reaches only the VPC and S3; the hub's port, the API's and the
# mailbox are all that the run uses.

data "aws_availability_zones" "here" {
  state = "available"
}

# Amazon's own images, newest first. Looked up by name rather than through
# the public SSM parameters, which the first run's role could not read.
data "aws_ami" "windows" {
  for_each    = toset(var.windows_versions)
  owners      = ["amazon"]
  most_recent = true

  filter {
    name   = "name"
    values = ["Windows_Server-${each.value}-English-Full-Base-*"]
  }
  filter {
    name   = "state"
    values = ["available"]
  }
}

data "aws_ami" "al2023" {
  owners      = ["amazon"]
  most_recent = true

  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-kernel-6.*-x86_64"]
  }
  filter {
    name   = "state"
    values = ["available"]
  }
}

locals {
  expires_at = timeadd(plantimestamp(), "${var.ttl_minutes}m")

  # On every resource and every root volume, so that a search on
  # Project=halostat-windows-lab finds everything this raised. Written out
  # rather than as the provider's default_tags, which tests/ cannot see.
  tags = {
    Project   = "halostat-windows-lab"
    Owner     = var.owner
    ExpiresAt = local.expires_at
  }

  mailbox = "https://${aws_s3_bucket.mailbox.bucket}.s3.${var.region}.amazonaws.com"

  windows_nodes = { for v in var.windows_versions : "win${v}" => v }
}

resource "aws_vpc" "lab" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = merge(local.tags, { Name = "halostat-windows-lab" })
}

resource "aws_subnet" "lab" {
  vpc_id            = aws_vpc.lab.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, 1)
  availability_zone = data.aws_availability_zones.here.names[0]
  tags              = merge(local.tags, { Name = "halostat-windows-lab" })
}

resource "aws_route_table" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = merge(local.tags, { Name = "halostat-windows-lab" })
}

resource "aws_route_table_association" "lab" {
  subnet_id      = aws_subnet.lab.id
  route_table_id = aws_route_table.lab.id
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.lab.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.lab.id]
  tags              = merge(local.tags, { Name = "halostat-windows-lab" })
}

resource "aws_security_group" "lab" {
  name        = "halostat-windows-lab"
  description = "halostat windows lab: open between its members only"
  vpc_id      = aws_vpc.lab.id
  tags        = merge(local.tags, { Name = "halostat-windows-lab" })
}

resource "aws_vpc_security_group_ingress_rule" "members" {
  security_group_id            = aws_security_group.lab.id
  referenced_security_group_id = aws_security_group.lab.id
  ip_protocol                  = "-1"
  tags                         = local.tags
}

resource "aws_vpc_security_group_egress_rule" "all" {
  security_group_id = aws_security_group.lab.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
  tags              = local.tags
}

resource "aws_s3_bucket" "mailbox" {
  bucket_prefix = "halostat-windows-lab-"
  # The bucket holds the run's binaries and its command outputs, nothing
  # that outlives it: destroy empties it rather than refusing.
  force_destroy = true
  tags          = local.tags
}

resource "aws_s3_bucket_public_access_block" "mailbox" {
  bucket                  = aws_s3_bucket.mailbox.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Anonymous, but only through this VPC's endpoint. A policy whose only
# grant is conditioned on aws:SourceVpce is not public in S3's terms, so
# the public access block above accepts it and still refuses any other.
resource "aws_s3_bucket_policy" "mailbox" {
  bucket     = aws_s3_bucket.mailbox.id
  depends_on = [aws_s3_bucket_public_access_block.mailbox]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "ThroughTheLabEndpointOnly"
      Effect    = "Allow"
      Principal = "*"
      Action    = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
      Resource  = [aws_s3_bucket.mailbox.arn, "${aws_s3_bucket.mailbox.arn}/*"]
      Condition = { StringEquals = { "aws:SourceVpce" = aws_vpc_endpoint.s3.id } }
    }]
  })
}

resource "aws_instance" "hub" {
  ami                                  = data.aws_ami.al2023.id
  instance_type                        = var.hub_type
  subnet_id                            = aws_subnet.lab.id
  vpc_security_group_ids               = [aws_security_group.lab.id]
  associate_public_ip_address          = false
  instance_initiated_shutdown_behavior = "terminate"
  user_data = templatefile("${path.module}/linux-agent.sh.tftpl", {
    name = "hub", mailbox = local.mailbox, ttl_minutes = var.ttl_minutes
  })

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 20
    delete_on_termination = true
    tags                  = merge(local.tags, { Name = "winlab-hub" })
  }

  tags = merge(local.tags, { Name = "winlab-hub", Role = "hub" })

  depends_on = [aws_s3_bucket_policy.mailbox, aws_vpc_endpoint.s3]

  lifecycle {
    ignore_changes = [ami, tags["ExpiresAt"], root_block_device[0].tags]
  }
}

resource "aws_instance" "linux_node" {
  ami                                  = data.aws_ami.al2023.id
  instance_type                        = var.linux_node_type
  subnet_id                            = aws_subnet.lab.id
  vpc_security_group_ids               = [aws_security_group.lab.id]
  associate_public_ip_address          = false
  instance_initiated_shutdown_behavior = "terminate"
  user_data = templatefile("${path.module}/linux-agent.sh.tftpl", {
    name = "lnx1", mailbox = local.mailbox, ttl_minutes = var.ttl_minutes
  })

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 20
    delete_on_termination = true
    tags                  = merge(local.tags, { Name = "winlab-lnx1" })
  }

  tags = merge(local.tags, { Name = "winlab-lnx1", Role = "node" })

  depends_on = [aws_s3_bucket_policy.mailbox, aws_vpc_endpoint.s3]

  lifecycle {
    ignore_changes = [ami, tags["ExpiresAt"], root_block_device[0].tags]
  }
}

resource "aws_instance" "windows_node" {
  for_each = local.windows_nodes

  ami                                  = data.aws_ami.windows[each.value].id
  instance_type                        = var.windows_type
  subnet_id                            = aws_subnet.lab.id
  vpc_security_group_ids               = [aws_security_group.lab.id]
  associate_public_ip_address          = false
  instance_initiated_shutdown_behavior = "terminate"
  user_data = templatefile("${path.module}/windows-agent.ps1.tftpl", {
    name = each.key, mailbox = local.mailbox, ttl_minutes = var.ttl_minutes
  })

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 30
    delete_on_termination = true
    tags                  = merge(local.tags, { Name = "winlab-${each.key}" })
  }

  tags = merge(local.tags, { Name = "winlab-${each.key}", Role = "node" })

  depends_on = [aws_s3_bucket_policy.mailbox, aws_vpc_endpoint.s3]

  lifecycle {
    ignore_changes = [ami, tags["ExpiresAt"], root_block_device[0].tags]
  }
}
