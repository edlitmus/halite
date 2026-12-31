# One hub, N relays, M leaf relays behind them, N drivers and, optionally, a cluster placement group. Nothing
# else: no security group, no IAM, no network. Those exist already, and a
# module that made them would be one that could change them.

data "aws_ssm_parameter" "ami" {
  name = var.ami_ssm_parameter
}

data "aws_subnet" "run" {
  id = var.subnet_id
}

locals {
  # When the dead man's switch fires, as a tag, so that anybody finding
  # these instances in the console knows when they stop billing on their
  # own. plantimestamp() rather than timestamp(): the latter changes on
  # every plan and would make every apply replace every instance's tags.
  expires_at = timeadd(plantimestamp(), "${var.ttl_minutes}m")

  # On every resource and every root volume, so that nothing this module
  # raises is missed by a search on Project=halostat-simfleet. Written out
  # here rather than as the provider's default_tags, because default_tags
  # are merged inside the provider, where tests/ cannot see them: a test
  # that the tags are there would be a test of the mock.
  tags = {
    Project     = "halostat-simfleet"
    Environment = var.environment
    Owner       = var.owner
    ExpiresAt   = local.expires_at
  }

  user_data = { for role in ["hub", "relay", "leaf-relay", "driver"] : role => templatefile("${path.module}/user-data.sh.tftpl", {
    role        = role
    ttl_minutes = var.ttl_minutes
  }) }

  # Which middle relay, from 1, each leaf relay is behind. max() keeps
  # the arithmetic defined when relay_count is 0; the leaf's precondition
  # refuses that layout.
  leaf_fanout = var.relay_count > 0 ? max(1, floor(var.leaf_relay_count / var.relay_count)) : 1
  leaf_middle = [for i in range(var.leaf_relay_count) : floor(i / local.leaf_fanout) + 1]
}

resource "aws_placement_group" "run" {
  count    = var.placement_group ? 1 : 0
  name     = "halostat-simfleet-${formatdate("YYYYMMDDhhmm", plantimestamp())}"
  strategy = "cluster"
  tags     = local.tags

  lifecycle {
    ignore_changes = [name, tags]
  }
}

# The settings below are the ones RunInstances was dry-run with on
# 2026-11-08 (docs/simfleet-aws-plan.md §3.1): this instance profile,
# subnet and security group, no public address, IMDSv2 required,
# terminate on shutdown, gp3 root deleted with the instance, and tags on
# instance and volume. A change here is a change to what was checked.
resource "aws_instance" "hub" {
  ami                                  = data.aws_ssm_parameter.ami.insecure_value
  instance_type                        = var.hub_type
  subnet_id                            = var.subnet_id
  vpc_security_group_ids               = [var.security_group_id]
  iam_instance_profile                 = var.instance_profile
  associate_public_ip_address          = false
  instance_initiated_shutdown_behavior = "terminate"
  placement_group                      = var.placement_group ? aws_placement_group.run[0].name : null
  user_data                            = local.user_data["hub"]

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.hub_volume_gb
    delete_on_termination = true
    tags                  = merge(local.tags, { Name = "simfleet-hub" })
  }

  tags = merge(local.tags, { Name = "simfleet-hub", Role = "hub" })

  lifecycle {
    # A new AMI published mid-run, or a later plan's timestamp, is not a
    # reason to replace a hub that is being measured.
    ignore_changes = [ami, tags["ExpiresAt"], root_block_device[0].tags]
  }
}

# Relays for SPEC 30's "Nodes per estate with relays" row (plan step 5):
# each is a hub of its own nodes, so it is sized and set up as the hub is.
# `simfleet setup-relays` lays out what runs on them (DIVERGENCE 5.773).
resource "aws_instance" "relay" {
  count = var.relay_count

  ami                                  = data.aws_ssm_parameter.ami.insecure_value
  instance_type                        = var.relay_type
  subnet_id                            = var.subnet_id
  vpc_security_group_ids               = [var.security_group_id]
  iam_instance_profile                 = var.instance_profile
  associate_public_ip_address          = false
  instance_initiated_shutdown_behavior = "terminate"
  placement_group                      = var.placement_group ? aws_placement_group.run[0].name : null
  user_data                            = local.user_data["relay"]

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.hub_volume_gb
    delete_on_termination = true
    tags                  = merge(local.tags, { Name = "simfleet-relay-${count.index + 1}" })
  }

  tags = merge(local.tags, { Name = "simfleet-relay-${count.index + 1}", Role = "relay" })

  lifecycle {
    ignore_changes = [ami, tags["ExpiresAt"], root_block_device[0].tags]
  }
}

# Leaf relays, for the row's second tier (plan step 6): each is behind one
# of the relays above, which are then the middle tier. Which one is in the
# Middle tag and the leaf_relays output, numbered from 1 as the relays'
# Name tags are, and grouped as `simfleet setup-relays -tiers 2` lays them
# out: leaves 1 and 2 behind middle relay 1 at a fan-out of 2 (5.779).
#
# A count of its own rather than a tier variable on the relays, so a
# leaf can be sized apart from a middle relay: a middle relay holds a
# stream per leaf relay and routes for all their nodes, a leaf holds a
# stream per node, and only the leaf's size has been measured.
resource "aws_instance" "leaf_relay" {
  count = var.leaf_relay_count

  ami                                  = data.aws_ssm_parameter.ami.insecure_value
  instance_type                        = var.leaf_relay_type
  subnet_id                            = var.subnet_id
  vpc_security_group_ids               = [var.security_group_id]
  iam_instance_profile                 = var.instance_profile
  associate_public_ip_address          = false
  instance_initiated_shutdown_behavior = "terminate"
  placement_group                      = var.placement_group ? aws_placement_group.run[0].name : null
  user_data                            = local.user_data["leaf-relay"]

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.hub_volume_gb
    delete_on_termination = true
    tags                  = merge(local.tags, { Name = "simfleet-leaf-${count.index + 1}" })
  }

  tags = merge(local.tags, {
    Name   = "simfleet-leaf-${count.index + 1}"
    Role   = "leaf-relay"
    Middle = tostring(local.leaf_middle[count.index])
  })

  lifecycle {
    ignore_changes = [ami, tags["ExpiresAt"], root_block_device[0].tags]

    # A leaf with no middle relay, or a fan-out that does not divide
    # evenly, is a layout setup-relays cannot produce: it gives every
    # middle relay the same number of leaves. A conditional rather than
    # `&&`, which does not short-circuit in HCL: the modulo is not taken
    # with no middle relays at all.
    precondition {
      condition     = var.relay_count > 0 ? var.leaf_relay_count % var.relay_count == 0 : false
      error_message = "leaf_relay_count must be a multiple of relay_count, which must be at least 1: every middle relay has the same number of leaf relays, as `simfleet setup-relays -tiers 2 -fanout F` lays them out."
    }
  }
}

resource "aws_instance" "driver" {
  count = var.driver_count

  ami                                  = data.aws_ssm_parameter.ami.insecure_value
  instance_type                        = var.driver_type
  subnet_id                            = var.subnet_id
  vpc_security_group_ids               = [var.security_group_id]
  iam_instance_profile                 = var.instance_profile
  associate_public_ip_address          = false
  instance_initiated_shutdown_behavior = "terminate"
  placement_group                      = var.placement_group ? aws_placement_group.run[0].name : null
  user_data                            = local.user_data["driver"]

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.driver_volume_gb
    delete_on_termination = true
    tags                  = merge(local.tags, { Name = "simfleet-driver-${count.index + 1}" })
  }

  tags = merge(local.tags, { Name = "simfleet-driver-${count.index + 1}", Role = "driver" })

  lifecycle {
    ignore_changes = [ami, tags["ExpiresAt"], root_block_device[0].tags]
  }
}
