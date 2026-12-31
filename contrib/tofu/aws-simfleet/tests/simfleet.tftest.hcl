# The module against a mocked provider: no credentials, no AWS calls.
# What these hold is the configuration RunInstances was dry-run with on
# 2026-11-08 (docs/simfleet-aws-plan.md §3.1), so that an edit that
# drops the dead man's switch, a tag, IMDSv2 or the no-public-address
# rule fails here rather than in an account. They do not show that AWS
# accepts the result; the DryRun and `tofu plan` against the account do.

mock_provider "aws" {
  mock_data "aws_ssm_parameter" {
    defaults = { insecure_value = "ami-0123456789abcdef0" }
  }
  mock_data "aws_subnet" {
    defaults = { availability_zone = "us-east-1a" }
  }
}

variables {
  subnet_id         = "subnet-0000000000000000a"
  security_group_id = "sg-0000000000000000a"
  instance_profile  = "test-profile"
  owner             = "test-owner"
}

run "one_hub_and_drivers_with_the_checked_settings" {
  command = plan

  variables {
    driver_count = 3
    relay_count  = 2
  }

  assert {
    condition     = length(aws_instance.driver) == 3
    error_message = "driver_count = 3 did not plan three drivers"
  }
  assert {
    condition     = length(aws_instance.relay) == 2 && alltrue([for r in aws_instance.relay : r.instance_type == "c7g.4xlarge" && r.tags["Role"] == "relay"])
    error_message = "relay_count = 2 did not plan two hub-sized relays"
  }
  assert {
    condition = alltrue([for i in concat([aws_instance.hub], aws_instance.relay, aws_instance.driver) :
    i.instance_initiated_shutdown_behavior == "terminate"])
    error_message = "an instance does not terminate when it halts, so the dead man's switch would only stop it, and it would go on billing for its volume"
  }
  assert {
    condition = alltrue([for i in concat([aws_instance.hub], aws_instance.relay, aws_instance.driver) :
    i.associate_public_ip_address == false])
    error_message = "an instance asks for a public address"
  }
  assert {
    condition = alltrue([for i in concat([aws_instance.hub], aws_instance.relay, aws_instance.driver) :
    i.metadata_options[0].http_tokens == "required"])
    error_message = "an instance allows IMDSv1"
  }
  assert {
    condition = alltrue([for i in concat([aws_instance.hub], aws_instance.relay, aws_instance.driver) :
    i.root_block_device[0].delete_on_termination && i.root_block_device[0].volume_type == "gp3"])
    error_message = "a root volume would outlive its instance, or is not gp3"
  }
  assert {
    condition = alltrue([for i in concat([aws_instance.hub], aws_instance.relay, aws_instance.driver) :
    i.vpc_security_group_ids == toset(["sg-0000000000000000a"]) && i.subnet_id == "subnet-0000000000000000a"])
    error_message = "an instance is not in the given subnet and security group alone"
  }
  assert {
    condition = alltrue([for i in concat([aws_instance.hub], aws_instance.relay, aws_instance.driver) :
    can(regex("shutdown -h \\+240 ", i.user_data))])
    error_message = "the user data does not halt the instance after ttl_minutes"
  }
  assert {
    condition = alltrue([for i in concat([aws_instance.hub], aws_instance.relay, aws_instance.driver) :
      can(i.tags["ExpiresAt"]) && i.tags["Project"] == "halostat-simfleet" && i.tags["Owner"] == "test-owner" &&
    i.root_block_device[0].tags["Project"] == "halostat-simfleet" && can(i.root_block_device[0].tags["ExpiresAt"])])
    error_message = "an instance or its root volume is missing ExpiresAt, Project or Owner"
  }
  assert {
    condition     = aws_instance.hub.instance_type == "c7g.4xlarge" && aws_instance.driver[0].instance_type == "c7g.xlarge"
    error_message = "the default sizes are not the plan's"
  }
  assert {
    condition     = length(aws_placement_group.run) == 0
    error_message = "a placement group was planned without being asked for"
  }
}

run "placement_group_when_asked" {
  command = plan

  variables {
    placement_group = true
    ttl_minutes     = 60
  }

  assert {
    condition     = length(aws_placement_group.run) == 1 && aws_placement_group.run[0].strategy == "cluster"
    error_message = "placement_group = true did not plan one cluster placement group"
  }
  assert {
    condition     = can(regex("shutdown -h \\+60 ", aws_instance.hub.user_data))
    error_message = "ttl_minutes = 60 did not reach the user data"
  }
  assert {
    condition     = length(aws_instance.relay) == 0 && length(aws_instance.leaf_relay) == 0
    error_message = "a relay was planned without being asked for"
  }
}

# Plan step 6: 100,000 through two tiers, four leaf relays behind two
# middle relays, and 21 drivers (20 and an observer).
run "two_tiers_of_relays" {
  command = plan

  variables {
    relay_count      = 2
    leaf_relay_count = 4
    driver_count     = 21
    leaf_relay_type  = "c7g.2xlarge"
  }

  assert {
    condition     = length(aws_instance.leaf_relay) == 4 && alltrue([for r in aws_instance.leaf_relay : r.instance_type == "c7g.2xlarge" && r.tags["Role"] == "leaf-relay"])
    error_message = "leaf_relay_count = 4 did not plan four leaf relays of leaf_relay_type"
  }
  assert {
    condition     = alltrue([for r in aws_instance.relay : r.instance_type == "c7g.4xlarge"])
    error_message = "leaf_relay_type changed the middle relays' size"
  }
  assert {
    condition     = [for r in aws_instance.leaf_relay : r.tags["Middle"]] == ["1", "1", "2", "2"]
    error_message = "the leaf relays are not grouped two to a middle relay, in order, as setup-relays -tiers 2 -fanout 2 lays them out"
  }
  assert {
    condition     = [for r in output.leaf_relays : r.middle] == [1, 1, 2, 2]
    error_message = "the leaf_relays output does not say which middle relay each leaf is behind"
  }
  assert {
    condition     = [for r in aws_instance.leaf_relay : r.tags["Name"]] == ["simfleet-leaf-1", "simfleet-leaf-2", "simfleet-leaf-3", "simfleet-leaf-4"]
    error_message = "the leaf relays' names are not simfleet-leaf-1 to 4"
  }
  assert {
    condition = alltrue([for i in aws_instance.leaf_relay :
      i.instance_initiated_shutdown_behavior == "terminate" && i.associate_public_ip_address == false &&
      i.metadata_options[0].http_tokens == "required" &&
      i.root_block_device[0].delete_on_termination && i.root_block_device[0].volume_type == "gp3" &&
      i.vpc_security_group_ids == toset(["sg-0000000000000000a"]) && i.subnet_id == "subnet-0000000000000000a" &&
      can(regex("shutdown -h \\+240 ", i.user_data)) &&
      i.tags["Project"] == "halostat-simfleet" && can(i.tags["ExpiresAt"]) &&
    i.root_block_device[0].tags["Project"] == "halostat-simfleet" && can(i.root_block_device[0].tags["ExpiresAt"])])
    error_message = "a leaf relay does not have the settings RunInstances was checked with: terminate on halt, no public address, IMDSv2, a gp3 root deleted with it, the given subnet and group, the dead man's switch, and the tags"
  }
  assert {
    condition     = length(aws_instance.driver) == 21
    error_message = "driver_count = 21 did not plan 21 drivers"
  }
}

# setup-relays gives every middle relay the same number of leaves.
run "leaf_relays_that_do_not_divide_among_the_middle_tier_are_refused" {
  command = plan

  variables {
    relay_count      = 2
    leaf_relay_count = 3
  }

  expect_failures = [aws_instance.leaf_relay]
}

run "leaf_relays_with_no_middle_tier_are_refused" {
  command = plan

  variables {
    leaf_relay_count = 2
  }

  expect_failures = [aws_instance.leaf_relay]
}

run "more_drivers_than_step_6_needs_is_refused" {
  command = plan

  variables {
    driver_count = 25
  }

  expect_failures = [var.driver_count]
}

run "a_long_ttl_is_refused" {
  command = plan

  variables {
    ttl_minutes = 600
  }

  expect_failures = [var.ttl_minutes]
}
