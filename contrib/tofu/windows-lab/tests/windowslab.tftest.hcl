# The module against a mocked provider: no credentials, no AWS calls.
# These hold the properties the lab's README promises, so that an edit that
# drops one fails here rather than in an account: every instance private,
# IMDSv2, terminated by its own halt, tagged with its volume; the security
# group open to its own members only; the bucket reachable only through the
# lab's endpoint. They do not show that AWS accepts the result; the first
# run did (DIVERGENCE 5.1016).

mock_provider "aws" {
  mock_data "aws_ami" {
    defaults = { id = "ami-0123456789abcdef0", name = "mock-image" }
  }
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-west-2a"] }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { bucket = "halostat-windows-lab-mock", arn = "arn:aws:s3:::halostat-windows-lab-mock" }
  }
  mock_resource "aws_vpc_endpoint" {
    defaults = { id = "vpce-0123456789abcdef0" }
  }
}

variables {
  owner = "test-owner"
}

run "one_node_per_windows_release_and_a_linux_control" {
  command = apply

  assert {
    condition     = toset(keys(aws_instance.windows_node)) == toset(["win2019", "win2022", "win2025"])
    error_message = "the default did not raise a node for each of SPEC 27.1's Windows Server releases"
  }
  assert {
    condition = alltrue([for i in concat([aws_instance.hub, aws_instance.linux_node], values(aws_instance.windows_node)) :
    i.associate_public_ip_address == false && i.metadata_options[0].http_tokens == "required" && i.instance_initiated_shutdown_behavior == "terminate"])
    error_message = "an instance asks for a public address, allows IMDSv1, or does not terminate when its dead man's switch halts it"
  }
  assert {
    condition = alltrue([for i in concat([aws_instance.hub, aws_instance.linux_node], values(aws_instance.windows_node)) :
    i.tags["Project"] == "halostat-windows-lab" && i.root_block_device[0].tags["Project"] == "halostat-windows-lab" && i.root_block_device[0].delete_on_termination])
    error_message = "an instance or its root volume is not tagged Project=halostat-windows-lab, or the volume outlives it"
  }
  assert {
    condition     = aws_vpc_security_group_ingress_rule.members.referenced_security_group_id == aws_security_group.lab.id && aws_vpc_security_group_ingress_rule.members.cidr_ipv4 == null
    error_message = "the security group admits something other than its own members"
  }
  assert {
    condition     = jsondecode(aws_s3_bucket_policy.mailbox.policy).Statement[0].Condition.StringEquals["aws:SourceVpce"] == aws_vpc_endpoint.s3.id
    error_message = "the bucket's grant is not conditioned on the lab's own endpoint"
  }
  assert {
    condition     = aws_s3_bucket_public_access_block.mailbox.block_public_policy && aws_s3_bucket_public_access_block.mailbox.restrict_public_buckets
    error_message = "the bucket's public access block is not on"
  }
  assert {
    condition     = strcontains(aws_instance.windows_node["win2022"].user_data, "cmd/$name/$n.ps1") && strcontains(aws_instance.windows_node["win2022"].user_data, "'win2022'")
    error_message = "the Windows user data does not carry the mailbox agent for its own name"
  }
}
