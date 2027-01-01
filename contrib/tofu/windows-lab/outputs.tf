# What lab.sh needs: the bucket and its URL as the instances see it, the
# hub's address for the nodes, and each host's image for the record.

output "bucket" {
  value = aws_s3_bucket.mailbox.bucket
}

output "mailbox" {
  value = local.mailbox
}

output "hub" {
  value = {
    id         = aws_instance.hub.id
    private_ip = aws_instance.hub.private_ip
    type       = aws_instance.hub.instance_type
    ami        = aws_instance.hub.ami
    ami_name   = data.aws_ami.al2023.name
  }
}

output "nodes" {
  description = "Every node by its node ID, with the platform the scenario writes its paths for."
  value = merge(
    { for name, i in aws_instance.windows_node : name => {
      id         = i.id
      private_ip = i.private_ip
      type       = i.instance_type
      platform   = "windows"
      ami        = i.ami
      ami_name   = data.aws_ami.windows[local.windows_nodes[name]].name
    } },
    { lnx1 = {
      id         = aws_instance.linux_node.id
      private_ip = aws_instance.linux_node.private_ip
      type       = aws_instance.linux_node.instance_type
      platform   = "linux"
      ami        = aws_instance.linux_node.ami
      ami_name   = data.aws_ami.al2023.name
    } },
  )
}

output "expires_at" {
  value = local.expires_at
}
