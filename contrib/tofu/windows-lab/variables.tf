variable "region" {
  description = "The AWS region. The first run (DIVERGENCE 5.1016) was in us-west-2."
  type        = string
  default     = "us-west-2"
}

variable "owner" {
  description = "Who raised the lab, for the Owner tag."
  type        = string
}

variable "windows_versions" {
  description = "Which Windows Server releases get a node, each from Amazon's newest English Full Base image of that release. SPEC 27.1's tier 1 rows are 2019, 2022 and 2025."
  type        = list(string)
  default     = ["2019", "2022", "2025"]

  validation {
    condition     = alltrue([for v in var.windows_versions : contains(["2016", "2019", "2022", "2025"], v)])
    error_message = "windows_versions holds Windows Server release years Amazon publishes an image for: 2016, 2019, 2022 or 2025."
  }
}

variable "hub_type" {
  description = "The hub host's instance type. It runs the hub, the API and the scenario, for four nodes."
  type        = string
  default     = "t3.small"
}

variable "windows_type" {
  description = "Each Windows node's instance type. 4 GiB, because Windows Server with 2 GiB spends the run paging."
  type        = string
  default     = "t3.medium"
}

variable "linux_node_type" {
  description = "The Linux control node's instance type."
  type        = string
  default     = "t3.micro"
}

variable "ttl_minutes" {
  description = "Each instance halts itself this many minutes after first boot, and halting terminates it. A dead man's switch for a forgotten lab, not a replacement for `lab.sh down`."
  type        = number
  default     = 180

  validation {
    condition     = var.ttl_minutes >= 30 && var.ttl_minutes <= 480
    error_message = "ttl_minutes is between 30 and 480."
  }
}

variable "vpc_cidr" {
  description = "The lab's own VPC. Nothing outside it is reachable but S3, through a gateway endpoint."
  type        = string
  default     = "10.77.0.0/16"
}
