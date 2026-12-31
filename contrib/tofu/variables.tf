# What a run of this lab can be told, and what it refuses to be told.

variable "region" {
  description = "Vultr region code for every instance, e.g. ewr, ord, fra. `vultr-cli regions list` has the set."
  type        = string
  default     = "ewr"
}

# 2 GB rather than 1. A `go build ./...` of this tree does not fit
# comfortably in 1 GB, and an instance that OOMs halfway through a
# compile reports a failure that has nothing to do with the distribution
# under test -- which is the one kind of noise a lab like this cannot
# afford, because the whole point is to believe what it says about a
# platform nothing else here covers.
variable "plan" {
  description = "Vultr plan ID for every instance. `vultr-cli plans list` has the set and the prices."
  type        = string
  default     = "vc2-1c-2gb"
}

variable "ssh_public_key_path" {
  description = "Public key installed for root on every instance."
  type        = string
  default     = "~/.ssh/id_ed25519.pub"
}

# There is no default, and that is deliberate.
#
# These are internet-facing machines that accept key-only root SSH and
# exist to be handed a source tree and told to run it as root. A default
# here would eventually be the default somebody ran with. `make lab-up`
# fills it from the operator's current public address; setting it by hand
# is the documented alternative.
variable "allowed_ssh_cidrs" {
  description = "Addresses permitted to reach SSH. Set by `make lab-up`; see contrib/tofu/README.md to set it by hand."
  type        = list(string)

  validation {
    condition     = length(var.allowed_ssh_cidrs) > 0
    error_message = "allowed_ssh_cidrs is empty, which would create instances nothing can reach. `make lab-up` sets it from your current public address."
  }

  # Each entry must parse as a CIDR, and must not be wide enough to be "the
  # internet" rather than somebody's network. The first version of this check
  # refused the single string "0.0.0.0/0", which is the one spelling nobody
  # would type by accident-in-the-right-direction: "0.0.0.0/1" with
  # "128.0.0.0/1" is the same whole internet, and so is "::/0", "1.2.3.4/0" or
  # any other /0 (issue 321, section 5). So the test is the prefix length, not
  # the string: at least /8 for IPv4 (one very large network, but not
  # everyone) and /32 for IPv6 (a provider's allocation is a /32, and a home
  # connection a /56 or /64). This stops a mistake; a person who lists 256 /8s
  # has meant it.
  validation {
    condition = alltrue([
      for c in var.allowed_ssh_cidrs :
      can(cidrhost(c, 0)) && tonumber(split("/", c)[1]) >= (strcontains(c, ":") ? 32 : 8)
    ])
    error_message = "every allowed_ssh_cidrs entry must be a CIDR no wider than /8 (IPv4) or /32 (IPv6); anything wider, including 0.0.0.0/0, 0.0.0.0/1, ::/0 and a malformed value, opens key-only root SSH on every instance to a large part of the internet. These hosts run a source tree as root; scope this to an address you control."
  }
}

# Which rows of the matrix in distros.tf to build.
#
# The default is every one, because the reason the lab exists is that no
# single machine here covers them. Naming a subset is for iterating on
# one distribution's defect without paying for the other six.
variable "distros" {
  description = "Subset of the distros.tf matrix to create. Empty means all of them."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for d in var.distros : contains(keys(local.distro_catalog), d)])
    error_message = "One or more names are not rows of the matrix in distros.tf. `make lab-distros` lists them."
  }
}

variable "go_version" {
  description = "Go toolchain installed on each instance. Keep this equal to the toolchain line in go.mod."
  type        = string
  default     = "1.27.5"
}

# The checksum of the tarball that version resolves to, so a machine that
# was handed something else stops rather than testing it.
#
# From https://go.dev/dl/?mode=json&include=all for
# go1.27.5.linux-amd64.tar.gz. It has to move whenever go_version does,
# and the bootstrap fails loudly when the two disagree -- an unverified
# toolchain quietly installed is how a lab starts reporting on a
# compiler nobody chose.
variable "go_sha256" {
  description = "SHA-256 of go<go_version>.linux-amd64.tar.gz."
  type        = string
  default     = "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
}

# The FreeBSD rows download a different tarball, so they check a
# different digest. One variable covering both would have meant the
# FreeBSD rows verifying nothing, which is worse than not verifying
# visibly.
#
# From https://go.dev/dl/?mode=json&include=all for
# go1.27.5.freebsd-amd64.tar.gz.
variable "go_sha256_freebsd" {
  description = "SHA-256 of go<go_version>.freebsd-amd64.tar.gz."
  type        = string
  default     = "b1df1ca97048c895fd50b3948847fc48a291f7dad477067d2f2ef612411ae368"
}

variable "label_prefix" {
  description = "Prefix for instance labels and tags, so these are distinguishable from anything else on the account."
  type        = string
  default     = "halostat-lab"
}

# Whether instances may reach each other's hub port. See the rule in
# main.tf for why it is off by default and what it opens when on.
variable "open_hub_port" {
  description = "Allow TCP hub_port between the instances this run raises, and from nowhere else. Off by default."
  type        = bool
  default     = false
}

variable "hub_port" {
  description = "The port opened by open_hub_port: the hub's listener, 4510 unless the hub is configured otherwise."
  type        = number
  default     = 4510

  validation {
    condition     = var.hub_port >= 1 && var.hub_port <= 65535 && floor(var.hub_port) == var.hub_port && var.hub_port != 22
    error_message = "hub_port must be a whole number from 1 to 65535, and not 22: SSH is already open, to the operator only, and opening it between instances is not what this variable is for."
  }
}

# Further TCP ports between the lab's own instances, beyond the hub port.
#
# For a run whose second host is a client of something other than the hub:
# agentless mode, where the hub ssh's to its target (22); a drift report
# relayed to an MTA on another row (a submission port); a directory or an
# identity provider on one row and the API on another. Each port is opened
# exactly as the hub port is -- from each instance's own address as a /32,
# to the instances of this run, and from nowhere else -- so 22 is allowed
# here where hub_port refuses it: between instances is the point of this
# variable, and SSH from the outside is still the operator's alone.
variable "internal_ports" {
  description = "Extra TCP ports opened between this run's instances only, as hub_port is. Empty by default."
  type        = list(number)
  default     = []

  validation {
    condition     = alltrue([for p in var.internal_ports : p >= 1 && p <= 65535 && floor(p) == p])
    error_message = "every internal_ports entry must be a whole number from 1 to 65535."
  }
}

# A row whose first boot is the operator's user-data rather than the lab's.
#
# For a run of cloud-init itself: a fresh instance that boots a script the
# runbook gives (chapter 31's user-data section), not the lab bootstrap. The
# map is row name to a file path; the file's contents are that row's
# user_data, verbatim. Such a row gets none of the bootstrap -- no Go, no
# package list, no ready file, password SSH left as the image has it behind
# the same operator-only firewall -- so `make lab-test` refuses it, which is
# correct: it is not a lab test host. Linux rows only, since a FreeBSD row's
# boot script is a Vultr startup script, not cloud-init.
#
# The file is read into the state, so whatever it holds (a bootstrap token,
# say) is in terraform.tfstate until `make lab-down`. Use a token that is
# short-lived and single-use, which chapter 31 asks for anyway.
variable "user_data_files" {
  description = "Row name to a file whose contents replace the lab bootstrap as that row's cloud-init user_data. Linux rows only."
  type        = map(string)
  default     = {}

  validation {
    condition     = alltrue([for name, path in var.user_data_files : contains(keys(local.distro_catalog), name) && local.distro_catalog[name].family != "freebsd"])
    error_message = "user_data_files names a row that is not in distros.tf, or a FreeBSD row, whose image does not run cloud-init."
  }
}

variable "ufs_block_type" {
  description = "Vultr block storage type for a row's UFS volume: high_perf (NVMe) or storage_opt (HDD). Not every region has both; `vultr-cli regions list` says which."
  type        = string
  default     = "high_perf"

  validation {
    condition     = contains(["high_perf", "storage_opt"], var.ufs_block_type)
    error_message = "ufs_block_type is high_perf or storage_opt."
  }
}
