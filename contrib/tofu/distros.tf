# The matrix: which machines this lab can raise, and what each one is for.
#
# # Why these rows
#
# SPEC 27.1 names the platforms this project claims to support. Between
# GitHub's runners, beastie and ref-salt1, the estate already covers
# Ubuntu 24.04, Windows, macOS, FreeBSD and one arm64 Linux. Most rows
# below are a platform SPEC 27.1 lists and **nothing here has ever run
# on**, ordered by what it unlocks in the code rather than by how easy it
# is to boot:
#
#   - The RHEL family was the largest single gap in the build. The
#     dnf/yum provider was written and had never been driven, and
#     `selinux` and `firewalld` could not be implemented at all without a
#     machine that had them. All three have since been done on these rows
#     (DIVERGENCE 5.157, 5.183, 5.175). SPEC 27.1 puts RHEL, Rocky and
#     Alma 8 and 9 in tier 1, which is the tier that promises functional
#     tests.
#   - Alpine is the only row here that is neither glibc nor systemd. The
#     `apk` provider had never been driven either (it has, here: 5.124),
#     and the service layer's non-systemd path has no other machine to
#     prove it on.
#   - openSUSE was the one row that was not about verifying written code:
#     there was no zypper provider, and `pkg` could not claim SUSE until
#     somebody wrote one against a real zypper. That was done on this row
#     (5.176).
#   - Debian 13 and the two other Ubuntu LTS releases are the cheapest
#     rows and the lowest yield, because apt is the best-verified
#     provider in the build. They are here for version drift, which a
#     single ubuntu-24.04 runner cannot show.
#   - The two FreeBSD rows are the exception to "nothing here has ever
#     run on it", and they are here because of how it *is* covered.
#     FreeBSD became tier 1 on 2026-09-16, and its two existing machines
#     are the two least trustworthy kinds: beastie, which is the
#     development host and therefore makes every FreeBSD leg feel
#     covered, and CI's leg, which is an emulated VM booted inside an
#     Ubuntu runner. Neither is a plain FreeBSD machine somebody else
#     installed. DIVERGENCE 5.77's `/sbin/shutdown` failure passed on
#     beastie and failed in CI for exactly this reason. FreeBSD 14 is
#     also the line nothing in this estate runs at all.
#
# # What is not here, and why
#
# **arm64 is absent because Vultr does not sell it.** `vultr-cli plans
# list` offers no ARM or Ampere row at all, so every instance below is
# amd64. SPEC 27.1 asks for tier 1 on "amd64 and arm64", and the arm64
# half stays with ref-salt1 until some other provider covers it. This is
# a gap in the lab, not a gap that the lab closes.
#
# **Amazon Linux 2023 is absent because it is not offered off AWS.** It is
# a tier 1 platform with no machine anywhere in this estate.
#
# # The OS ids are looked up, not written down
#
# Vultr's numeric ids are stable but meaningless, and a wrong one is a
# different distribution rather than an error. The names below are what
# `vultr-cli os list` prints, matched exactly, so a name that stops
# existing fails at plan time with the name in the message instead of
# quietly raising something else.

locals {
  distro_catalog = {
    rocky9 = {
      os_name = "Rocky Linux 9 x64"
      family  = "rhel"
      # dnf, plus the SELinux userland `selinux` was written against
      # (DIVERGENCE 5.183). The `closes` text below is as first written.
      packages = "at quota lvm2 mdadm nftables iptables-nft policycoreutils policycoreutils-python-utils selinux-policy-targeted firewalld rsync tar git curl e2fsprogs util-linux"
      closes   = "dnf provider (never driven), selinux, firewalld; SPEC 27.1 tier 1"
    }

    # The unversioned row in Vultr's catalogue is the 8 series; `Rocky
    # Linux 9 x64` and `Rocky Linux 10 x64` are listed separately. That
    # was an assumption about somebody else's naming when this was
    # written, which is why the bootstrap records /etc/os-release into
    # the facts file rather than trusting the label. The first run
    # settled it: this image reports itself as "AlmaLinux 8.10 (Cerulean
    # Leopard)". The check stays, because the catalogue entry is still
    # unversioned and can be repointed without the name changing.
    alma8 = {
      os_name  = "AlmaLinux x64"
      family   = "rhel"
      packages = "at quota lvm2 mdadm nftables iptables policycoreutils policycoreutils-python-utils selinux-policy-targeted firewalld rsync tar git curl e2fsprogs util-linux"
      closes   = "yum-era RHEL 8, dnf provider on the older line; SPEC 27.1 tier 1"
    }

    alpine = {
      # Vultr versions its Alpine images, and the unversioned name this row
      # used stopped resolving by 2026-12-18, which failed every lab-up and
      # every lab-down that named no rows. 3.24 is the release the OpenRC
      # provider was driven on (evidence.go); 3.25 is also offered.
      os_name = "Alpine Linux 3.24 x64"
      family  = "alpine"
      # musl and OpenRC. `quota-tools` rather than `quota`, which is one
      # of the reasons the bootstrap installs package by package and
      # records what it could not find.
      packages = "at quota-tools lvm2 mdadm iptables nftables rsync tar git curl e2fsprogs util-linux bash"
      closes   = "apk provider (never driven), the non-systemd service path; SPEC 27.1 tier 2"
    }

    opensuse16 = {
      os_name = "openSUSE Leap 16 x64"
      family  = "suse"
      # SPEC 27.1 names SUSE 15; Vultr carries Leap 16, which is the
      # current one. The zypper provider was written against this row
      # (DIVERGENCE 5.176); the `closes` text below is as first written.
      packages = "at quota lvm2 mdadm iptables nftables apparmor-utils rsync tar git curl e2fsprogs util-linux"
      closes   = "zypper (not yet implemented); SPEC 27.1 tier 2"
    }

    debian13 = {
      os_name  = "Debian 13 x64 (trixie)"
      family   = "debian"
      packages = "at quota lvm2 mdadm iptables nftables apparmor-utils rsync tar git curl e2fsprogs util-linux"
      closes   = "Debian 13; SPEC 27.1 tier 1"
    }

    # **The only row that changes the machine it was given.** Vultr's
    # catalogue has no Devuan — `vultr-cli os list` offers Debian and
    # Ubuntu and nothing else that is not systemd — so plan.md §7 item
    # 17's other spelling is what this is: a Debian with
    # `sysvinit-core` in place of `systemd-sysv`, converted at first
    # boot and rebooted into it.
    #
    # It is the same image as `debian13`, deliberately: the difference
    # between the two rows is PID 1 and nothing else, which is what
    # makes a disagreement between them about the `service` module mean
    # something.
    debian13sysv = {
      os_name      = "Debian 13 x64 (trixie)"
      family       = "debian"
      convert_init = "sysvinit"
      packages     = "at quota lvm2 mdadm iptables nftables rsync tar git curl e2fsprogs util-linux"
      closes       = "the sysvinit service provider, which nothing has ever run; SPEC 27.1 tier 1"
    }

    ubuntu2204 = {
      os_name  = "Ubuntu 22.04 LTS x64"
      family   = "debian"
      packages = "at quota lvm2 mdadm iptables nftables apparmor-utils rsync tar git curl e2fsprogs util-linux"
      closes   = "Ubuntu 22.04, the oldest tier 1 Ubuntu; SPEC 27.1 tier 1"
    }

    ubuntu2604 = {
      os_name  = "Ubuntu 26.04 LTS x64"
      family   = "debian"
      packages = "at quota lvm2 mdadm iptables nftables apparmor-utils rsync tar git curl e2fsprogs util-linux"
      closes   = "Ubuntu 26.04, the newest tier 1 Ubuntu; SPEC 27.1 tier 1"
    }

    # The FreeBSD rows carry almost no package list, and that is the
    # point rather than an omission: `pf`, `jail`, `zfs`, `sysrc`, the
    # rc.d scripts, UFS quotas, `fetch` and `sha256` are all in base.
    # What a Linux row installs a package manager to obtain, these
    # machines boot with -- so the list is the handful of things genuinely
    # not in base that a module might drive.
    freebsd14 = {
      os_name  = "FreeBSD 14 x64"
      family   = "freebsd"
      packages = "bash curl git rsync sudo"
      closes   = "FreeBSD 14, which nothing in this estate runs; SPEC 27.1 tier 1"
    }

    freebsd15 = {
      os_name  = "FreeBSD 15 x64"
      family   = "freebsd"
      packages = "bash curl git rsync sudo"
      closes   = "FreeBSD 15 on real hardware rather than beastie or CI's emulated VM; SPEC 27.1 tier 1"
    }

    # A FreeBSD hub whose state directory is UFS, for the SPEC 30 rows
    # that were only ever measured on AWS's UFS image (issue 1054). The
    # root filesystem of Vultr's image is not chosen by anything here,
    # and nothing had recorded what it is, so the UFS is a block volume
    # of its own: newfs'd at first boot, with soft updates, and mounted
    # at /var/db/halostat, which is where a hub keeps its job cache and
    # node files. That is also the layout the AWS runs had, a data volume
    # separate from the image. `ufs_journal` adds soft-updates
    # journaling, the variant issue 1054 lists as never run.
    freebsd15ufs = {
      os_name       = "FreeBSD 15 x64"
      family        = "freebsd"
      packages      = "bash curl git rsync sudo"
      closes        = "a FreeBSD 15 hub on UFS with soft updates; issue 1054"
      ufs_volume_gb = 40
    }
  }

  # An empty `distros` means all of them; naming a subset builds only
  # those rows.
  # `convert_init` is empty for every row that boots the init its
  # distribution ships, which is all of them but one. The default is
  # supplied here rather than written into nine rows, and `selected`
  # builds a map -- whose values must all be the same shape -- so a row
  # that simply omitted the field would be a planning error rather than
  # a default.
  catalog = {
    for name, d in local.distro_catalog : name => merge({ convert_init = "", ufs_volume_gb = 0, ufs_journal = false }, d)
  }

  selected = length(var.distros) == 0 ? local.catalog : {
    for name in var.distros : name => local.catalog[name]
  }
}

# One lookup per selected row. The filter matches the catalogue name
# exactly, so a rename upstream is a planning error naming the string
# that no longer resolves.
data "vultr_os" "distro" {
  for_each = local.selected

  filter {
    name   = "name"
    values = [each.value.os_name]
  }
}
