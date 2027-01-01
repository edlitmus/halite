package builtin

import (
	"sort"
	"strings"

	"github.com/halostat/halostat/internal/doctor"
	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
)

// registerEvidence declares what has actually been demonstrated about
// each module's dealings with the tool it drives.
//
// # The default is "assumed", and earning better has been the work
//
// A module that mutates a machine mostly works by running another
// program and reading what it says back. A unit test supplies that
// output, so it establishes that the parser reads what the test author
// believed the tool prints — and that belief has been wrong three times
// in two weeks. `pf` matched no rule at all on a real host while its
// idempotence test passed, because the fixture was written in the
// module's own spelling (DIVERGENCE 5.31). Before that, `timezone`'s
// fixture forced the file branch on a platform that drives
// `systemsetup`, and `hostname`'s did the same to FreeBSD's `sysrc`
// branch (plan.md §1.3, §1.4). Each looked like coverage.
//
// `Assumed` is the zero value on purpose: a module nobody has
// classified must read as "nobody looked", not as "fine". DIVERGENCE
// 5.33 wrote the table down per module and it was mostly `Assumed`
// then; 5.35 through 5.38 drove all but two of the root-mutating
// modules against their real tools on real machines, and `apparmor`
// closed since (DIVERGENCE 5.37's route 1 — a machine whose `aa-*`
// tools actually parse its own profile tree, unlike the one 5.37
// found), and `snap`'s reading closed with it (DIVERGENCE 5.28).
// `mac_softwareupdate` was the last of that run, and it closed the way
// its note says -- `--download` against Apple's real service on the
// `macos` leg, with the machine's version unchanged afterwards, which
// is the claim that module is built around. The release gate passed
// for the first time on 2026-09-18, and stayed that way until `pro`
// arrived: a new module is `Assumed` on the day it lands, which is the
// correct state for it and not a regression of this paragraph's claim.
// **Read this table, not this comment, for which modules are red today**
// — a sentence here saying "nothing is Assumed" is exactly the kind of
// claim DIVERGENCE 5.145/5.166 found going stale the moment the next
// module landed, and the point of the table is that it cannot.
//
// `mac_assistive` was the other, deferred deliberately because
// the only way to close it is a standing manual grant. It is no longer
// here: a module nobody can demonstrate and nobody intends to is not
// something to ship red forever, so it was taken out of the build
// (5.119). That is the second of the two ways past this gate, and the
// one the gate's own text offers alongside doing the work.
//
// The six that closed did so the only way this row can: by hand on a
// real Mac under `sudo`. `mac_defaults` went first and found two
// defects no unit test could reach (5.114); `mac_user`, `mac_group`
// and `mac_shadow` followed as one account arc and found none, which
// is its own kind of result (5.115); `mac_power` found a setting the
// tool reports and cannot write (5.116); `mac_keychain` found a
// removal that could not converge and a read that failed for root and
// nobody else (5.118).
// `exec.Registry` appends the note to a *failing* mutation, and
// `sys.evidence` and `doctor` answer it on request.
//
// # What each level means here
//
//   - Hardware: the module's *mutating* path has been run against the
//     real tool on a real machine, and the note says which.
//   - Captured: the module has been run against the real tool, but only
//     reading it — nothing has watched this module change anything.
//   - Assumed: the fixtures were written from documentation or from what
//     the author expected the tool to print. The note says what is
//     assumed.
//
// A claim here is a claim about *this project's own history*, not about
// what looks plausible. Nothing is promoted because the code reads well.
func registerEvidence(r *Registries) {
	for module, e := range moduleEvidence {
		r.Exec.SetEvidence(module, e)
	}
}

var moduleEvidence = map[string]exec.Evidence{
	// ---- Mutated a real system ----

	"pkg": {Level: exec.Hardware, Note: "the apt provider installed packages in a " +
		"highstate on a real Ubuntu node and converged, and its optional capabilities " +
		"were run on Ubuntu 24.04 (DIVERGENCE 4.5); `info_installed`, `file_dict`, " +
		"`download` and `list_downloaded` were checked field by field against real " +
		"dpkg-query and dpkg-deb, and `autoremove` really reclaimed a package in the " +
		"fleet container (5.40). The Chocolatey provider has only been read from, and " +
		"pacman, and the dnf provider under its `yum` spelling (EL7's yum 3), have not " +
		"been driven at all. **pkgng has**: all four " +
		"states -- `installed`, `removed`, `latest` and `purged` -- are driven through " +
		"SPEC 11.6's conformance harness as root on the `freebsd` leg of `fleet.yml`, " +
		"against real pkg(8) on FreeBSD 15.1-RELEASE, four applications of each. `dnf` " +
		"is driven the same way in the lab, where `pkg.installed` on the RedHat family " +
		"did not work at all until that run found `dnf install -C` refusing to download " +
		"the package it was installing (DIVERGENCE 5.157). Not covered for either: " +
		"`upgrade`, and `latest` against a package that is installed and outdated -- the " +
		"case stages an absent package, which the state installs, so what it establishes " +
		"is that the offered version and the installed version are spelled the same way. " +
		"Pins, on 2026-10-16 as root on beastie (FreeBSD 15.1-RELEASE-p5, pkg 2.8.4): " +
		"`pkg.installed` pinned `sl` to the repository's 5.02_1 installed it and converged " +
		"on the second run; a pin the repository lacks failed with pkg's own refusal and " +
		"installed nothing; a wildcard it did not meet failed on both runs. Before that " +
		"run the pin never reached pkg at all (DIVERGENCE 5.334). Not covered: a pin " +
		"spelled with an origin, and a downgrade, which a FreeBSD repository carrying one " +
		"version cannot offer. apk's pins were not run. " +
		"**apk too**: " +
		"on Alpine 3.24 in the lab a package was installed through `pkg.install`, read " +
		"back through `list_pkgs`, `version` and `file_list` -- the owner capability's " +
		"first run anywhere -- and removed, each answer checked against apk itself rather " +
		"than against another reader here, and the install broken on purpose to watch the " +
		"test fail. Not covered there: `list_upgrades` parsed an empty answer because the " +
		"instance had nothing to upgrade, and `pkg.upgrade` was not run at all " +
		"(DIVERGENCE 5.124). **zypper too**, on 2026-09-30, as root on the lab's " +
		"openSUSE Leap 16.0 (zypper 1.14.101, rpm 4.20.1): `tree` installed through " +
		"`zypperpkg.install`, read back through `version`, `latest_version`, `file_list` " +
		"and `owner` (then `rpm -qf --queryformat %{NAME}`; the rpm.owner argv both rpm " +
		"providers send since DIVERGENCE 5.177 was captured on Rocky 9.8 and AlmaLinux 8.10 " +
		"and has not been run on Leap), held with a zypper lock that really stopped `pkg.remove`, unheld and " +
		"removed, each answer checked against rpm or zypper directly; `pkg.latest` " +
		"upgraded an installed, outdated `libX11-data` one release and converged on a " +
		"second run, and `pkg.installed` pinned to the old release brought it back, which " +
		"is the `--oldpackage` path; one unreachable repository added, with `pkg.install` " +
		"succeeding past zypper's exit 106 and `refresh_db` failing on it; `list_repos` " +
		"matched /etc/zypp/repos.d and `list_upgrades` (28 packages) matched rpm; and all " +
		"four states through the conformance harness. Each of six deliberate breaks was " +
		"watched failing there (DIVERGENCE 5.176). Not covered: `pkg.upgrade` (a whole-" +
		"system `zypper update` on a machine kept for testing one thing), exit codes " +
		"100-103 and 107, which were never produced, repository priorities and vendor " +
		"stickiness (every repository had priority 99), and SLES, which was not run. " +
		"**Both RPM providers are now re-driven by CI**: `fleet.yml`'s `rpm` legs (DIVERGENCE 5.178) run the " +
		"four conformance `pkg` states through the dnf provider in Rocky 9.8 and AlmaLinux 8.10 containers and " +
		"through the zypper provider, with all four `TestLiveZypper*` tests, in an openSUSE Leap 16.0 " +
		"container -- whose image installs the oldest `libX11-data` the mirrors offer so that the `pkg.latest` " +
		"upgrade and the `--oldpackage` pin have something to do. All passed on Fleet run 36778900509, against " +
		"the distributions' real mirrors. **Homebrew had never been run the way a node runs it**, and did not " +
		"work: Homebrew refuses root on every command, and the provider ran brew as whoever ran the node, so as " +
		"root every `pkg` call on a Mac failed (DIVERGENCE 5.188). It now runs brew as the account that owns the " +
		"brew binary. Driven as root through `halostat-node call` on macOS 26.7.1 (arm64, Homebrew 7.0.7 under " +
		"/opt/homebrew, owned by an ordinary account in 9 groups): `latest_version`, `install`, `hold`, " +
		"`list_holds`, `unhold` and `remove` of `hello`, the keg and its link owned by brew's owner afterwards " +
		"and nothing new under /opt/homebrew owned by root. `list_pkgs` reads `brew info --json=v2 --installed` " +
		"since a half-removed cask made `brew list --versions` exit 1 (DIVERGENCE 5.189); it returns 389 formulae " +
		"and 13 casks on that Mac as an ordinary user and as root, where `TestLiveMacBrewPkgAsRoot` then passed " +
		"in full, the linked version of each formula, and is checked against " +
		"fixtures captured there. Not handled: a formula and a cask sharing a name, where the cask's version is " +
		"reported. `latest_version` tells " +
		"\"no such package\" (brew's `No available formula` error) from brew failing, which it used to read as the " +
		"same thing; run on that Mac for a formula, a name brew lacks, and brew refusing to run (DIVERGENCE 5.190). " +
		"For a cask it reads the `casks` half brew answers under, " +
		"which it used to ignore, so `pkg.latest` reported every cask current; `pkg.latest` in test mode on that " +
		"Mac now plans an outdated cask's upgrade and an absent cask's install (DIVERGENCE 5.191). Not covered: " +
		"the cask upgrade itself, which is `brew install` and upgrades by Homebrew's source rather than by " +
		"anything watched; casks versioned `latest` or with a comma-separated build; `upgrade` and `list_upgrades` against an outdated formula; installing or removing a cask; and a node started by launchd " +
		"rather than sudo. Intel Macs are not supported (decided 2026-10-01), so their /usr/local layout " +
		"is not a gap here. Before the `list_pkgs` fix, `TestLiveMacBrewPkgAsRoot` ran as root on the same Mac and everything " +
		"passed but `list_pkgs`, for the cask reason above, and a build with the account switch removed failed it. **On CI** the `macos` leg ran it as root on a " +
		"hosted macOS 15.7.9 runner, brew owned by `runner` in 17 groups -- past the sixteen the credential " +
		"switch caps (5.120) -- and it passed, install through removal (Fleet run 36911071275). **`pkg.installed` checks, after an " +
		"install, that each package it installed is present** (DIVERGENCE 5.440): shown against a scripted manager " +
		"that exits 0 and installs nothing, and against one whose list cannot be re-read; never against a real " +
		"manager doing that, which nobody here has induced. The ordinary install-and-confirm path runs on the " +
		"fleet's live legs"},
	// `cmd` had no row at all until the gate could see it. It was outside
	// the selection because that read `strings.Contains(p, "root")` over
	// the free-text Privileges field, and `cmd` says "whatever the command
	// needs" -- so the module that runs arbitrary code was outside the one
	// check written to catch a module nobody had considered. DIVERGENCE
	// 5.140.
	"cmd": {Level: exec.Hardware, Note: "runs real binaries and real shells through " +
		"`exec.OSRunner` throughout this package's tests -- `cmd.script` writing, running and " +
		"removing a real script, `cmd.exec_code`, the background form returning a real pid, and " +
		"the shell path saying so -- on every platform CI builds for, and the estate's own tree " +
		"drives `cmd.run` at 54 call sites. `RunAs` is the part that needs root and it has been " +
		"watched on the macOS leg, where it found an account in more than sixteen groups failing " +
		"as fork/exec (5.120). Three limits: `umask` is exercised by unit tests rather than by " +
		"watching a file's mode on a real run as root; the Windows shell path is built and its " +
		"quoting is unverified against cmd.exe; and there is no single tool to capture here, " +
		"because what this module drives is whatever the caller names",
	},
	"file": {Level: exec.Hardware, Note: "writes, reads, moves, links and removes real files " +
		"on a real filesystem throughout this package's tests, and `patch` drives the real " +
		"`patch` binary -- which is where running it found that an already-applied patch is " +
		"*reversed* rather than refused unless `--forward` is passed (DIVERGENCE 5.63). Two " +
		"limits: nothing here has written a file it does not own, so the `chown` path is " +
		"exercised only where the account already matches, and `patch` is " +
		"unexercised on Windows because the binary that runtime resolves there -- " +
		"Strawberry Perl's patch 2.5.9 -- aborts on an ordinary unified diff. The SELinux pair, " +
		"`get_selinux_context` and `set_selinux_context`, was driven on 2026-09-30 on Rocky Linux 9.8 " +
		"(coreutils 8.32) and AlmaLinux 8.10 (coreutils 8.30), both enforcing: read against `ls -Z`, " +
		"`chcon -u` and `-t` predicted, applied and converged, `persist` adding the fcontext rule that " +
		"survived a `restorecon -F`, and a symlink refused; on Debian 13, with no SELinux, the read " +
		"fails with stat's own reason rather than answering (DIVERGENCE 5.183). `role` and `range` " +
		"were never passed to chcon. On Windows, on 2027-01-01, a hub on another host drove `file.managed` " +
		"with `makedirs` and `file.write` under `C:\\` on Windows Server 2019 (10.0.17763), 2022 " +
		"(10.0.20348) and 2025 (10.0.26100) Datacenter, EC2 t3.medium, as SYSTEM, each file read back " +
		"by a separate agent on the node (DIVERGENCE 5.1015); ownership, ACLs and `patch` were not " +
		"exercised there"},
	"ps": {Level: exec.Hardware, Note: "read and signalled against the real process table " +
		"on every platform the suite runs, and there are **three** readers rather than " +
		"two: FreeBSD's libxo JSON, procps' columns, and BusyBox's, which is neither a " +
		"dialect of the others nor able to report %cpu or %mem at all. Each is parsed from " +
		"what the machine's own `ps` printed -- the BusyBox one against Alpine 3.24 in this " +
		"project's lab, where the procps spelling had been failing outright with " +
		"`unrecognized option: w`, and where the sizes arrive abbreviated (`1.1g`) and " +
		"lossy. The percentages come back nil there rather than zero, and `ps.top by: cpu` " +
		"refuses by name rather than ordering on a number that node cannot measure. Also " +
		"and the mutating half is demonstrated against processes the test started and " +
		"marked, killed by pid and by pattern, with test mode shown to change nothing. " +
		"No root is involved, which is the limit worth naming: signalling *another " +
		"account's* process is the case that needs privilege and it has not been run. " +
		"The refusal to signal init or the node's own process (DIVERGENCE 5.436) is shown " +
		"against a scripted procps table only, which is the column format and so does not " +
		"run on FreeBSD; the live tests above were rerun on Ubuntu 24.04 with it in place " +
		"and pass, but no real init or node process was ever signalled, on purpose"},
	"zpool": {Level: exec.Hardware, Note: "driven against real pools on Linux with " +
		"OpenZFS 2.2.2, which found two defects in reading `zpool list` that the fixtures had agreed with " +
		"(DIVERGENCE 4.7). On FreeBSD, `zpool.present` and `zpool.absent` run through the conformance " +
		"harness as root on the `freebsd` leg of `fleet.yml`, against a pool made on a file image on " +
		"FreeBSD 15.1-RELEASE, and passed on Fleet run 37014660256 -- this note said FreeBSD was not " +
		"covered after it was (DIVERGENCE 5.200). `zpool.healthy` has only been run against pools that are healthy"},
	// The four rows below arrived with the release gate's reading of state
	// signatures (DIVERGENCE 5.200). Each is a state module that changes the
	// machine itself, with no mutating execution function behind it, so the
	// gate never saw it -- and each had already been run against the real
	// thing on CI's live legs, through SPEC 11.6's conformance harness, which
	// applies in test mode, applies, applies again and checks the second run
	// changes nothing. The work had been done; nothing said so.
	"group": {Level: exec.Hardware, Note: "`group.present` and `group.absent` run through the " +
		"conformance harness as root, creating and removing a real group, on the `linux` leg " +
		"(Ubuntu 24.04, `groupadd`/`groupdel`), the `freebsd` leg (FreeBSD 15.1-RELEASE, `pw`) and the " +
		"`macos` leg (macOS 15, `dseditgroup`), and passed on all three on Fleet run 37014660256; " +
		"`TestLiveGroupGid` and `TestLiveGroupMembers` drive gids and membership on the same legs. " +
		"Not covered: Windows, where there is no provider"},
	"host": {Level: exec.Hardware, Note: "`host.present` and `host.absent` run through the " +
		"conformance harness as root against the machine's real /etc/hosts on the `linux` (Ubuntu " +
		"24.04), `freebsd` (FreeBSD 15.1-RELEASE) and `macos` (macOS 15) legs of `fleet.yml`, and " +
		"passed on all three on Fleet run 37014660256. Not covered: Windows's hosts file"},
	"cron": {Level: exec.Hardware, Note: "`cron.present` and `cron.absent` run through the " +
		"conformance harness as root against the real crontab on the `linux` (Ubuntu 24.04), " +
		"`freebsd` (FreeBSD 15.1-RELEASE) and `macos` (macOS 15) legs of `fleet.yml`, and passed on all " +
		"three on Fleet run 37014660256. Another account's crontab -- the `user:` argument, which is " +
		"what needs root -- is `TestLiveCronForAnotherAccount`: on the same three legs on Fleet run " +
		"37062195477 it added a job for a throwaway account and converged, the system's own `crontab -u " +
		"<account> -l` showed it, root's crontab was byte-for-byte unchanged, `absent` removed it, and a " +
		"`present` for an account that does not exist failed without touching root's (DIVERGENCE " +
		"5.211). The module writes only through crontab(1); the spool files it left were root's 0600 on " +
		"FreeBSD and macOS and the account's 0600 on Linux, as each crontab(1) makes them. Not covered: " +
		"whether the daemon fires a job installed this way"},
	"ssh_auth": {Level: exec.Hardware, Note: "`TestLiveSSHFilesForAnotherAccount` ran as root on " +
		"the `linux` (Ubuntu 24.04), `freebsd` (FreeBSD 15.1-RELEASE) and `macos` (macOS 15) legs of " +
		"`fleet.yml` and passed on all three on Fleet run 37045269819: for a throwaway account, " +
		"`present` put a key in that account's own ~/.ssh/authorized_keys and converged, the directory " +
		"was 0700 and the file 0600, both owned by the account, and `absent` removed the key and " +
		"converged. With the hand-over removed it failed on all three legs with the files owned by uid " +
		"0 (Fleet run 37046115494), which is the defect it was written with the fix for: a root-owned " +
		"key file sshd cannot read as the account (DIVERGENCE 5.200). The editing itself is also held " +
		"by the conformance harness on every CI leg against a file named with `config`. A `config` " +
		"inside the account's home goes through the same refusal of the account's links: " +
		"`TestLiveSSHConfigInsideHomeRefusesALink` ran as root on 2026-11-04 on FreeBSD 15.1-RELEASE-p6 " +
		"(a Bastille jail on beastie), Ubuntu 22.04.5 (an EC2 host) and macOS 27.2 arm64 (mini-me), failing on main with a root file " +
		"chowned to the account through a linked ~/.ssh, and passing with the fix (DIVERGENCE 5.569). " +
		"Not covered: `options` beyond none, and a home directory that does not exist yet"},
	"ssh_known_hosts": {Level: exec.Hardware, Note: "the same test, on the same three legs and " +
		"the same Fleet run 37045269819, put a declared host key in a throwaway account's " +
		"~/.ssh/known_hosts as root and removed it, each converging, the file 0644 and owned by the " +
		"account; with the hand-over removed it was root's (Fleet run 37045269819 passing, 37046115494 " +
		"failing; DIVERGENCE 5.200). A `config` naming ~/.ssh/known_hosts through a linked ~/.ssh " +
		"wrote into the link's target as root on main and is refused with the fix, on FreeBSD 15.1, " +
		"Ubuntu 22.04.5 and macOS 27.2 on 2026-11-04 (DIVERGENCE 5.569). Not covered: `ssh-keyscan`, for a host with no key declared, " +
		"which reaches the network and has not been run at all"},
	"zfs": {Level: exec.Hardware, Note: "`zfs.filesystem_present` and `zfs.absent` run through " +
		"the conformance harness as root on the `freebsd` leg of `fleet.yml`, creating and destroying " +
		"a real dataset in a pool made on a file image, on FreeBSD 15.1-RELEASE, and passed on Fleet " +
		"run 37014660256; the `linux` leg skips them, having no ZFS. Not covered: OpenZFS on Linux " +
		"for these states (zpool's reading was checked there), dataset properties beyond creation, and " +
		"the delegated, non-root path"},
	"win_registry": {Level: exec.Hardware, Note: "writes and reads real values in a real " +
		"registry hive on every Windows run (DIVERGENCE 4.6)"},
	"win_task": {Level: exec.Hardware, Note: "registers a real scheduled task through " +
		"`schtasks` and converges against it on every Windows run (DIVERGENCE 4.6)"},
	"win_dacl": {Level: exec.Hardware, Note: "grants, tightens and removes real access " +
		"control entries on every Windows run (DIVERGENCE 4.6)"},
	"firewall": {Level: exec.Hardware, Note: "the pf provider was driven on a real FreeBSD " +
		"host — status, enable, allow and absent, idempotent across runs — and that run " +
		"found a defect no test had, so no rule matched itself and `firewall.absent` " +
		"could remove nothing (DIVERGENCE 5.31). Still not seen on hardware: the anchor " +
		"refusal refusing. A port list still cannot match, because pf expands one. The " +
		"ufw provider has not been driven at all"},

	// ---- Mutated a real Debian, in `make fleetcheck`'s container ----
	//
	// The container is thrown away and is not a machine anybody depends
	// on, and the note says so. What it is *not* is a stand-in: the
	// binary is Debian's own `dpkg` at Debian's own version, reading
	// Debian's own package database, and the writes below really happen.
	// The scope it does not cover is the other distributions and the
	// other init systems, which is the same caveat 4.5 makes about the
	// one real Ubuntu node.

	"dpkg": {Level: exec.Hardware, Note: "driven against the real dpkg 1.21.23 on Debian 12 " +
		"in `make fleetcheck`: the listing, control fields, file list and ownership search " +
		"read from the real package database, a real .deb read from disk, and a hold placed " +
		"through `dpkg --set-selections` and confirmed by dpkg itself (DIVERGENCE 5.35). " +
		"Not covered: `dpkg.verify`, and any distribution other than Debian 12"},
	"debconf": {Level: exec.Hardware, Note: "driven against the real debconf 1.5.82 on " +
		"Debian 12 in `make fleetcheck`: an answer written through " +
		"`debconf-set-selections` and read back by both `debconf-get-selections` and " +
		"`debconf-show` (DIVERGENCE 5.35). A malformed line makes debconf warn and " +
		"continue rather than fail, which this module turns into an error -- demonstrated " +
		"by breaking the field order on purpose"},
	"pkgrepo": {Level: exec.Hardware, Note: "the apt provider was driven on Debian 12 in " +
		"`make fleetcheck`: a signed repository written, read by a real `apt-get update`, " +
		"listed, and removed (DIVERGENCE 5.35). Not covered: the yum and Chocolatey " +
		"providers, and a repository reached over the network rather than from the " +
		"filesystem. There is no zypper provider: `pkgrepo` on SUSE refuses by name, and " +
		"`pkg.list_repos` is the only repository read there (DIVERGENCE 5.176)"},
	"timezone": {Level: exec.Hardware, Note: "driven on Debian 12 in `make fleetcheck`: " +
		"`/etc/localtime` really relinked against a real tzdata 2026b and read back, and a " +
		"zone the machine does not have refused (DIVERGENCE 5.35). The macOS `systemsetup` " +
		"branch was driven as root on a macOS 15.7.9 runner (build 24G830) on the `macos` " +
		"leg of `fleet.yml`: a zone set, `/etc/localtime` checked the moment the state " +
		"returned, a second run that changed nothing, and zones the tree has but " +
		"`systemsetup` refuses turned away by the state. Running it found four defects " +
		"(DIVERGENCE 5.131). **The `timedatectl` branch is now driven too**, by the " +
		"`timezone.system` conformance case on the `linux` leg of `fleet.yml`, as root on " +
		"Ubuntu 24.04.5 LTS (runner image 20260920.314.1) with systemd running: the zone " +
		"moved, a second run changed nothing, and the machine came back in `Etc/UTC`. " +
		"That case also found the defect in the FreeBSD branch -- a node with no " +
		"/var/db/zoneinfo could not read back the zone it had just installed, so the " +
		"state reported a change on every run for ever (DIVERGENCE 5.157). **The fixed " +
		"FreeBSD branch was then driven on that leg**, as root on FreeBSD 15.1-RELEASE " +
		"(releng/15.1-n283562-96841ea08dcf, amd64): a zone installed as a copy on a " +
		"machine with no /var/db/zoneinfo, the name recorded, read back as the name that " +
		"was asked for, a second run that changed nothing, and the machine put back. Not " +
		"covered: macOS releases other than that runner's"},

	// ---- Mutated a real machine, in the live CI legs ----
	//
	// Not the fleetcheck container: `sysctl` is the kernel and a
	// container shares the host's, Docker bind-mounts `/etc/hostname` so
	// the atomic replace cannot work there, the container has no netplan
	// at all, and a container has no running systemd for `service` to
	// speak to. These run on machines rather than images -- a GitHub
	// runner and the FreeBSD virtual machine, and this project's own
	// Ubuntu host -- and really rename them, really move a kernel
	// parameter, really have a running netplan validate a document, and
	// really start and stop a real unit over systemd's own D-Bus API.
	//
	// `netplan` never gets as far as `netplan apply`, and that is
	// deliberate rather than a gap in coverage: it is the one path the
	// module keeps behind an explicit `apply: true`, because it
	// reconfigures the interface the run arrives over.

	"hostname": {Level: exec.Hardware, Note: "renamed a real machine on both branches: " +
		"`hostnamectl` on an Ubuntu 24.04 runner under systemd, and `sysrc` on FreeBSD " +
		"15.1 -- the branch that had no test at all behind a fixture that looked like one " +
		"(plan.md §1.4). The running name and the boot-time name are checked separately, " +
		"and checked while they *differ*, which is the node somebody renamed by hand " +
		"(DIVERGENCE 5.36). macOS was a third branch nobody had written: it took the " +
		"/etc/hostname path, which a Mac does not read, and converged on it. It now keeps " +
		"the name in `scutil`'s HostName, and renamed a macOS 15.7.9 runner (build 24G830) " +
		"under sudo on the `macos` leg, checked against `scutil --get HostName` directly " +
		"(DIVERGENCE 5.132). Not covered: a Mac with no HostName set, whose `scutil` " +
		"answer has not been captured; `LocalHostName` and `ComputerName`, which the " +
		"module leaves alone; and the other BSDs"},
	"sysctl": {Level: exec.Hardware, Note: "set a parameter on two real kernels: Linux " +
		"6.x on an Ubuntu 24.04 runner, persisted to a drop-in, and FreeBSD 15.1, " +
		"persisted to sysctl.conf -- so both spellings `sysctlAssign` tries are now known " +
		"to work on the platform that takes them (DIVERGENCE 5.36). Not covered: the real " +
		"`/etc/sysctl.conf` path, because a test that edits a hand-maintained file and " +
		"puts it back can cost an operator more than the coverage is worth; the persist " +
		"target is redirected and nothing else is"},
	"netplan": {Level: exec.Hardware, Note: "`netplan.managed` wrote a document into " +
		"/etc/netplan on a real netplan 1.1.2 (Ubuntu 24.04), real `netplan generate` " +
		"validated it, and `netplan get` read the values back -- so the YAML this " +
		"module's encoder produces is now known to be the YAML netplan reads, not merely " +
		"valid YAML (DIVERGENCE 5.38). A document with an unknown key was refused with " +
		"netplan's own message. Not covered, and deliberately: `netplan apply`, which " +
		"reconfigures the interface the run arrives over -- the module never calls it " +
		"unless a declaration names `apply: true`, and no live test applies"},
	"service": {Level: exec.Hardware, Note: "the systemd provider was driven against a real " +
		"systemd 255 on an Ubuntu 24.04 host over its own D-Bus API: a unit started, " +
		"stopped, restarted, enabled, disabled, masked and unmasked, each checked against " +
		"`systemctl` directly rather than the module's own read-back, and the `JobRemoved` " +
		"wait shown to be awaited (DIVERGENCE 5.39). On 2026-12-18 the same tests ran on " +
		"systemd 255 with the `JobRemoved` sender check of 5.963, which a start waits on, and " +
		"a binary with that check broken hung its first start (DIVERGENCE 5.963.1). The `systemctl` fallback was driven " +
		"against the same unit. That unit's name had no dot, and a dotted name such as " +
		"`php8.2-fpm` was sent to D-Bus without `.service` and refused there until " +
		"DIVERGENCE 5.309; that fix is held by a recording backend and has not been run " +
		"against a real systemd. The launchd provider was driven against a real launchctl " +
		"on a macOS 15 runner as root, on a LaunchDaemon the test bootstraps: started, " +
		"stopped, restarted, enabled, disabled and listed, each checked against " +
		"`launchctl print` rather than the `launchctl list` the module reads, which found " +
		"restart reporting success while launchd had only scheduled the respawn " +
		"(DIVERGENCE 5.122). `reload` is a restart on launchd, which has no reload: it " +
		"returned in 29ms for a job up longer than launchd's ten-second respawn throttle and " +
		"in 10.1s inside it, and `launchctl kickstart -k` was measured no faster (DIVERGENCE " +
		"5.149). The **OpenRC** provider is driven against a real " +
		"`rc-service` and `rc-update` on Alpine 3.24 in the lab, on an init script the test " +
		"installs: started, restarted (checked by the pid changing), stopped, enabled and " +
		"disabled, each read back from `rc-update show` and the pidfile rather than from " +
		"this module -- including a disable that has to clear two runlevels, and a check " +
		"that the sysvinit provider matches that host too and is not the one picked " +
		"(DIVERGENCE 5.124). The FreeBSD rc provider is driven on the `freebsd` leg " +
		"against a real `service(8)` and `sysrc(8)`, on an rc.d script the test installs: " +
		"enabled, started, restarted (checked by the pid changing), stopped and disabled, " +
		"each read back from `sysrc -n` and the pidfile rather than from this module. That " +
		"first run found start and stop doing nothing at all, without error, on any service " +
		"rc.conf had not enabled (DIVERGENCE 5.123). That probe's rcvar was `<name>_enable`, so " +
		"it could not see enable and disable writing that variable for every script; on " +
		"2026-10-16, as root on beastie (FreeBSD 15.1-RELEASE-p5), two more probes did: one " +
		"with a hyphenated file name and an unrelated rcvar, enabled by the `service.enabled` " +
		"state twice with no change the second time and disabled, checked by `sysrc -n`, by " +
		"`service <name> enabled` and by reading rc.conf for the wrong variable; and one with " +
		"no rcvar, whose enable is refused. Main's provider failed both, writing " +
		"`halite-probe-rcvar_enable` into rc.conf (DIVERGENCE 5.335). Not covered: a script " +
		"in a jail, and rc.conf.d or rc.conf.local, which sysrc was not pointed at. " +
		"The sysvinit provider is driven on the lab's " +
		"`debian13sysv` row -- a Debian 13 converted to sysvinit and rebooted into it -- " +
		"against a real `service(8)` and `update-rc.d`, on an LSB init script the test " +
		"installs: started, restarted (checked by the pid changing), stopped, enabled and " +
		"disabled, each read back from the runlevel links on disk rather than from this " +
		"module. That run found the boot state being read from /etc/rc3.d on a machine " +
		"that boots to runlevel 2 (DIVERGENCE 5.126). Not covered: the `chkconfig` branch " +
		"of the same provider, which wants a RHEL of the sysvinit era and which no machine " +
		"here has; and launchd's `user/` domain and agents that are not loaded. A LaunchAgent " +
		"loaded in the console user's `gui/` domain was started, restarted, stopped through " +
		"`service.dead`, disabled and enabled on a macOS 15.7.9 runner, each checked against " +
		"`launchctl print` on the gui target; before that the provider read it as not running " +
		"while it ran (DIVERGENCE 5.150). The self-restart guard of issue 728 was driven on " +
		"beastie (FreeBSD 15.1-RELEASE-p6) on 2026-11-15, against an isolated hub and a node " +
		"run under its own rc.d script: a hub-dispatched `service.restart` and a `watch` on the " +
		"agent's own service were both refused with the job returning and the agent keeping its " +
		"pid, a `watch` on another service still restarted it, the recipe the refusal names " +
		"restarted the agent eleven seconds after the job returned, and a build with the guard " +
		"removed reproduced the dead node (DIVERGENCE 5.663.1). The detector itself is driven " +
		"against real rc.subr and `ps` by `TestLiveFreeBSDServiceSelfRestartIsRefused`. The " +
		"systemd half was driven on system76-pc (Ubuntu 24.04, systemd 255, kernel 6.18.7) the " +
		"same day, against an isolated hub and a node under a transient unit: the restart, the " +
		"`watch` and `--test` all refused with the unit keeping its pid, a watch on another unit " +
		"still restarted it, the printed recipe restarted the agent 31s later, and a guard-free " +
		"build left `halostat-hub run` with no answer at all until it was killed at 100s while the " +
		"unit came back by itself -- which is how 5.663's \"Linux survives it\" was found to be " +
		"about the node rather than the job, and why the refusal's consequence clause is now per " +
		"provider (DIVERGENCE 5.663.2). `TestLiveSystemdSelfRestartIsRefused` re-execs itself " +
		"under `systemd-run` to assert from inside a real unit, and the fleet `linux` leg has run " +
		"it as root on an Ubuntu runner since the `-run` entry it needed was added (run " +
		"43761946179), so it is held continuously rather than once. Not covered: a hub or API " +
		"restarting itself from a state applied by a co-located node, which does not arise on " +
		"either host; and openrc, sysvinit, launchd and Windows, where the guard is silent by " +
		"construction because those providers do not implement the interface. " +
		"The Windows provider's `service.disabled` was driven on Ed-PC (Windows 11 Pro 26H2, " +
		"build 26320.10022, elevated) on 2026-11-26 against a throwaway manual service the " +
		"test creates with `sc create`, moving it to disabled, checked by `sc qc`; with the " +
		"manual-is-not-disabled check removed it reported no change and left the service " +
		"manual (DIVERGENCE 5.628.1); the same test passed on the fleet `windows` leg's " +
		"Windows Server 2022 (10.0.20348) runner the same day. Not covered: " +
		"`service.dead`'s `enable: False`, and a domain-joined host"},

	// `openssl_cert` is the one module here whose *mutating* path costs
	// nothing to demonstrate: it writes a file it is told to write, in a
	// directory the test owns, needing no root and no network. So it is
	// held to the same standard as the modules that needed a virtual
	// machine, and the round trip runs wherever the suite does.

	"openssl_cert": {Level: exec.Hardware, Note: "driven end to end against a real OpenSSL 3.5.6 on " +
		"FreeBSD 15.1: a throwaway CA and leaf built, the chain verified and then refused against a " +
		"different CA with openssl's own numbered reason read back, a real PKCS#12 bundle written by " +
		"this module and read back through openssl, and the wrong passphrase shown to fail -- which is " +
		"what establishes that the right one really is being delivered on standard input rather than " +
		"quietly ignored. A real revocation list is generated and read. That run found a defect: an " +
		"unreadable trust file was being reported as an untrusted certificate, which is a different " +
		"problem with a different fix. Also run against OpenSSL 3.0.2 in FIPS mode on Ubuntu " +
		"22.04, which found the second: PKCS12KDF is not a FIPS-approved derivation and is absent " +
		"from the FIPS provider, so such a host can neither MAC a PKCS#12 bundle nor verify one, " +
		"and both functions now refuse with the reason and the opt-out rather than passing " +
		"openssl's own unexplained wording through. Not covered: LibreSSL, whose `verify` has no " +
		"-show_chain and whose failure wording is its own, and OpenSSL 1.1.1, whose spelling is in " +
		"the fixtures and on no machine here"},

	"journald": {Level: exec.Hardware, Note: "driven against real systemd 255 on Ubuntu 24.04. The reads " +
		"go through `journalctl -o json` / `-N` / `-F` -- the `jls --libxo=json` precedent (5.32), a machine " +
		"format rather than the aligned columns SPEC's sentence is about -- and `query`, `fields`, " +
		"`field_values`, `list_boots` and `disk_usage` were parsed field by field against the host's own " +
		"journal in the ordinary suite, cursor included. The control verbs `rotate`, `flush` and `sync` were " +
		"run over journald's own varlink socket (`io.systemd.Journal.*`) as root, and the `journalctl --sync` " +
		"fallback was shown to take over when the socket was pointed away (DIVERGENCE 5.52). Not covered: " +
		"`vacuum`, which deletes archived journal files and no test has been willing to on a real machine; the " +
		"varlink error path (a service that answers and refuses); and any systemd older than 255, whose varlink " +
		"interface may be absent -- the fallback exists for exactly that and has only been forced by a bad path"},
	"mdadm": {Level: exec.Hardware, Note: "driven end to end against a real mdadm 4.3 on Ubuntu 24.04: a " +
		"RAID1 with a spare built across three loop devices with `create`, then `fail` -> `remove` -> `add` on a " +
		"member with idempotence checked each way, `save_config` writing an ARRAY line while keeping a MAILADDR " +
		"line, and `stop` -- every step checked against a fresh `mdadm --detail` / `--examine` / `/proc/mdstat` " +
		"read, and `create` over an existing array and over a member that already carries a superblock both shown " +
		"to refuse (DIVERGENCE 5.53). The `--detail` parser is written to mdadm's `Label : Value` header and its " +
		"member table, checked against real degraded output (a removed slot, a faulty member). Not covered: " +
		"`grow` (a reshape is too slow for a test), `assemble --scan` (it reads every superblock on the host), " +
		"RAID levels other than 1, metadata 0.90, and the `wipefs` signature probe `create` runs on every member " +
		"before it writes (DIVERGENCE 5.310): written and tested against synthetic output only, and its live test " +
		"(a member holding real ext4 refused) has not yet run on any machine"},
	"modprobe": {Level: exec.Hardware, Note: "driven against a real kernel on Ubuntu 24.04: `list`, `info` and " +
		"`is_denylisted` read against whatever this host's kernel already has loaded, and the mutating half " +
		"loaded and unloaded `netdevsim`, the kernel's own simulated networking device for testing (it creates " +
		"no interface merely by loading), with idempotence checked on both load and remove, then wrote and " +
		"removed its own modules-load.d and " +
		"modprobe.d files in a redirected directory (DIVERGENCE 5.54). Not covered: a module with real " +
		"dependents refusing `remove` -- `xt_conntrack`'s dependency chain is checked only against a fixture -- " +
		"and `persist_load`'s options file surviving an actual reboot"},
	"udev": {Level: exec.Hardware, Note: "driven against a real udev (systemd 255) on Ubuntu 24.04: `version`, " +
		"`info` and `list` read the host's own device database and agree with each other on a device found by " +
		"one and queried by the other, and `trigger` and `reload_rules` were run as root against a throwaway " +
		"loop device and the real daemon (DIVERGENCE 5.54). Not covered: a device actually created or removed " +
		"as a result of `trigger` -- the loop device already existed -- and any rule this module's own reload " +
		"picked up"},
	"iptables": {Level: exec.Hardware, Note: "driven against a real iptables 1.8.10 (nf_tables backend) " +
		"inside a throwaway network namespace on Ubuntu 24.04, so nothing touched the host firewall: rules " +
		"appended, inserted, checked for idempotence with iptables' own `-C`, and deleted; user chains created, " +
		"a jump added, the chain flushed and removed; a built-in chain's policy set; and the dangerous-flush " +
		"guard shown to refuse a DROP-policy INPUT and a whole-table flush without force (DIVERGENCE 5.51). " +
		"`live_iptables_test.go` runs in the ordinary suite -- the namespace needs no privilege on a kernel with " +
		"unprivileged user namespaces -- and skips where the kernel forbids one. Not covered: ip6tables (the " +
		"argument vector is pinned but nothing has driven it), the `nat`/`mangle`/`raw` tables, and `save` against " +
		"a real `iptables-persistent` layout. `iptables.append` was also run through `halostat-node call` against " +
		"Ubuntu 22.04's iptables 1.8.7 (legacy backend) with the xtables lock held: it fails at once without " +
		"`-w`, and waits with the `-w 30` every lock-taking command now carries (DIVERGENCE 5.397)"},
	"nftables": {Level: exec.Hardware, Note: "driven against a real nft 1.0.9 inside a throwaway network " +
		"namespace on Ubuntu 24.04: tables and chains created and removed, a base chain's policy updated in " +
		"place, rules added idempotently by their comment and removed by comment, `check` run against nft's own " +
		"`--check`, the flush guards shown to refuse a whole-table and whole-ruleset flush and a drop-policy base " +
		"chain without force, and `save` writing a self-contained restore script (DIVERGENCE 5.51). " +
		"`live_nftables_test.go` runs in the ordinary suite and skips where the kernel forbids an unprivileged " +
		"namespace. Not covered: the `ip`/`arp`/`bridge`/`netdev` families beyond `inet`, sets and maps, and a " +
		"body change to a rule whose comment is unchanged -- which this module deliberately does not apply"},
	"quota": {Level: exec.Hardware, Note: "driven against a real ext4 filesystem with quotas " +
		"switched on, on an Ubuntu 24.04 runner: an ext4 image mounted through the loop driver, " +
		"limits set through the real `setquota` and read back through the real " +
		"`repquota -O csv` -- four distinct numbers in four positions, so a transposed pair would " +
		"have shown as a wrong value rather than as two that match -- and `quotaon -p` read in both " +
		"states (DIVERGENCE 5.48). **The BSD half was written from " +
		"repquota.c and never run, and running the tools found two defects no unit test here " +
		"disagreed with.** `quotaon -p` is a Linux option -- FreeBSD's quotaon has none, so " +
		"`quota.get_mode` could not answer at all on four of this fleet's five hosts, against a " +
		"module comment asserting that both platforms had it; state now comes from the kernel's " +
		"MNT_QUOTA mount flag, which is one flag for both kinds and says so. And a BSD `repquota` " +
		"asked about a filesystem missing from fstab prints its reason on stderr and **exits " +
		"zero**, which the table branch read as a report of no quotas. Both are fixed and both " +
		"have unit tests. **The BSD half has now been run**, against a real UFS " +
		"filesystem on a 64 MiB memory disk on this fleet's own FreeBSD 15.1 host -- the premise " +
		"that an all-ZFS fleet had nowhere to make one was wrong, the same way it was wrong for " +
		"the Linux leg. `edquota -e` really sets four distinct limits in four positions and the " +
		"fixed-width `repquota` parser really reads them back, checked by transposing two of them " +
		"on purpose and watching the test catch it; the second run is idempotent; and `mount` " +
		"really prints the `with quotas` that sys/mount.h spells, in both states. That run also " +
		"turned the MNT_QUOTA limitation from a comment into an assertion: switching **one** kind " +
		"off leaves the flag set, because it covers the whole filesystem, so on a BSD " +
		"`quota.get_mode` cannot confirm that `quota.off` for a single kind took effect. Also not covered: ext4's quota feature route, which the " +
		"Linux live leg falls back to and no runner has needed"},

	"lvm": {Level: exec.Hardware, Note: "driven end to end against a real LVM2 2.03 on Ubuntu " +
		"24.04 (kernel 6.18): two loopback block devices labelled with `pvcreate`, a volume " +
		"group built from one and grown onto the other with `vgcreate`/`vgextend`, a logical " +
		"volume carved and grown with `lvcreate`/`lvresize`, and the whole stack torn down " +
		"through `lvremove` and the `vg_absent`/`pv_absent` states -- each step checked against " +
		"a fresh `pvs`/`vgs`/`lvs` read rather than the module's own answer, and the shrink " +
		"guard shown to refuse a smaller size before `lvresize` was called (DIVERGENCE 5.50). " +
		"On 2026-10-20 the fleet `linux` leg (LVM2 2.03.16, Ubuntu 24.04 runner) resized to 34M " +
		"on 4 MiB extents: LVM made 36 MiB, and before DIVERGENCE 5.430 the same call a second " +
		"time was refused as a shrink and `lv_present` warned; after it, both were quiet " +
		"(runs 39369621233 and 39369749566). " +
		"That run found a defect in the live harness -- a `[]string` device list reaching the " +
		"module as one bracketed argument -- rather than in the module. Not covered: thin pools " +
		"and thin volumes (the argument vectors are pinned but nothing has built one), striping, " +
		"and any filesystem on top of a volume, so `--resizefs` is still an argument only"},

	"apparmor": {Level: exec.Hardware, Note: "driven end to end on a real Ubuntu 24.04 host " +
		"whose apparmor-utils 4.0.1 can parse its own profile tree (no `passt` package, " +
		"so none of DIVERGENCE 5.37's unparseable abstractions/passt is present): 148 real " +
		"profiles read correctly across all four modes, and a throwaway profile loaded, " +
		"moved through complain and back to enforce by name via the real `aa-complain`/ " +
		"`aa-enforce`, disabled with its reboot-persistence symlink checked, and unloaded " +
		"-- each step confirmed against securityfs rather than against what the tool " +
		"printed. `apparmor.mode` converges and predicts correctly in test mode. 5.37's " +
		"finding stands as a fact about that other machine, not about this module: the " +
		"`aa-*` tools remain unusable on any host with that package installed, and " +
		"`apparmor.status` still reports `tools: false` with the reason there rather than " +
		"claiming a binary on PATH can do something it cannot. Also run end to end, all five " +
		"live tests and none skipped, on the GitHub ubuntu-24.04 runner image 20260920.314.1 " +
		"(Fleet run 36042192549, 2026-09-24), once that image's three unparseable profile " +
		"faults were removed by the workflow; the module now detects such a tree by the one " +
		"answer a working tool gives rather than by a list of failures (DIVERGENCE 5.133). " +
		"**Two apparmor-utils versions**, not one: the same five tests ran and passed on " +
		"4.0.1really4.0.1-0ubuntu0.24.04.8 after the leg began refreshing its package index " +
		"(Fleet run 36084429647, 2026-09-25), so the probe's success sentence is matched on " +
		"more than the one release it was captured from. Not covered: a version that words " +
		"that sentence differently, which is the case the probe would answer `tools: false` " +
		"for, and which two patch releases of one upstream version do not establish"},

	// ---- Read from a real system, mutation never watched ----

	"kmod": {Level: exec.Captured, Note: "the readers were compared against the Salt on " +
		"this project's reference host, function for function: `mod_list` returned the same " +
		"94 loaded modules and `available` the same 1440, from /proc/modules and " +
		"/lib/modules directly rather than by parsing lsmod's columns. The comparison found " +
		"one difference and it is Salt's: Salt normalises hyphens to underscores for " +
		"loadable modules and not for built-in ones, so its `check_available('amba-pl011')` " +
		"is true and `check_available('amba_pl011')` is false for the same module. " +
		"**Nothing has watched this module change anything.** No module has been loaded or " +
		"unloaded by it -- `modprobe` and `modprobe -r` are unrun, on the reasoning that " +
		"unloading a protocol module on the host serving this project's own Salt is not a " +
		"test, it is an outage. The persistence half writes real files, but only ones a " +
		"test made; neither /etc/modules nor /etc/modules-load.d has been touched"},

	"dnsutil": {Level: exec.Captured, Note: "`parse_hosts` was compared against Salt's on " +
		"this host's real /etc/hosts and returned the same eight addresses with the same " +
		"names, and `A` and `AAAA` resolve through the real resolver. The mutating half -- " +
		"`hosts_append` and `hosts_remove` -- has written only files a test made, never the " +
		"machine's own /etc/hosts. It shares the `hosts` module's parser and writer, which " +
		"is where the comment and blank-line handling is demonstrated"},

	"reboot": {Level: exec.Hardware, Note: "the readers are demonstrated against the real " +
		"FreeBSD host this was written on: `required` compares freebsd-version's installed " +
		"and running kernels, `scheduled` reads the real process table **through the `ps` " +
		"module's own reader**, and `last_boot` reads kern.boottime. `scheduled` built its " +
		"own `ps` command until Alpine showed why that is wrong -- a second invocation of a " +
		"tool another module already wraps, in a spelling BusyBox refuses, answering " +
		"\"nothing is pending\" on every Alpine node rather than erroring. Before that, " +
		"`scheduled` did **not** read the table at all until a live test drove " +
		"it against a real process, because it asked ps for `-o pid=,command=`, the Linux " +
		"idiom, which FreeBSD's ps parses as a single column headed with the literal string " +
		"`,command=`. It exited 0 and printed bare pids, so the finder matched nothing on " +
		"every FreeBSD node and nothing ever errored. **The FreeBSD cancel path is now " +
		"demonstrated end to end** -- a real ps, a real parse of what it printed, and a real " +
		"SIGTERM to a real process that really died -- against a stand-in named `shutdown` " +
		"rather than a genuine one. The cancel's platform split is held to FreeBSD's own " +
		"shutdown(8) manual source, which ships on every install and is read by a test " +
		"rather than trusted from memory. **The mutating paths are watched working on " +
		"Linux, and not on FreeBSD.** `schedule` and `cancel` need root on a machine that " +
		"may be taken down, so they are gated behind HALOSTAT_SYSTEM_LIVE=1 *and* " +
		"HALOSTAT_REBOOT_LIVE=1 -- and for most of this module's life nothing set the second " +
		"one, so no genuine shutdown(8) had ever been scheduled or countermanded by it. " +
		"The `linux` leg of `fleet.yml` sets it now: as root on Ubuntu 24.04.5 LTS " +
		"(runner image 20260920.314.1) a real reboot was scheduled two hours out, read " +
		"back through logind's /run/systemd/shutdown/scheduled, cancelled, and read back " +
		"again as gone -- by `TestLiveRebootSchedulesAndCancelsWithoutRebooting` and by " +
		"the `reboot.scheduled` conformance case, which applies the state four times. The " +
		"leg then fails the job if anything is left pending. **FreeBSD's schedule and " +
		"cancel are still unwatched against a genuine shutdown(8)**, deliberately: the " +
		"freebsd leg is one emulated virtual machine, cancelling there means finding a pid " +
		"and sending it TERM rather than passing a flag, and losing that machine ends the " +
		"whole run. What that gap cost once is worth " +
		"recording: this module shipped `shutdown -c` as the cancel on both platforms, " +
		"because it is the cancel on Linux and the same flag is listed in FreeBSD's usage " +
		"line -- where it means *power cycle the machine*, and is honoured on any host with " +
		"a BMC the ipmi(4) driver supports, which is what this fleet runs. The flag was " +
		"checked for existence and never for meaning. The only power-cycle in this host's " +
		"entire syslog history is dated the evening the module was written; which " +
		"invocation passed the flag is not recoverable from the logs, and notably the " +
		"module's own argv could not have been it, because bare `shutdown -c` supplies none " +
		"of the mandatory `time` argument shutdown(8) requires and would have exited with " +
		"its usage line instead. So FreeBSD was carrying two defects in one command, and " +
		"neither was reachable by any test that reads a fixture",
	},
	"system": {Level: exec.Captured, Note: "the argv table for `halt`, `poweroff`, " +
		"`shutdown` and `reboot` is derived from the real usage lines of this host's own " +
		"setuid /sbin/shutdown and /rescue/date, not from memory of what they accept, and " +
		"two live tests hold it there by invoking each binary in a form that cannot act: " +
		"`shutdown` with no arguments, which its own mandatory `time` argument makes a " +
		"usage error, and `date --help`, which BSD date refuses. **Nothing has watched " +
		"this module change anything, and that is deliberate rather than an omission.** " +
		"Every mutating path here takes the machine running the test off the network or " +
		"steps its clock: test mode reaches `c.Run` zero times for the four power verbs, " +
		"and no test in this package runs `halt`, `poweroff`, `reboot`, `shutdown`, `init` " +
		"or a `date` that supplies a value, on any host. `set_computer_desc` is the one " +
		"mutating path here that is safe and reversible, and it is unexercised for a " +
		"different reason: it writes systemd's /etc/machine-info and is declared Linux " +
		"only, while the host this module was developed on is FreeBSD",
	},

	"win_service": {Level: exec.Captured, Note: "reads the real service control manager " +
		"through its API on every Windows run and converges against what it finds. The " +
		"client underneath it, `internal/winsvc`, has started, stopped and re-typed a real " +
		"throwaway service (disabled and manual, each read back with the raw API) as a " +
		"standard local account granted rights on that service alone, on Windows 11 Pro " +
		"26H2 build 26320.10022, elevated, on 2026-11-25 (DIVERGENCE 5.746), and the same " +
		"test passed on the fleet `windows` leg's Windows Server 2022 (10.0.20348) runner " +
		"on 2026-11-26; and on the Windows 11 host started and stopped services held in " +
		"START_PENDING and STOP_PENDING, and restarted one with a chain of running " +
		"dependents (5.747), which the fleet leg's runner also passed. This module's " +
		"own `set_start_type` was not called there, and `auto` and `auto_delayed` were not " +
		"driven, so the level stays here"},
	"jail": {Level: exec.Hardware, Note: "the shape of `jls --libxo=json` is checked " +
		"against the real jls on CI's FreeBSD runner, and **the field names inside a jail " +
		"entry are no longer assumed**: every key this module subscripts out of an entry is " +
		"checked against the parameter list `jls -h` publishes, on a real FreeBSD 15.1 host. " +
		"That audit found one it had invented -- it read a `state` field, which is not a jail " +
		"parameter and which no jls has ever printed, against a fixture that supplied " +
		"`\"state\": \"ACTIVE\"` in the module's own spelling -- so every real host reported " +
		"an empty state and every test agreed. State is now derived from `dying`, which is a " +
		"real parameter. **The mutating half is demonstrated too**: on the same host a " +
		"jail was defined, started through `jail.start`, found in a raw `jls` rather than " +
		"through this module's own reader, and stopped through `jail.stop`; and the " +
		"`jail.running` state converged, reported no change on a second run and stopped it " +
		"again. Both were checked by breaking them on purpose. `jail.running` also goes " +
		"through SPEC 11.6's harness on that leg, in both directions, against a jail " +
		"configuration the case writes and passes as `config` -- so /etc/jail.conf is " +
		"never opened, and the `config` argument is exercised rather than stepped past. That run found a third defect: " +
		"`jail -e` prints each configured jail's **parameters**, not a list of names, and this " +
		"module split the whole output on the separator and took every field as a name -- so " +
		"`jail.running` answered \"is not defined in jail.conf\" for every jail that was in " +
		"fact defined and **could never start one**. Invisible until now because the fleet's " +
		"own host has no jails in jail.conf, where the empty answer looks correct " +
		"(DIVERGENCE 5.32, 5.66, 5.70). **The three gaps 5.70 named are closed** (5.71): " +
		"`jail.restart` is driven against a real jail and checked by its jid changing, because " +
		"a restart that did nothing would pass any check that only asked whether the jail is up " +
		"afterwards; a jail with an `ip4.addr` of its own starts and its address reads back " +
		"through `jail.show_config`; and a jail with a live process in it is stopped and the " +
		"process goes with it. That last test was wrong first and passed anyway -- `jexec` runs " +
		"a binary from inside the jail rather than from the host, so nothing had ever been " +
		"running in it, and `ps -J` was catching the short-lived `jexec` process itself. Not " +
		"covered: `jail.conf` includes and variables, a jail with a vnet of its own rather than " +
		"an address alias, and `jail -m` to modify a running jail in place. **All five of " +
		"those live tests now run on every `freebsd` leg** rather than only on a host somebody " +
		"raised by hand: they used to skip on a machine with no /etc/jail.conf, which is every " +
		"fresh FreeBSD, so the mutating half ran only where jails already existed " +
		"(DIVERGENCE 5.123)"},
	"mount": {Level: exec.Hardware, Note: "reads the real /proc/self/mounts and the real " +
		"`mount` output on the platforms CI runs. The mutating half was first run on " +
		"2026-10-16, as root, by `TestLiveMountMountedConvergesAndRemounts` on a scratch " +
		"tmpfs with a scratch table passed as `config`: on beastie (FreeBSD 15.1-RELEASE-p5) " +
		"and on Ubuntu 24.04.5 (util-linux 2.39.3), `mount.mounted` with no `opts` mounted " +
		"it and wrote the table, the second run changed nothing, the line it wrote was " +
		"mounted by mount(8) itself (`mount -F` and `mount --fstab`), and declaring `ro` " +
		"remounted it read-only and then converged. On FreeBSD that run is what found " +
		"`defaults` and `-o remount` refused, so that nothing this module mounted with its " +
		"default options had ever worked there (DIVERGENCE 5.336). Not covered: a real block " +
		"device, UUID= or LABEL= devices outside fixtures, `mount.unmounted`, the machine's " +
		"own /etc/fstab, a boot, and macOS, OpenBSD, NetBSD and DragonFly, whose `-u` and " +
		"`rw` spelling follow FreeBSD's here without having been run"},
	"acl": {Level: exec.Hardware, Note: "driven against the real getfacl and setfacl on this " +
		"fleet's FreeBSD 15.1 host, and on 14.5 and 15.1 in the lab. The mutating half needs no root -- an ACL is set on a file " +
		"the test owns -- so the round trip runs wherever the suite does. Two things were " +
		"learned from the tool rather than assumed, and both are in the module's comment: " +
		"`setfacl -m` on a new (tag, qualifier) pair inserts at the **front** rather than " +
		"appending, and an existing entry is matched for update by (tag, qualifier, type) " +
		"together -- so a `deny` for an already-`allow`ed user is a second entry, not a " +
		"replacement. The permission and flag column order was derived empirically, each of the " +
		"14 permission letters and 7 flag columns set alone against a scratch file and the real " +
		"output captured, which is what lets the dry run compare canonical forms instead of " +
		"guessing. **The NFSv4 round trip runs on every `freebsd` leg** now, " +
		"rather than only where the temp directory happens to be ZFS: which family a path " +
		"speaks is a property of the filesystem, so the test builds a UFS filesystem mounted " +
		"`-o nfsv4acls` when it needs one, and before that the mutating half ran on one " +
		"machine and in no CI leg (DIVERGENCE 5.123). " +
		"**POSIX.1e, and Linux, since 2026-09-30** (DIVERGENCE 5.184): the module was NFSv4 only and " +
		"refused a three-field entry by name for want of a capture. Both POSIX.1e grammars were captured " +
		"as root on two throwaway Vultr lab instances -- FreeBSD 15.1-RELEASE-p3 on a UFS memory disk " +
		"mounted `-o acls` (the host's root is UFS with neither ACL option, and no pool), and Debian 13 with " +
		"acl 2.3.2, installed for the purpose, on tmpfs /tmp and ext4 /var/tmp -- and they differ: the " +
		"effective-rights comment, where the default ACL is printed, FreeBSD refusing `setfacl -d -m` on a " +
		"directory with no default ACL until the three required entries are given, the form `-x` takes, and " +
		"Linux's `getfacl -h` being its help flag. The four `acl` states then ran there: " +
		"`TestLiveACLStatesOnPOSIXOneACLs` on both hosts (test mode with the real getfacl unchanged, apply, " +
		"converge, narrow, group, owner, a recursive default ACL on directories only, a recursive access " +
		"entry skipping a symlink, absent, list_present/list_absent, refusals), " +
		"`TestLiveACLStatesOnNFSv4ACLs` on FreeBSD on a UFS `-o nfsv4acls` memory disk **and on a ZFS pool " +
		"made on a file** (the zfs module was already loaded; the test never loads it), and the conformance " +
		"harness ran all four states on both hosts. Broken on purpose seven ways: never converging, test " +
		"mode ignored (POSIX.1e and, separately, NFSv4) and default ACLs reaching files failed everywhere they " +
		"run; the default-ACL seed and the three-field `-x` failed on FreeBSD alone, and parsing Linux's " +
		"`default:` lines failed on Debian alone -- each where its platform reaches it. Hosts left as found. " +
		"Not covered: a FreeBSD 14 host for the POSIX.1e half; ZFS on CI, whose VM does not load zfs; Linux " +
		"filesystems other than tmpfs and ext4 (xfs, btrfs); an `acl_name` given as a numeric id, which never " +
		"converges because getfacl prints the name; Salt's `force`, not built; a mask entry and a named entry " +
		"managed by two states, never run -- setfacl recalculating the mask whenever it sets a named entry " +
		"was measured on both hosts, so they would undo each other on every run. " +
		"`acl.wipe` now sends `setfacl -b -n`: `-b` alone keeps a POSIX.1e mask on FreeBSD, so the wipe " +
		"never finished there; `TestLiveACLWipeLeavesATrivialPOSIXOneACL` failed on freebsd15 before the " +
		"change and passes on both hosts after it (DIVERGENCE 5.185)"},
	"tmpfs": {Level: exec.Captured, Note: "read against the real `mount` and `df` on this " +
		"fleet's FreeBSD 15.1 host, both against the tmpfs the host already had and against one " +
		"the test mounted as root and then unmounted, with the reader shown to flip in both " +
		"directions. **It reads and never writes, by design**, so Captured is its ceiling rather " +
		"than a shortfall: mounting a tmpfs is `mount.mount` with a fstype, and a wrapper here " +
		"would duplicate `mount.mounted`'s idempotence and fstab handling for no gain. " +
		"`tmpfs.resize` is deliberately absent too -- Linux's live resize is `mount.remount`, and " +
		"FreeBSD's tmpfs(4) documents `size` only at mount time, so shipping one would mean " +
		"claiming a behaviour nothing here has verified. The unit fixtures are real unedited " +
		"`mount` and `df -Pk` captures that happen to disagree about this host's own tmpfs mount " +
		"point, a Linux-compat artifact, and that disagreement is kept as a test proving the " +
		"join degrades to no usage figures rather than to a wrong number"},
	"at": {Level: exec.Hardware, Note: "driven against the real at/atq/atc/atrm on this " +
		"fleet's FreeBSD 15.1 host, as root: a job scheduled far enough ahead that it never " +
		"fires, found in a real `atq`, its script read back through a real `at -c`, removed, and " +
		"the removal shown idempotent; the `at.present`/`at.absent` pair round-trips an " +
		"identified job without duplicating it. **The queue parser was written without a real " +
		"`atq` to read** -- `at` refuses an unprivileged caller on this host, so it was derived " +
		"from the printf format in the binary itself (`%s\\t%-16s%c%s\\t%ld`), which says the " +
		"job number is the last field. That inference is now confirmed against real output, and " +
		"checked by reading the first field instead on purpose and watching the test fail. Not " +
		"covered: Linux's at, whose argument vector is pinned in the platform table and which no " +
		"leg has run; and a job actually firing, which nothing here waits for"},
	"swap": {Level: exec.Hardware, Note: "driven against the real swapon/swapoff on this " +
		"fleet's FreeBSD 15.1 host: swap made on a 64 MiB memory disk, switched on and off " +
		"through this module, and **confirmed each time through `mount.swaps` rather than " +
		"through this module's own reader** -- a writer and a reader wrong in the same direction " +
		"would otherwise agree with each other. Idempotent in both directions, and the FreeBSD " +
		"refusal of a priority was shown to refuse rather than to drop the argument silently. " +
		"Checked by making swapoff a no-op and watching the test catch it. The host had no swap " +
		"at all to begin with, so the empty reading is exercised too. On 2026-10-19 the same host " +
		"drove it through a symbolic link to the memory disk: `swapctl -l` lists the real /dev/md0, " +
		"and before DIVERGENCE 5.418 the second `swap.on` failed \"Device already in use\"; after it, " +
		"on, on again and off through the link were idempotent. Not covered: Linux, whose " +
		"`mkswap`/`swapon -p` path is a platform-table row nothing has run; and persistence, " +
		"which is deliberately `mount.mounted`'s job rather than this module's"},
	// `sudo` was `Captured`, the ceiling for a module that only read. The
	// `sudo.present`/`sudo.absent` states write a drop-in into the
	// directory sudo reads as root, so it is a root-mutating module now,
	// and `Hardware` on the two lab runs the note names (DIVERGENCE 5.184).
	"sudo": {Level: exec.Hardware, Note: "the states `sudo.present` and `sudo.absent` were driven as root " +
		"on 2026-09-30 on two throwaway Vultr lab instances -- FreeBSD 15.1-RELEASE-p3 with sudo 1.9.17p2 " +
		"(drop-ins in /usr/local/etc/sudoers.d) and Debian 13 with sudo 1.9.16p2 (/etc/sudoers.d), each " +
		"directory read from the `@includedir` line of the sudoers file `sudo -V` names. " +
		"`TestLiveSudoStatesManageADropIn` predicted without writing, wrote a root-owned 0440 drop-in that " +
		"`sudo -l -U nobody` then showed, converged on a second run, put a mode drifted to 0640 back, refused " +
		"text `visudo -c -f -` rejects in test mode and for real with the file untouched, refused a dotted " +
		"name by name, wrote into a directory sudo does not include and took it back out because `visudo -c` " +
		"did not list it, and removed the drop-in; the conformance harness ran both states on both hosts. " +
		"Measured there: `visudo -c -f -` reads standard input on both; both hosts' `visudo -c` calls a 0644 " +
		"drop-in \"bad permissions, should be mode 0440\" and exits 1 while sudo itself reads it; a name with " +
		"a `.` or ending in `~` is skipped by both. Broken on purpose four ways -- no dotted-name refusal, no " +
		"listing check, mode 0644, no acceptance of an already-rejected policy -- and each failed on both hosts; the " +
		"dotted-name break first passed, because the listing check caught it too, and the assertion now reads " +
		"the refusal's words. Both sudoers.d directories were left as found and `visudo -c` passed after. Not " +
		"covered: managing the main sudoers file, deliberately not built; a policy failing visudo -c for " +
		"another file's *syntax* error (the bad-permissions case was made on purpose on both hosts, after the " +
		"first fleet run found a GitHub runner whose /etc/sudoers.d/runner visudo rejects; a write now stands " +
		"when visudo says the same of every other file as before, with a warning); sudo-rs, which has its own sudoers " +
		"handling; macOS. " +
		"Before the states: driven against the real sudo and visudo 1.9.17p2 on " +
		"this fleet's FreeBSD 15.1 host. `sudo.validate` runs the real `visudo -c` over files a " +
		"test writes -- one the grammar accepts, one it rejects, and one that is not there -- " +
		"and each answer carries visudo's own words; this needs no privilege, which is the " +
		"point of it. `sudo.path` was read **both ways on the same host**: unprivileged it falls " +
		"back to the platform's conventional location and says so, and as root it comes from " +
		"`sudo -V` itself, so neither branch of the fallback is assumed. `sudo.list` was read as " +
		"root against a real account, and a missing account refused. Every assertion was checked " +
		"by breaking the code and watching it fail. The execution functions write nothing -- " +
		"no sudoers parser is written here, because a second parser for that grammar would " +
		"eventually disagree with the real one about who may become root. The same four ran as " +
		"root on the Debian 13 lab host on 2026-09-30 and passed. Not covered: Salt's " +
		"`sudo.salt_call`, deliberately not built, because `cmd.run` already takes a `runas` and " +
		"applies it with setuid rather than through a second privilege system"},
	// It was `Captured` on a claim it had not earned, and is `Hardware` on
	// one it has. Both halves are worth keeping, because the first is how
	// the second came to be necessary.
	//
	// The old note said this module "reads real rc.conf through the real
	// `sysrc` on CI's FreeBSD runner". Its only test swaps in a
	// RecordingRunner, so on that runner it ran *beside* a real sysrc and
	// never called it: `c.Which("sysrc")` decided whether the test ran and
	// the recorder decided what it saw, which reads exactly like a test
	// that uses the tool. DIVERGENCE 5.142.
	//
	// `TestLiveSysrcWritesAndReadsBackARealRCConf` replaced it and found a
	// defect on the first run it ever did -- in itself. Its opening
	// assertion expected `sysrc.get` to *error* on a setting that is not
	// there, where the function documents an empty string, so the leg
	// refused the test rather than the module. That is the leg earning its
	// cost: the other five assertions, including both mutating ones,
	// passed against the real tool on the first attempt.
	"sysrc": {Level: exec.Hardware, Note: "**driven against the real `sysrc(8)`** on CI's " +
		"FreeBSD runner (run 36053810550, 2026-09-24), against an rc.conf in a directory the " +
		"test owns -- `sysrc -f <file>` is the tool's own way of working somewhere other than " +
		"/etc/rc.conf. `sysrc.set` wrote the setting and **both** the real `sysrc -n` and the " +
		"file on disk were read to confirm it, because a tool agreeing with itself establishes " +
		"only half of it; a dry run then changed nothing, measured the same way; and " +
		"`sysrc.absent` removed the setting from the real file. The reader was checked against " +
		"the writer *and* against the tool. Not covered: /etc/rc.conf itself, deliberately -- " +
		"nothing in CI writes the file that decides whether the runner boots; `sysrc.show`'s " +
		"`-a` parse, which no live test reads; and the distinction between a setting that is " +
		"unset and one set to the empty string, which `sysrc.get` flattens by design and the " +
		"state functions do not"},
	// `pam` has no tool to drive, which is why its note reads
	// differently from every other one here. PAM is a library the login
	// programs link, not a program this module runs, so there is no
	// output to capture and no command whose spelling could be wrong.
	// The risk moves entirely into the file format, and that is what
	// the live test corpus is.
	"authselect": {Level: exec.Hardware, Note: "driven on 2026-09-30 as root against " +
		"authselect 1.2.6 on two throwaway lab hosts -- Rocky Linux 9.8 (authselect-1.2.6-3.el9) " +
		"and AlmaLinux 8.10 (authselect-1.2.6-2.el8), both starting from \"No existing " +
		"configuration detected.\" -- with a fresh ssh login confirmed after each mutation. " +
		"Every function ran on both: `select` of `minimal` refused without `force` on an " +
		"unconfigured node and succeeded with it; a repeat select reported no change and left " +
		"the generated files' mtimes alone; `enable_feature`/`disable_feature` of " +
		"with-silent-lastlog and with-pwhistory, each repeated to show no change, and a " +
		"feature that does not exist (enable refused, disable no change); the same two features " +
		"in the other order read as the same selection. `TestLiveAuthselectSelectAndFeatures` " +
		"(gated on root, HALOSTAT_SYSTEM_LIVE and, on an unconfigured node, " +
		"HALOSTAT_AUTHSELECT_TAKEOVER) and the ungated `TestLiveAuthselectReads` passed on both, " +
		"and each was broken on purpose five ways -- no IgnoreExitCode, no idempotence " +
		"short-circuit, a toggle trusting the exit code, an ordered feature compare, and the " +
		"`current --raw` sentence read as a profile -- and failed on the real host every time. " +
		"On AlmaLinux 8 only, the `sssd` profile with with-mkhomedir was selected and " +
		"re-selected (no change) by hand through `halostat-node call`, with sssd and oddjobd " +
		"both inactive and root's key login unaffected. Not covered: sssd, winbind or oddjobd " +
		"ever running, so nothing here shows a profile *working* for a directory user, only " +
		"authselect writing it; the `nis` and `winbind` profiles; custom profiles " +
		"(`create-profile`); `backup-restore`; authselect 1.3+ (Fedora, RHEL 10), whose " +
		"`opt-out` and output this module has never seen. " +
		"`fleet.yml`'s `rpm` legs (DIVERGENCE 5.178) now re-run this on every change to the module, nightly, and on demand, each in a container of the real distribution on an ubuntu-24.04 runner -- rocky9 (Rocky 9.8, authselect-1.2.6-3.el9) and alma8 (AlmaLinux 8.10, " +
		"authselect-1.2.6-2.el8) -- where both tests passed on Fleet run 36778900509, the select test taking " +
		"over the image's never-configured /etc/pam.d under HALOSTAT_AUTHSELECT_TAKEOVER. A container has no " +
		"sshd and no login, so the legs show authselect writing the files, not anybody logging in through them"},

	"pam": {Level: exec.Captured, Note: "every service file on the machine running the tests " +
		"is parsed and checked against the file rather than against an expectation -- 13 real " +
		"services and 53 real control flags on FreeBSD 15.1, 33 services and 191 flags (420 " +
		"rules through Debian's own @include fan-out) on Ubuntu 24.04, and whatever the Linux " +
		"and macOS CI legs have -- and the sweep is cross-checked against the per-service " +
		"answer. The mutating half's tests run only against a throwaway tree, deliberately, " +
		"because a wrong line there locks every account out of the node and a test is not a " +
		"thing to find that out with. It has written to a real /etc/pam.d once, by hand, on a " +
		"throwaway AlmaLinux 8.10 lab host on 2026-09-30 -- `set_module` adding an optional " +
		"pam_echo.so to authselect's password-auth -- and that run found a defect: the atomic " +
		"write replaced authselect's symlink, and authselect later discarded the edit " +
		"(DIVERGENCE 5.173). Edits to a linked service file are now refused, which was checked " +
		"on that host and on Rocky Linux 9.8. That is still not a demonstration of a successful " +
		"edit to a real service file, so this stays `captured`"},

	"user": {Level: exec.Hardware, Note: "`user.present`, `group.present` and their " +
		"`absent` states created, changed and removed a real account and three real groups " +
		"as root on an Ubuntu 24.04 runner (`useradd`/`usermod`) and on FreeBSD 15.1 (`pw`), " +
		"on the `linux` and `freebsd` legs of `fleet.yml`, with membership read back through " +
		"`id -Gn` rather than this module. `group.present`'s `members` was driven the same " +
		"way on all three platforms, read with `getent group`, and found FreeBSD refusing for " +
		"want of gpasswd and Linux unable to converge on a group that is some account's " +
		"primary group (DIVERGENCE 5.152). The first run found a run that changed only the " +
		"shell stripping a hand-added group on both, because `-G` replaces the supplementary " +
		"list and was sent on every change (DIVERGENCE 5.138). Not covered: `password`, the " +
		"ageing options, an explicit uid and `unique`, `system`, `usergroup`, and " +
		"`remove_groups` with no groups, which is refused rather than run"},

	"snap": {Level: exec.Hardware, Note: "read against the real snapd 2.76.3 on Ubuntu " +
		"22.04 and 26.04, which is what the fixtures had never been: they were written " +
		"from the documented columns, and the documentation is wrong about two of them. " +
		"A real `snap list` prints the publisher with **two** asterisks, and it " +
		"**truncates a long channel with U+2026 -- which `--unicode=never` does not " +
		"stop**, and for which `snap list` offers no option at all. `lxd` on 22.04 " +
		"reported `5.0/stable/\u2026` where its channel is `5.0/stable/ubuntu-22.04`, so " +
		"`snap.installed` compared a declared channel against a prefix, never matched, " +
		"and would have run a real refresh on every run while reporting a change every " +
		"time -- a state that cannot converge. The channel is resolved through `snap " +
		"info` now, and `live_snap_test.go` checks every row against what snapd itself " +
		"says rather than against this build's own reader. **Install and remove are now " +
		"watched too**: the `snap.installed` and `snap.removed` conformance cases drive " +
		"them as root on the `linux` leg of `fleet.yml` against snapd 2.76.3 on Ubuntu " +
		"24.04.5 LTS (runner image 20260920.314.1), pulling `hello-world` 6.4 from the " +
		"real store and removing it again, four applications of each state. Not covered: " +
		"`refresh`, and therefore the channel-switch branch of `snap.installed` -- a " +
		"channel switch needs a snap published in two channels, and `hello-world` is " +
		"not one. Nor is `purge`, which discards a removed snap's data: the cases leave " +
		"the default, because the removal path and the data-destruction path are " +
		"different claims and only the first is made here. The reading is where the " +
		"defect was (DIVERGENCE 5.28)"},

	// ---- Mutated a real Mac, by hand, because no CI leg is one ----

	"mac_keychain": {Level: exec.Hardware, Note: "a real self-signed certificate was imported, " +
		"found, and removed against the real `security` on macOS 27.0 (build 26A5425a). Two " +
		"halves: `live_mac_keychain_root_test.go` round-trips a keychain the test makes -- " +
		"`friendly_name` through the real `openssl`, `install`, `find-certificate`, a second " +
		"`install` that neither errors nor duplicates, `uninstall`, and `uninstall` again on " +
		"what is already gone -- and that half **needs no root**, so a Mac in CI could run " +
		"it; and a second test imports into and removes from the real " +
		"`/Library/Keychains/System.keychain` under sudo, which is the path that makes these " +
		"functions declare root. Running it found two defects (DIVERGENCE 5.118), one of " +
		"which only appears when the caller is root -- which is what a node is. `friendly_name` " +
		"now gives openssl its passphrase on standard input (5.488); that half of the round " +
		"trip ran on macOS 27.2 under Homebrew's OpenSSL 4.0.3 and the system's LibreSSL " +
		"3.3.6. Not covered: the `-T` application access list, and `install` into a keychain " +
		"that is locked"},

	"mac_power": {Level: exec.Hardware, Note: "the setters were driven against the real " +
		"`pmset` on an Apple M1 running macOS 27.0 (build 26A5425a) under sudo, capturing " +
		"the machine's own policy first and restoring every value after -- per power source " +
		"with `pmset -c`/`-b`/`-u`, because the module writes `pmset -a` and a restore " +
		"through it would flatten a laptop's differing AC and battery profiles. Round-tripped: " +
		"`display_sleep` and `wake_on_network` individually, and `computer_sleep`, " +
		"`display_sleep` and `harddisk_sleep` through the combined `set_sleep`. **Weaker for " +
		"one setting**: `set_sleep_on_power_button` is demonstrated only as *refusing " +
		"correctly*. `pmset -g custom` prints `Sleep On Power Button`, this `pmset` documents " +
		"no key to write it and rejects `-a powerbutton` at argument parsing, and the write " +
		"path for that setting is demonstrated nowhere -- on Apple silicon there may be no " +
		"way to demonstrate it (DIVERGENCE 5.116). Not driven at all: `restart_power_failure`, " +
		"and `wake_on_modem`, which this Mac does not report"},

	"mac_user": {Level: exec.Hardware, Note: "an account was created, converged on, changed " +
		"and removed on a real Mac (macOS 27.0, build 26A5425a) under sudo in " +
		"`live_mac_account_test.go`: the `dscl . -create` sequence and `createhomedir` made " +
		"an account this module's own reader then found with the uid, home, shell, real name " +
		"and supplementary group asked for, a second `user.present` with the same spec " +
		"changed nothing, a shell change was seen and then converged, and `user.absent` with " +
		"`purge` removed the record and the home and was then a no-op. Not covered: the " +
		"`system`/IsHidden path, an explicit uid and the `unique` refusal, and `usergroup` " +
		"(DIVERGENCE 5.115). Group removal is `remove_groups`, driven on a macOS 15.7.9 runner " +
		"on the `macos` leg alongside the Linux and FreeBSD paths it has to agree with; it found " +
		"the `dscl -search` reader taking each record's closing `)` for a group (DIVERGENCE " +
		"5.138)"},
	"mac_group": {Level: exec.Hardware, Note: "created through the real `dseditgroup` on macOS " +
		"27.0 (build 26A5425a) under sudo, read back with a gid, converged on a second " +
		"`group.present`, then removed and converged again (DIVERGENCE 5.115). An explicit gid, " +
		"the refusal to renumber an existing group, and a gid another group already has were " +
		"driven on a macOS 15.7.9 runner (build 24G830) on the `macos` leg, beside the Linux and " +
		"FreeBSD paths that make the same promises, with the gid read through `dscl` rather " +
		"than this module. The last found `dseditgroup` refusing a taken gid and leaving a " +
		"record with no gid behind, which the next run called converged (DIVERGENCE 5.148). " +
		"`members` was not read at all on macOS; it is now set with `dseditgroup` and was " +
		"driven on the same leg beside Linux and FreeBSD, read back from `dscl` (DIVERGENCE " +
		"5.152)"},
	"mac_shadow": {Level: exec.Hardware, Note: "the old `dscl . -passwd` set a real password " +
		"on macOS 27.0 (build 26A5425a) under sudo, and Open Directory reported it set (DIVERGENCE " +
		"5.115). It is now set through passwd(1) reading standard input, so the plaintext is " +
		"never in an argv. On a macOS 15.7.9 runner (build 24G830) under sudo, on the `macos` leg " +
		"of `fleet.yml`, thirteen passwords (every ASCII punctuation character, leading `-` and " +
		"`#`, leading and trailing spaces, non-ASCII) were each set and then authenticated with " +
		"`dscl . -authonly`, and none appeared in any command's argv (DIVERGENCE 5.134). The " +
		"standing limit is not a gap in testing: `info` can report whether a hash is present and " +
		"can never compare one, because dscl does not expose it. Not covered: an account with a " +
		"secure token or on a FileVault volume, and the login keychain, which passwd does not " +
		"update"},

	"mac_defaults": {Level: exec.Hardware, Note: "driven end to end against the real " +
		"`defaults` on macOS 27.0 (build 26A5425a), including the two paths that made " +
		"every mutating function here declare root and that nothing had ever run: a " +
		"write as another account, which is setuid/setgid through the command's " +
		"`RunAs`, checked to have landed in *that* account's preference store and not " +
		"in root's; and a machine-wide domain under `/Library/Preferences`, written, " +
		"read back, and emptied. Running it found two defects a unit test could not " +
		"(DIVERGENCE 5.114). What is still unwatched is `user` naming an account other " +
		"than the invoking one -- it was driven as the account behind `sudo`, which " +
		"exercises the same setuid path but not a second real login"},

	// ---- Never pointed at the tool it drives ----

	"mac_softwareupdate": {Level: exec.Hardware, Note: "**the mutating surface is `--download` " +
		"alone**: `update` and `update_all` are registered and refuse, because installing " +
		"restarts the machine and this project cannot demonstrate an install path on any Mac " +
		"it has (DIVERGENCE 5.117). What is left was demonstrated on 2026-09-18 on macOS " +
		"15.7.9 (build 24G830, arm64), under `sudo` on the `macos` leg of `fleet.yml`: " +
		"`list_available` asked Apple's real service, `mac_softwareupdate.download` fetched " +
		"`Safari27.0SequoiaAuto-27.0` in 20 seconds, and `sw_vers -productVersion` reported " +
		"the same version afterwards -- which is the claim the module is built around, a " +
		"download not being an install. The reads were demonstrated with it: the real " +
		"schedule state and the /Library/Updates index. What is *not* demonstrated is an " +
		"install, deliberately and permanently; nothing here drives one. On 2026-11-11, on " +
		"macOS 15.8.2 (24H232) on the same leg, `download` fetched the minor update " +
		"`macOS Sequoia 15.8.3-24H241` once and the major upgrade `macOS 27.2.1-26B131` " +
		"four times with the version unchanged, each exiting 0 in about 20 seconds; whether " +
		"the upgrade's whole payload reached /Library/Updates was not checked. On 2026-11-08 " +
		"the major upgrade asked for a password on two of four attempts, which the module " +
		"now reports as a named refusal (DIVERGENCE 5.656); that refusal has been held only " +
		"by a unit test on the one line of output captured, never watched on a run. `ignore`, " +
		"`list_ignored` and `reset_ignored` describe a `softwareupdate` option macOS removed " +
		"and refuse by name"},

	// ---- Mutated a real Ubuntu Pro subscription, by hand, because no CI leg holds one ----

	"firewalld": {Level: exec.Hardware, Note: "driven on 2026-09-30 against two real daemons on throwaway lab " +
		"hosts, root, over SSH: Rocky Linux 9.8 with firewalld 1.3.4 and AlmaLinux 8.10 with firewalld 0.9.11. " +
		"`TestLiveFirewalldDrivesAThrowawayZone` created a zone of its own (`halite-fw-` plus four random hex " +
		"digits, no interface bound, only 192.0.2.0/24 as a source), added and removed a service, a port, a " +
		"source and an unquoted rich rule in its permanent configuration -- each predicted in test mode first, " +
		"each second add and remove a no-op -- added a runtime-only service and watched `reload_rules` discard " +
		"it, refused to delete the default zone, and deleted its own zone with the reload that takes it out of " +
		"the running firewall. `TestLiveFirewalldPresentConvergesAndPrunes` and the conformance case " +
		"(`firewalld.present`) applied the state against a missing zone, twice more, and in test mode after, " +
		"and pruned a `9000-9001/udp` range down to `9000/udp`. Every zone but the test's was snapshotted runtime " +
		"and permanent before and compared after, and did not move, on either host. Broken on purpose four " +
		"ways (rich-rule membership read from the listing; no reload after new_zone or present; pruning trusting " +
		"`--query-port`, and exec test mode acting; the test's own guard weakened) and each failed on both hosts, " +
		"then restored (DIVERGENCE 5.175). Not covered: any zone with an interface bound, the default zone, or " +
		"`public` -- never changed, on purpose, which is also why `default: true` is checked and never set and " +
		"why this is not a `firewall` provider; `get_interfaces` only ever read an empty list; firewalld with " +
		"the nftables backend was what both hosts ran, so the iptables backend is unexercised; policies (1.x), " +
		"masquerade, forwarding, ICMP blocks and ipsets are not built; `permanent: false` was driven for " +
		"`add_service` and read for the listings, not for every member kind. No CI leg runs it: `fleet.yml`'s " +
		"`rpm` legs are containers, with no init, no system bus and the runner's netfilter, so this evidence is " +
		"still the two lab hosts and decays unless a person reruns it there (DIVERGENCE 5.178)"},
	"selinux": {Level: exec.Hardware, Note: "driven on 2026-09-30 as root over SSH against two real, " +
		"enforcing targeted policies on throwaway lab hosts: Rocky Linux 9.8 (policycoreutils 3.6-5.el9, " +
		"selinux-policy-targeted 38.1.75) and AlmaLinux 8.10 (policycoreutils 2.9-26.el8_10, " +
		"selinux-policy-targeted 3.14.3). Every parser reads output captured there (testdata/selinux); " +
		"the two releases printed the same formats. `TestLiveSelinux*` checked the reads against the " +
		"other tool answering the same question (getenforce, sestatus, getsebool -a, semodule -l, " +
		"matchpathcon, ls -Z), and drove each mutating function through test mode, a real change, and a " +
		"second no-op: httpd_can_network_connect at runtime and with -P (setsebool and setsebools); the " +
		"running mode Enforcing to Permissive and back by selinuxfs; fcontext rules under " +
		"/srv/halite-selinux-test including a directory-only one and -m over an existing rule, " +
		"restorecon -F -R relabelling and a user-only drift seen by the check; ports tcp/18999, " +
		"tcp/18990-18995, udp/18999 and a local override of the policy's tcp/8080. All seven states " +
		"passed the conformance harness on both hosts. Local customisations (-C), the boolean and the " +
		"mode were snapshotted before and compared after, and matched. Six deliberate breaks (the full " +
		"port listing answering before -C, as Salt's does; a check without -F; persist ignoring the " +
		"store; selinux.mode ignoring the config; exec test mode acting; the test's last delete " +
		"dropped) each failed on both hosts, and a seventh, the test's cleanup dropped as well, was " +
		"caught by the host guard on Rocky 9 (DIVERGENCE 5.183). Not covered: " +
		"/etc/selinux/config is never written, so the mode is runtime-only and `disabled` is refused; " +
		"`semodule` install, remove, enable and disable are not built (the disabled row was captured " +
		"by hand); fcontext equivalence rules are not built; file types c, b, s, l and p were read and " +
		"never passed to -f; `sel_range` on ports and `sel_level` on fcontext were never set; sctp and " +
		"dccp ports are refused; the MLS policy and any EL7 or Fedora policycoreutils were not run"},
	"pro": {Level: exec.Hardware, Note: "`version`, `status` and `is_attached` were run for real " +
		"against a genuinely Ubuntu Pro-attached development host (client 37.2ubuntu~24.04.1) -- " +
		"`TestLiveProReadsTheRealClient` runs them again in the ordinary suite, ungated, the way " +
		"`modprobe`/`udev`'s reads do -- but since 2026-11-11 it skips on GitHub's ubuntu-24.04 " +
		"runners, which cannot resolve contracts.canonical.com, and an unattached client cannot " +
		"answer `pro status` without it, so CI no longer re-runs the shape check. The failure " +
		"path is captured instead: that runner's real `pro status --format json` (client " +
		"38ubuntu0~24.04, exit 1, the reason on stdout and nothing on stderr) is a fixture, and " +
		"`status` now quotes the client's own reason where it used to end at a colon " +
		"(DIVERGENCE 5.654). The 38 client has not been run attached. `enable` and `disable` were then driven by hand on the same " +
		"host, toggling `usg` (Ubuntu Security Guide, entitled on every Pro tier and an audit tool " +
		"rather than a security control) off and back on and off again, confirmed against a real " +
		"`pro status --format json` after each step -- `TestLiveProEnableAndDisable`, gated on root " +
		"and `HALOSTAT_SYSTEM_LIVE`, is state-agnostic and restores whichever way it found the host. " +
		"Broken on purpose (an argv builder rewritten to send a service name the client does not " +
		"recognise) and confirmed the test failed with the client's own refusal message, carried " +
		"through the registry's own failing-mutation note, before being restored. `attach` and " +
		"`detach` remain unverified: detaching this host loses its subscription until someone " +
		"reattaches it with the original contract token, which only an operator holds, and neither " +
		"function's argv builder or result parsing has been exercised beyond the unit test pinning " +
		"it to the client's documented flags. Unlike the macOS row, no CI leg can make this decay-" +
		"proof: there is no way to provision a Pro subscription for an ephemeral runner without " +
		"embedding a real account's credential, so `TestLiveProEnableAndDisable` runs only where a " +
		"person runs it by hand, on a host whose attachment they can afford to touch"},

	// ---- Driven in the lab on RHEL-family instances, and since 5.178 in containers on fleet.yml ----

	"chattr": {Level: exec.Hardware, Note: "driven as root on 2026-09-30 on two throwaway lab " +
		"instances, both ext4: Rocky Linux 9.8 (e2fsprogs 1.46.5, whose lsattr column is 22 characters) " +
		"and AlmaLinux 8.10 (e2fsprogs 1.45.6, 20 characters). `TestLiveChattrSetsAndClearsImmutableAndAppend` " +
		"set `a`, then `i` on top, cleared both, and checked every step with lsattr run directly and with " +
		"what the kernel then refused -- a truncating write under `a`, an append and an unlink under `i` -- " +
		"plus test mode changing nothing, a second add being a no-op, and a directory reporting its own " +
		"attributes rather than a child's. Broken on purpose two ways and watched fail on a real host: " +
		"`-d` dropped from lsattr, and `remove` sending `+` (which chattr accepts with exit 0, so only the " +
		"read-back caught it). Not covered: any attribute but `i` and `a` through the module (`c`, `s`, `u`, " +
		"`d`, `A`, `S` and `x` were set by hand while capturing, not by a test), XFS -- RHEL's default root " +
		"filesystem, which neither lab image used -- symlinks, and a non-root caller. " +
		"`fleet.yml`'s `rpm` legs (DIVERGENCE 5.178) now re-run this on every change to the module, nightly, and on demand, each in a container of the real distribution on an ubuntu-24.04 runner -- rocky9, alma8 and leap16 (e2fsprogs 1.46.5, 1.45.6 and 1.47.0) -- " +
		"where the test passed on all three on Fleet run 36778900509 with CAP_LINUX_IMMUTABLE added. Those runs " +
		"set real flags, but on the runner's overlayfs over ext4 and under Ubuntu's kernel, not on an EL kernel " +
		"or on XFS"},
	"rpm": {Level: exec.Captured, Note: "read-only: it has no function that changes anything. Run on " +
		"2026-09-30 against rpm 4.16.1.3 on Rocky Linux 9.8 and rpm 4.14.3 on AlmaLinux 8.10 by " +
		"`TestLiveRpmReadsTheRealDatabase` -- `list_pkgs` counted against `rpm -qa` (AlmaLinux carries two " +
		"kernel-core and three gpg-pubkey instances, all reported), `info` reassembled into what `rpm -q` " +
		"prints, `file_list` against `rpm -ql`, `owner` for an owned, an unowned and an absent path -- and " +
		"`TestLiveRpmVerifySeesARealModification`, which as root appended to a packaged config file and moved " +
		"a doc file away, found both through `verify`, and put them back. `version_cmp` is CompareRPM, and " +
		"`TestLiveRpmVersionCmpAgreesWithRpm` checks it against rpm's own `rpm.vercmp` for bare versions " +
		"only: on 4.14.3 that function is raw rpmvercmp and on 4.16.1.3 it compares EVRs, so an epoch or " +
		"release has no oracle that means the same thing on both. Since DIVERGENCE 5.177 CompareRPM follows " +
		"rpm 4.16's EVR comparison (`1.0` < `1.0-1`, as 4.16.1.3 answered on Rocky 9.8), and the differential " +
		"has an `evr` subtest for epochs and releases on rpm >= 4.16, which ran on Rocky 9.8's rpm 4.16.1.3 " +
		"on 2026-09-30 and agreed with rpm on all eleven of its pairs (and skipped, saying why, on AlmaLinux " +
		"8.10's 4.14.3), an empty release (`1.0-`) among them. Broken on purpose and watched fail on real " +
		"hosts: last-instance-wins in `list_pkgs`, IgnoreExitCode dropped, the verify path offset by one, and " +
		"CompareRPM's caret ordering reversed. Not built: `bin_pkg_info`, `checksum`, `diff`, `modified` " +
		"(no .rpm file on either host without driving dnf, which other work was using). Not covered: " +
		"`rpm -Va`, which the module refuses to run. " +
		"`fleet.yml`'s `rpm` legs (DIVERGENCE 5.178) now re-run this on every change to the module, nightly, and on demand, each in a container of the real distribution on an ubuntu-24.04 runner -- all three tests on rocky9 (rpm 4.16.1.3) and alma8 (4.14.3), and the two read tests " +
		"on leap16 (rpm 4.20.1), all passing on Fleet run 36778900509. The verify test does not run on Leap: " +
		"the two files it edits are Red Hat's, not SUSE's"},
	"dnf_module": {Level: exec.Hardware, Note: "every function was run as root on 2026-09-30 on " +
		"two throwaway Vultr lab instances: `rocky9` (Rocky Linux 9.8, dnf 4.14.0) and `alma8` " +
		"(AlmaLinux 8.10, dnf 4.7.0). `TestLiveDnfModuleEnableSwitchDisableReset` took nginx, " +
		"which neither host had chosen, through `enable` of one non-default stream, a second " +
		"`enable` of another (refused by dnf, and the refusal carried through), `switch_to`, " +
		"`disable` and `reset`, checking each step through `status` (modules.d) and `list` " +
		"(`dnf module list`) and holding the two to each other; " +
		"`TestLiveDnfModuleInstallAndRemove` installed and removed redis's `common` profile " +
		"(redis:7 on rocky9, redis:6 on alma8 -- one package, no dependencies), confirmed with " +
		"`rpm -q`; `TestLiveDnfModuleReadersAgree` compares the two readers across the whole " +
		"host, which on alma8 means eight modules the image itself had enabled. Both hosts were " +
		"left with modules.d, nginx and redis exactly as found. Broken on purpose four ways and " +
		"watched failing on both hosts before being restored: `status` keeping the `state=` " +
		"file `reset` leaves behind, the parser reading `[e]` as `[x]`, `switch_to` running " +
		"`enable`, and modules.d's `profiles=` dropped. Fixtures are those hosts' real output " +
		"(testdata/dnf_module). **Not covered:** a module with two installed profiles, so " +
		"`profiles=`'s separator is libdnf's documented comma, not a captured one; a table from " +
		"more than one repository (both hosts had AppStream alone) and third-party modular " +
		"repos; `switch_to` with packages installed, which is where it does real work; globs " +
		"in a spec; RHEL proper, CentOS Stream and Fedora (whose dnf5 dropped modularity " +
		"entirely). dnf5 is recognised, not exercised: its `dnf --version` (first line `dnf5 version`) and " +
		"an empty, exit-0 `module list` were captured from a fedora:42 container on 2026-10-27, and the " +
		"module now refuses there in words; no module state was driven on dnf5. " +
		"`fleet.yml`'s `rpm` legs (DIVERGENCE 5.178) now re-run this on every change to the module, nightly, and on demand, each in a container of the real distribution on an ubuntu-24.04 runner -- rocky9 (dnf 4.14.0) and alma8 (dnf 4.7.0), reading and writing modules.d and " +
		"installing redis from the distributions' real AppStream mirrors; all three tests passed on both on " +
		"Fleet run 36778900509"},

	// ---- Driven in the lab on EL and Debian instances, by hand, because no CI leg is one ----

	"shadow": {Level: exec.Hardware, Note: "every function was run as root on 2026-09-30 on three throwaway " +
		"Vultr lab instances: Rocky Linux 9.8 (shadow-utils 4.9-16.el9, passwd 0.80-12.el9), AlmaLinux 8.10 " +
		"(shadow-utils 4.6-23.el8_10, passwd 0.80-4.el8) and Debian 13 (passwd 1:4.17.4-2). " +
		"`TestLiveShadowDrivesAThrowawayAccount` made a `halite-shadow-` account of its own, drove each " +
		"day-count setter to a value and back to unset (dates as `YYYY-MM-DD` and as day numbers), each " +
		"twice, set a SHA-512 hash through chpasswd, locked, unlocked and deleted it, checked every step " +
		"against `getent shadow` split independently of the module's parser, checked that unlocking a " +
		"lock-only field is refused, and that test mode moved nothing; every other /etc/shadow line was " +
		"compared before and after and never moved, and /etc/shadow, passwd, group and gshadow were " +
		"byte-identical to a backup after each run. `TestAgeingIsWhatChageReportsBack` (user.present, " +
		"which now reads through the same parser) passed on all three too. Broken on purpose five ways: " +
		"the parser off by one column and the date conversion off by one day failed on all three hosts; " +
		"test mode acting failed on all three; `!!` as the only lock prefix failed on Debian alone, whose " +
		"lock is `!`; `usermod -U` with its exit status trusted failed on Debian alone, whose usermod exits " +
		"0 while refusing (DIVERGENCE 5.180). Not covered: an account in LDAP or SSSD (read from the file, " +
		"so not listed at all), a non-UTC node (dates are converted in UTC and handed to chage as day " +
		"numbers, so chage's own time-zone handling is never reached), `passwd -l` on SUSE or Arch, and " +
		"FreeBSD, which this module refuses by name; the test is now in fleet.yml's linux leg, an Ubuntu runner, and had not run there when this was written"},
	"locale": {Level: exec.Hardware, Note: "every function and both states were run as root on 2026-09-30 on " +
		"three throwaway Vultr lab instances: Rocky Linux 9.8 (systemd 252, glibc 2.34 with only " +
		"glibc-langpack-en), AlmaLinux 8.10 (systemd 239, glibc 2.28, only glibc-langpack-en) and Debian 13 " +
		"(systemd 257, glibc 2.41, locales and locales-all). `TestLiveLocaleSetsTheSystemLocaleInEitherSpelling` " +
		"set the system LANG as `en_GB.utf8`, found `en_GB.UTF-8` already set without touching /etc/locale.conf, " +
		"showed an LC_TIME beside LANG surviving a LANG-only set, refused an unloadable locale before localectl " +
		"saw it, and drove `locale.system` through change, no change in either spelling, and test mode; " +
		"`TestLiveLocaleGeneratesALocale` made de_DE.UTF-8 loadable -- on EL by installing glibc-langpack-de " +
		"through the dnf provider, on Debian by enabling its SUPPORTED line in /etc/locale.gen and running " +
		"`locale-gen --keep-existing` -- and the conformance harness ran `locale.system` on all three and " +
		"`locale.present` on both EL hosts. Every host was put back: /etc/locale.conf, /etc/locale.gen and the " +
		"langpack set byte- and package-identical to before. Broken on purpose four ways: no codeset " +
		"normalisation and an exact-text state comparison failed on all three; /etc/locale.gen appended to " +
		"rather than uncommented failed on Debian alone; test mode installing the langpack failed on both EL " +
		"hosts alone (DIVERGENCE 5.181). Not covered: Debian's locale-gen actually compiling anything, because " +
		"locales-all made every SUPPORTED locale loadable already and --keep-existing skipped it, so " +
		"`locale.present` on Debian was never given work; a node without systemd-localed (containers), which " +
		"this refuses; Ubuntu's /var/lib/locales/supported.d; SUSE; FreeBSD, refused by name. Only the conformance case for locale.system reaches a CI leg (fleet.yml's " +
		"linux leg, Ubuntu), and it had not run there when this was written"},
	"logrotate": {Level: exec.Hardware, Note: "driven as root on 2026-09-30 on two throwaway Vultr lab " +
		"instances: Debian 13 (logrotate 3.22.0-1, as the image ships it) and FreeBSD 15.1 (the sysutils/logrotate " +
		"3.22.0 port, installed for the run and deleted after it with its one dependency, popt, leaving the package " +
		"set identical). The grammar was measured first, by handing logrotate -d throwaway configurations, and the " +
		"parser is held to Debian's own /etc/logrotate.conf and /etc/logrotate.d and the port's sample, copied byte " +
		"for byte. `TestLiveLogrotateEditsADropInOfTheSystemsConfiguration` added a drop-in of its own to the " +
		"system's include directory (/etc/logrotate.d, /usr/local/etc/logrotate.d) and drove `logrotate.set` " +
		"against the system's configuration: test mode, a change, convergence in another spelling (`011` for 9), " +
		"`daily` taking `weekly`'s line, and refusals of `rotate four` and `size 1m`, with the drop-in's 0640 mode " +
		"and gid 4 kept; `TestLiveLogrotateDrivesAConfigurationOfItsOwn` drove globals, an included stanza, " +
		"removal and a new stanza on a configuration of its own; each result was read back from what " +
		"`logrotate -d` itself said it would do, not from this module's parser. The conformance harness ran both " +
		"`logrotate.set` cases on both hosts. Every system file was compared before and after: Debian's " +
		"configuration, drop-ins and /var/lib/logrotate/status by sha256, the port's configuration by sha256. " +
		"Broken on purpose six ways, each failing on both hosts: numbers read in base 10, test mode acting, the " +
		"owner not handed to the new file, a rival criterion not replaced (caught by the module's own read-back), " +
		"the logrotate -d check before a write ignored (caught on the named file; on a drop-in the check after " +
		"the write put the old text back, which is that check demonstrated), and both checks ignored. On FreeBSD " +
		"without the port, `show_conf` names newsyslog. fleet.yml's linux leg (ubuntu-24.04, logrotate 3.21.0) " +
		"then ran both live tests and both conformance cases green on Fleet run 36810985486, and its freebsd leg, " +
		"with no port, the newsyslog check. Not covered: RHEL and SUSE's logrotate builds; " +
		"`tabooext`/`taboopat` (refused, not modelled); the last-one-wins rule for on/off pairs other than " +
		"compress (only measured to be accepted names); a duplicate log entry across two files reaching the " +
		"after-write check on a real host; include order under a non-C collation; and logrotate's daily run " +
		"itself (DIVERGENCE 5.186)"},
	"kernelpkg": {Level: exec.Hardware, Note: "driven as root on 2026-09-30 on three kinds of machine. The lab's " +
		"Debian 13.7 (apt 3.0.3, dpkg 1.22.22), running 6.12.107+deb13-amd64 with 6.12.111+deb13-amd64 installed " +
		"beside it by an unattended upgrade: the readers against /boot, /proc and `dpkg --compare-versions`; " +
		"`remove` and `cleanup` on 6.12.94+deb13-amd64 installed with its headers for the purpose; the refusals of " +
		"the running kernel and of 6.12.111, whose removal would take linux-image-amd64 and linux-headers-amd64 " +
		"with it; `upgrade` and the `latest_installed` conformance case after taking 6.12.111 away; `latest_active` " +
		"and `upgrade reboot=True` in test mode. fleet.yml's linux leg (ubuntu-24.04, apt 2.8.3, running " +
		"6.17.0-1022-azure) ran the same tests and case, installing 7.0.0-1014-azure and removing 6.17.0-1021-azure " +
		"with its linux-modules. Its rpm legs drove `upgrade` and `remove` through dnf in Rocky 9.8 (dnf 4.14.0, rpm " +
		"4.16.1.3) and AlmaLinux 8.10 (dnf 4.7.0, rpm 4.14.3) containers, whose kernel is the runner's, so " +
		"`needs_reboot` and `cleanup` were driven only to their refusal there. FreeBSD 15.1 refuses the module by " +
		"name. Every machine's linux-image/headers/modules set, or kernel* set, was compared after with before; the " +
		"Debian host's GRUB configuration had the same sha256 and its package marks were identical. Broken on " +
		"purpose and failing: needs_reboot inverted, test mode acting in remove and in latest_installed, the order " +
		"reversed, the unsigned twin not named (apt installed it in the image's place, which the module's read-back " +
		"caught), the metapackage check disabled (both metapackages removed), the platform list emptied (on " +
		"FreeBSD), and on both EL legs the removal target set to the empty `kernel` package. Not covered: an EL host " +
		"running one of its own kernels (the lab's Rocky 9 could not be raised), so `needs_reboot`, `cleanup` and " +
		"`active` on EL were never compared against a real running kernel; yum on EL7; Debian 12's and Ubuntu's " +
		"other flavours and Ubuntu's linux-image-unsigned; `latest_active` and `upgrade reboot=True` scheduling a " +
		"reboot, which they delegate to reboot.schedule and which no host here was allowed to have (DIVERGENCE 5.187)"},
}

// Trust renders this registry's evidence for `doctor`.
//
// The registry is the only thing that knows both which functions change
// a machine and which of them need root, so the mapping lives here
// rather than being restated in each command — a second copy of "what
// counts as root-mutating" is a second copy that can drift, and this
// one decides what an operator is warned about.
func (r *Registries) Trust() []doctor.ModuleTrust {
	mutating := map[string]bool{}
	needsRoot := map[string]bool{}
	// Execution and state functions both. The gate read the execution
	// registry alone, so a state that changes the machine itself, with
	// no mutating execution function behind it, was outside it: `zfs`'s
	// states run `zfs create` and `zfs destroy`, `host`'s rewrite
	// /etc/hosts, `group`'s and `cron`'s and `ssh_auth`'s write as root,
	// and none had an evidence row -- while the gate passed, saying every
	// root-mutating module had been run. 22 mutating state functions were
	// out of its sight. DIVERGENCE 5.200.
	for _, sigs := range []*signature.Registry{r.Exec.Signatures(), r.States.Signatures()} {
		for _, fn := range sigs.Names() {
			sig, ok := sigs.Lookup(fn)
			if !ok || !sig.Mutates {
				continue
			}
			module, _, _ := strings.Cut(fn, ".")
			mutating[module] = true
			// One named predicate, not a substring over prose. `cmd`
			// declares "whatever the command needs", which contains no
			// "root" -- so the module that runs arbitrary code was
			// outside the gate written to catch a module nobody had
			// considered, and had no evidence row at all. DIVERGENCE
			// 5.140.
			if sig.NeedsPrivilege() {
				needsRoot[module] = true
			}
		}
	}
	names := make([]string, 0, len(mutating))
	for m := range mutating {
		names = append(names, m)
	}
	sort.Strings(names)

	out := make([]doctor.ModuleTrust, 0, len(names))
	for _, m := range names {
		out = append(out, doctor.ModuleTrust{
			Module:       m,
			Demonstrated: r.Exec.Evidence(m).Demonstrated(),
			Root:         needsRoot[m],
		})
	}
	return out
}
