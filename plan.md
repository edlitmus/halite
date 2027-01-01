# Remaining work

A plan for what is left between this build and SPEC section 32's phase 6
exit criteria, written by comparing SPEC.md against the code as it
stands.

**Method.** Every count below was measured against the build rather than
read out of `docs/DIVERGENCE.md`: the module and state registries were
interrogated through `sys.list_modules` and `sys.list_state_modules`, the
pending-platform table was counted, the metric families were counted by
the audit that guards them, and each named feature was traced to the line
that implements or refuses it. Where a claim here is a count, the command
that produced it is one a reader can run.

**Date of measurement:** 2026-09-05, against `3aecb0f`, on
windows/amd64 with Go 1.26.6. The previous revision was written on
2026-09-04 against `c6a9656`; twenty-one commits have landed since, and
section 0 says which of its findings are now closed.

**Amended 2026-09-10** on freebsd/amd64 with Go 1.26.8, without a full
re-measurement. Several blocks landed since the date above and the counts
in §0, §2.3 and §7 were corrected for them rather than re-derived: SPEC
15.3's **macOS row**, which now ships entirely, and eleven of the twelve
in its **Common Linux row** — every one but `authselect`. `pam`/`quota`/
`openssl_cert` are the three §7.12 ranked first; `lvm`, `iptables` and
`nftables` are the next three, each closing a 15.3 module *and* a 15.5
state; `journald` is the one §7.12 flagged for a design decision;
`mdadm`, `modprobe` and `udev` are exec-only (SPEC 15.5 names no state
for any of them). `authselect` is left **pending on purpose** — see
§2.3's row for why. 42 of 65 platform modules ship as of this
amendment; the 2026-09-18 one below takes it to 41. One consequence a reader should not have to hunt for:
the release gate is red on **ten** modules rather than two, all of them
`apparmor`, `snap` or the eight-strong macOS row — every other new
module has been driven against its real tool. `iptables`/`nftables`
run their live tests inside an unprivileged network namespace and
`journald`'s reads run against the host journal, so all three reached
`hardware` in the ordinary suite; `journald`'s varlink control verbs
were driven as root against real systemd 255. Everything else here is still
measured against 2026-09-05.

**Amended again 2026-09-11**: `apparmor` closed too (DIVERGENCE 5.55),
on §6 item 11's first route rather than its third — this fleet's own
Ubuntu host has no `passt` package installed, so it has none of the
unparseable `abstractions/passt` syntax that broke `apparmor-utils` on
the runner 5.37 used, and the same `apparmor-utils` 4.0.1 that failed
there works here. `live_apparmor_test.go` needed no change: 148 real
profiles read in all four modes, and a throwaway profile loaded, moved
complain → enforce by name, disabled with its reboot symlink confirmed,
and unloaded. §6 item 11's actual question — whether to stop depending
on the `aa-*` tools so the module also works on a node that *does* have
an unparseable profile somewhere — is still open and still a decision
rather than an afternoon; it is just no longer the blocking one. The
gate drops from ten to **nine**: `snap` and the eight-strong macOS row.

**Amended again 2026-09-18, and this one changes a headline: the release
gate passes.** `make release-gate` now reports *every module that
changes a machine as root has been run against its tool*, where the
amendments above tracked it from ten to nine. `snap` closed against a
real snapd in the lab (DIVERGENCE 5.112) — the no-network rule §7.5
named as its obstacle applies to `fleetcheck`, not to the lab. Six of
the macOS row closed by hand on a real Mac (5.114–5.118), `mac_assistive`
was **taken out of the build** because nothing could ever demonstrate it
(5.119), and `mac_softwareupdate` closed on a CI leg that is now a Mac
(5.121). SPEC 15.3's macOS row therefore ships **seven** modules rather
than eight, and **41 of 65** platform modules ship rather than 42 —
measured, not inferred: `TestPendingPlatformModulesMatchTheSpec` logs
"SPEC 15.3 names 65 modules, 24 pending".

Three other things landed with it, each worth finding from here rather
than from `git log`: FreeBSD 14 and 15 joined the lab and 14 immediately
found `acl.is_extended` broken on every host of that release (5.113);
`fleet.yml` gained a `macos` leg, which found `RunAs` broken for an
account in more than sixteen groups (5.120); and the ledger's ordering
audit gained a chapter check, after 5.113 was filed past the end of the
document where the ordering rule could not see it. §7 items 5 and 18 are
the detail; §7's new 19a–19d are what the day left open.

**A note on this file.** Nothing enforces it. `internal/specaudit`
guards SPEC.md, `docs/DIVERGENCE.md` and README.md against the
registries; `internal/docsaudit` guards the generated pages. This
document is outside both, which is why the last four revisions have each
opened by correcting the one before. Section 3.5 says what would fix
that, and it is the same answer as for everything else here.

---

## 0. Where the project actually stands

Phases 0 through 4 are complete. Phase 5 is most of the way built.
Phase 6 has started in one place only — metrics — and that arrived
sideways, as part of phase 5's observability rather than as phase 6 work.

| Phase | State |
|---|---|
| 0. Foundations | Done. |
| 1. Local state and pillar | Done, within a module inventory that is about half of what SPEC 15 names. |
| 2. Hub, transport, enrollment | Done. Outstanding: `halostat-hub files`, return chunking, the event-bus indexes. External pillar ships (DIVERGENCE 5.78, 5.79). |
| 3. The automation loop | Done. Outstanding: `salt.parallel`, the queue runner, live pause/resume, beacons and schedules through pillar, the node-side bus. |
| 4. API and integration | Done, including the bridge protocol and sandbox. Outstanding: SPEC 20.3's reference returners, `postgres` and `sqs`, are not built. `halostat-ext-aws-secrets` (a pillar source) and `halostat-ext-signer-local` (a signer) ship as worked examples of the extension model. |
| 5. Breadth | gitfs, s3fs, agentless mode, relays and the FIPS artifact set are built. Windows parity is largely done and verified on a real host; the FreeBSD, Common Linux and SUSE rows of SPEC 15.3 ship entirely, and macOS lacks only `mac_assistive`, which is out of the build on purpose. **17 of SPEC 15.3's 65 platform modules, 3 of SPEC 15.2's core execution modules (one of them `state`, struck rather than missing) and 2 of SPEC 15.5's core state modules (`pro` and `win_wua`) remain.** Re-measured on 2026-10-02 from `TestPendingPlatformModulesMatchTheSpec` ("65 modules, 17 pending") and the ledger's audited 2.1 and 2.2 preambles (53 of 56, 44 of 46). The row had said 23, 6 and 7 from 2026-09-15, and 32, 18 and 14 before that, while §2.2 said 9 and 10 -- the same drift, twice. |
| 6. Hardening to 1.0 | Started. Metrics are nearly complete, tracing and `doctor` ship (§3.2); CI runs every leg of `make check` on four platforms; the chaos suite and upgrade testing are built (§3.4); the two SPEC 30 rows that a benchmark can measure are measured and met (§3.1). Node evidence and detached job signing are built (§7 item 9). Outstanding: the scale harness the other eleven performance rows need; native packages, where the tarballs, manual pages, SBOMs, provenance and detached release signatures are built (§3.6; v0.1.0 is the first signed release); orchestration signing, which needs a design decision before code (the KMS job signer, `halostat-ext-signer-kms`, ships: DIVERGENCE 5.276); the render sandbox ships (§3.3) and the seccomp allowlist on the parent does not. |

### 0.1 What the previous revision listed and what has closed

Its section 2.1 is closed and stays closed: `timezone`, `environ`,
`mount`, `zpool`, `beacon` and `schedule` all ship with both halves, and
the registries confirm it — `mount.mount`, `timezone.set_zone`,
`environ.setval` and `zpool.create` are all callable.

Its section 3.2 is nearly closed, and was the largest single correction
this revision had to make. It said eleven of thirty-two metric families
were unregistered, that all three extension counters were among them,
and that "the node exposes no metrics at all". Two of those three
statements are now false: **thirty of thirty-two were registered** at that revision, and thirty-one are now (§3.2), the
three extension counters among them, and a node serves `/v1/metrics` on
`metrics_listen` when an operator asks for it.

Two of its items were not closed but were mis-stated, and are corrected
below: the state-module arithmetic in §2.2, and `file`'s function depth
in §2.4.

### 0.2 One thing the previous revision said that was not quite true

It said `make check` passes. Two corrections, and the second is the
interesting one.

For a day it did not: §1.1 is what broke and why it stayed broken.

And **`make check` had never completed on this Windows host**. Six of its
seven legs pass here — `fmt-check`, `vet`, `build-all` across all eight
targets, `test`, `policy` and `fips-test`, all re-run for this revision.
The seventh, `race`, sets `CGO_ENABLED=1` on purpose, and the detector on
windows/amd64 needs a C toolchain this machine does not have:

```
cgo: C compiler "gcc" not found: exec: "gcc": executable file not found in %PATH%
```

So the platform that found four defects in §1 was also the platform where
the concurrency surface went unchecked. **`make racecheck` closes that**:
it runs the `race` recipe verbatim in a container that has a compiler,
as an unprivileged account. What it found on its first afternoon is
§1.2, and DIVERGENCE 4.8 is the full account.

It is deliberately not part of `check`. `check` has to work on a machine
with no network and no Docker, which is the same machine a release is
built on with `GOPROXY=off`; a host with a compiler should run `make
race` directly and get the same answer faster.

There is also no `make` on this host at all, so the legs above were run
by hand with the environment each recipe sets. The Makefile is written
for BSD make, and DIVERGENCE 6.2 recorded that it had never been run
under GNU make; it has now, in a container — all 33 targets expand under
GNU Make 4.4.1 and `racecheck` runs through it end to end. That says the
file parses there, not that every target's result matches between the
two makes.

---

## 1. What running on Windows established, and what it did not

The suite had never been run on Windows. On the first native run it
failed 80 tests across 12 of 55 packages; it then passed all of them.
`docs/DIVERGENCE.md` section 4.6 is the full account. Three things from
it belong in a plan rather than a ledger:

**Three of those failures were defects on every platform.** Six packages
each had their own copy of write-a-temp-file-and-rename, all six racing
on Windows and losing 12 of 200 replaces under contention; the event bus
reopened its segment after `Close`, so a closed bus went on accepting
events forever; and a grain provider that timed out was waited out for 61
seconds against a 300ms bound. None of these was a Windows bug. They were
bugs that only a platform without unlink-while-open could show.

**The lesson generalises, and did.** macOS built and had providers and
had never run the suite; it runs on every change now, and found two
defects within five minutes of a runner existing — see §1.3. FreeBSD is
the development platform, has run the suite for a long time, and has no
CI because GitHub hosts no runner for it. ~~Linux arm64 has still never
run it~~ -- it has, natively, on `ref-salt1`, an EC2 arm64 host running
Ubuntu 22.04 with a FIPS kernel: the suite, and a hub and a node from the
`-fips` artifacts (item 13, DIVERGENCE 5.83 and 5.84). macOS in CI is
arm64 as well.

**What Windows still lacks** is the module set, not the platform work:
`win_dacl`, `win_service`, `win_registry` and `win_task` ship; the other
fourteen do not, and there is no user or group provider, so
`user.present` has nothing to reach.

### 1.1 And the fourth defect, found a day later

`go test ./...` failed on Windows, deterministically — three failures
out of three under `-count=3`, so not a flake:

```
--- FAIL: TestAnExtensionCallIsObserved (1.60s)
    observe_test.go:101: a call was observed as taking 0s
```

The cause is the same shape as the three above: **Go's monotonic clock
on Windows has a granularity of about 500 µs on this host**, measured
directly, and an extension call that reuses an already-warm pooled
process returns inside that. `time.Since` read exactly zero against an
assertion of `took > 0`.

It arrived with `dd246ff`, the metrics commit — the one piece of phase 6
that has landed — and the suite was red for a day before anyone looked,
because nothing runs it. That is §3.5's argument in one sentence, and it
is the reason this entry stays in the document after the fix.

There were two ways to close it, and they were not the same decision.
The test now asserts that the observation *happened* and that its
duration is not negative, because a zero-duration reading is a correct
reading of a sub-tick call and a histogram bucketing it at zero is
right. The alternative — flooring the duration where it is measured —
would have made the counter lie slightly in exchange for an assertion
that holds on every clock, and a metric that lies to satisfy a test is
the wrong trade for an observability feature.

Note what this does *not* fix: `halostat_ext_duration_seconds` on Windows
cannot distinguish a 10 µs call from a 400 µs one. That is the
platform's clock rather than this build's, and it is worth knowing
before somebody writes an alert on the low buckets.

### 1.2 And three more, from running the race detector *more often*

An earlier revision of this section said the detector had never run
against this tree on any platform. **That was wrong.** `make check` and
`make race` have been run on FreeBSD, the development platform, and on
Ubuntu Linux, and the toolchain supports the detector on both. What had
never happened is `make check` completing on Windows, where
`CGO_ENABLED=1` has no compiler to use — which is what `make racecheck`
and the container are for, and nothing else.

The correction matters because it changes the lesson. These three were
**reachable on platforms that already ran the detector**, and had simply
never been hit; DIVERGENCE 4.8 is the account. What found them was
repetition and a different account, not a new system.

1. **A data race on the hub's clock.** `Server.Now` is a func field, and
   `now()` reads it from background goroutines while two tests assigned
   it on a hub that was already serving. Test-origin — `Now` is nil in
   production — but a real unsynchronised access, now moved through an
   atomic installed before `Serve` starts.
2. **A flake that was green where it was written.** A test waited for a
   job's returns and then read the event bus, which the hub writes
   second; it lost about one run in eight on Linux and had never lost on
   Windows. That is the worst shape a test can have, because CI runs on
   Linux and the author does not.
3. **Two permission helpers that cannot work as root**, asserting
   refusals that CAP_DAC_OVERRIDE never delivers.

Each appeared only after the one before it was fixed, which is the
argument for running a new environment more than once before believing
it.

The first two say something sharper than "run it somewhere new": **a
gate that runs sometimes is not the same as a gate that runs.** The data
race showed up in one full sweep and not in the two after it, and the
flake loses about one run in eight. Neither is found by running the
detector once, on any platform. Both are found by running it on every
change, which is what CI now does — and which is why §3.5 moved from an
argument to a measurement.

**§7's remaining platforms should be read that way too.** macOS has
never run the suite and FreeBSD has, so they are not the same item: the
first is 4.6's kind of risk, and the second is this section's.

### 1.3 And two more, five minutes after macOS had a runner

macOS is a GitHub-hosted runner. An earlier revision of §7 said it was
not — the sentence was written about FreeBSD and macOS was allowed to
ride along in it unchecked, which is §1.2's mistake made a second time
about a second thing. It costs two lines in the matrix, and it is arm64,
so it is also the first time these tests have run on that architecture.

Both findings are in tests rather than modules, and both are the same
shape as the sentence that delayed them: **a guard written for the one
platform anybody had run.**

1. **Seven zpool tests fell through a Windows-shaped skip.** It read `if
   runtime.GOOS == "windows"`, which is true of the platform it was
   written on and says nothing about macOS — neither Windows nor a ZFS
   platform, so the registry refused the states correctly and the tests
   were not expecting to be refused. It asks whether this node is one of
   the platforms `zfsPlatforms` declares now, rather than naming one it
   is not.
2. **The timezone fixture could not converge on darwin.** It redirects
   the zone files and blanks `Lookup` so `setZone` writes them rather
   than reaching for systemd; darwin takes neither path, driving
   `systemsetup`, which the test mocks. Nothing moved the link the
   reader reads, so the state could not have converged however correct
   it was — and it *is* correct: `zoneFromPath` takes the last
   `/zoneinfo/` in a target, which is what makes macOS's
   /var/db/timezone path parse. The fixture was what stood between the
   module and any evidence of that, which is the more insidious failure
   because it looks like coverage.

FreeBSD is the platform this now leaves uncovered, and it is a harder
problem than macOS was: GitHub hosts no FreeBSD runner and the agent is
.NET, so self-hosting is not the straightforward answer either. It needs
a VM inside a Linux runner or a second CI system. §7 carries it.

### 1.4 What FreeBSD found, and the audit that came out of it

FreeBSD went into CI in a QEMU virtual machine on a Linux runner,
because GitHub hosts no FreeBSD runner and Cirrus CI — which ran native
FreeBSD and was what projects in this position used — stopped running
jobs in June 2026. The prediction was that emulation would make it too
slow for a pull request. It runs the suite in **1m44s**, faster than the
Windows leg, so that was wrong; only the race detector is left off it,
because the detector's own slowdown multiplied by emulation's is a
different proposition.

It found two things in its first green run, and the second is the one
that matters:

1. The virtual machine's account is not root, so a toolchain unpacked
   into `/usr/local` failed. Environmental.
2. **`hostname`'s tests had never run FreeBSD's branch.**
   `persistentHostname` reads rc.conf through `sysrc` there and
   /etc/hostname everywhere else; the tests redirected the file and
   nothing else. Linux took the file branch and passed, Windows skipped
   the module, and FreeBSD — the only platform with a `sysrc`, and the
   one this project is developed on — had no automation. The module's
   FreeBSD path had no test at all, behind a test that looked like one.

**That is the same defect as §1.3's macOS timezone fixture**, one week
apart: a fixture that forces one code path on a platform that takes
another, passing while asserting nothing. Two platforms, two fixtures,
one mistake — which is a pattern rather than a coincidence, so the rest
of the platform-branching code was audited rather than left for the next
runner to find.

**The audit's finding is about shape, not about any one module.** A
decision made from `runtime.GOOS` can only be checked on the platform it
decides for, so with four platforms every branch but one is unreachable
from any given host. `internal/config` solved this before —
`RootFor(goos)`, `VarPathFor(goos, kind)` take the platform as an
argument, after a layout that was never checked from another host put a
node's configuration and enrollment key in `\etc\halostat` off whichever
drive it started on. The modules had not followed it.

What changed:

- `sysctlConfFor(goos)` replaces a bare `if runtime.GOOS == "linux"`,
  and six platforms are asserted from wherever the suite runs.
- `hashLocations` was already a table keyed by platform and **nothing
  asserted it**. Its field index is now pinned per platform: a wrong one
  reads a UID or a date, compares it against a password hash, never
  matches, and so resets the password on every run — on a platform
  nobody develops on, reporting a change rather than failing.
- `pickAccountTool` had no test at all. Its fallback — the branch a
  minimal container takes — is now checked through an injected
  `Lookup`, from any host.
- Every platform *name* in every signature is checked against the set Go
  actually has: 194 declarations. A typo there produces a module that
  refuses everywhere, and on all but one platform the refusal is what a
  reader would expect to see anyway.
- A refusal has to name both the platform the node is on and the ones
  the module runs on.

The limit is worth stating: this checks data, not behaviour. Whether
`sysrc` is the right way to read a FreeBSD hostname is a question for a
FreeBSD runner, which is what found it.

### 1.5 And four more, the first time anything compiled for tier 3

SPEC 27.1's tier 3 — OpenBSD, NetBSD, Solaris and illumos, Linux on
riscv64, ppc64le and s390x — promises "compiles and is published".
Nothing had ever compiled for any of them: `TARGETS` in the Makefile
listed the eight tier 1 and tier 2 platforms, so `build-all` enforced
the tiers that were also the tiers somebody ran on, and the one tier
whose entire content is a compilation promise was the one nothing
compiled.

Compiled for the first time on 2026-09-06: **four of the nine targets
failed**, all four in `internal/bridge`'s resource limits, and both
failures were real platform differences rather than typos — OpenBSD has
no `RLIMIT_AS`, and Solaris and illumos have no `RLIMIT_NPROC` at all.
DIVERGENCE 4.10 has the detail.

**This is §1.3 and §1.4's defect a third time, in a third place.** Those
two were fixtures forcing a branch the platform does not take; this is a
build tag claiming platforms are alike when they are not. Same root:
code that decides by platform can only be checked on the platform it
decides for, and nobody was on these. It is also 4.4a exactly — macOS
grouped with the BSDs for the width of `syscall.Rlimit`, tree did not
compile there at all, found when somebody finally built for it.

What changed:

- The four targets build, and so does AIX, which is in no tier and was
  fixed because leaving one platform uncompilable is how this arose.
- `limitsAvailable` now reads the same declarations `Confine` applies,
  so `sys.list_extensions` cannot report a limit as enforced that is
  skipped, or the reverse. Before, it said all four limits were enforced
  on every unix, which was a sentence rather than a consequence.
- `TARGETS` carries every platform -- sixteen since darwin/amd64 left
  (DIVERGENCE 5.193), seventeen when this was written -- so `build-all`
  compiles and vets each and `cross` publishes it, which is what tier 3
  says. 98s for the seventeen.
- `internal/buildpolicy` reads SPEC 27.1's tier table and the Makefile's
  target list and fails if they disagree in **either** direction. Each
  tier's platform cell is matched in full, so any edit to that table
  fails and lands in front of somebody who has to decide what it means
  for the build. That is the part that lasts: a row quietly growing a
  platform nothing compiles for is how this happened.

The limit, again: compiling is what tier 3 promises and compiling is
what is checked. Nothing has *run* on any of these seven platforms, and
the `RLIMIT_DATA` mapping on OpenBSD is read from that platform's
documented behaviour rather than watched taking effect.

### 1.6 And the one CI had been reporting for a week

`TestAQueuedJobWaitsForTheNodeToReturn` had been failing about one run
in twenty and was written off as a flake worth watching. It was not a
flake. It is a **lost update on the job record**, and the failure it
reports is real: a queued job could be delivered to the same node
twice.

The hub's job record is read, changed and written back by several
goroutines and the write replaces the whole file. The goroutine that
gives a reconnecting node its missed jobs clears that node from the
spool; the goroutine that records the node's return marks the job
complete. Both read, both write, and the later write puts back
everything the earlier one changed — including the spool entry. A spool
entry that comes back means the node is sent the job again on its next
connection, which for the `cmd.run` a queued job usually is, is a second
run of an instruction issued once.

`job.Cache.Update` now does read-change-write under a per-job lock and
hands the mutator what is on disk. DIVERGENCE 4.11 has the account and
the boundary — which sites were converted and which four `Put` calls are
creates and did not need to be.

**Three things this says about the rest of the document.**

1. It is the **third defect of this shape in a fortnight**. The other
   two are in §1.2's list: the webhook spool naming files by a timestamp
   that is not unique, and the relay spool doing the same and silently
   overwriting. All three are durability mechanisms that are correct
   read one operation at a time and wrong when two arrive together, and
   none of them had a test with two writers in it. That is a gap in how
   this build is tested rather than three unrelated bugs, and §3.4's
   chaos suite is where it belongs.
2. **An intermittent test failure is a finding until it is diagnosed.**
   This one was reported here as "noted but unaddressed" for a week
   while modules were built on top of it. The cost of that reading was
   nothing this time and could have been a duplicated `pkg.installed`
   on the estate.
3. It is §1's argument again, in the form the argument was always
   about: **only CI found it.** No local run has ever failed this test,
   before or since — the window needs a slower machine than the ones
   here, and every one of the four runners is slower than these.

---

## 2. Phase 5's real remainder: the module inventory

This is the largest block of work left, and it is the one that decides
whether the estate can migrate. The registries answer:

```
halostat-node call sys.list_modules        # 98
halostat-node call sys.list_state_modules  # 55
```

against SPEC 15.2's 56 core execution modules, 15.5's 46 core state
modules, and 15.3's 65 platform modules.

Re-measured on 2026-10-02 on darwin/arm64, with `halostat-node call --local`;
the ledger's totals, which `TestLedgerTotalsMatchTheBuild` holds to the build,
say the same. On 2026-09-15, on Linux, they had been 88 and 47, and before
that 50 and 32 with a state denominator of 47, all three wrong. The platform rows differ
per target, so a Windows build registers a different total; the core rows
do not. `internal/specaudit` holds the ledger's tables to the registry in
both directions, so §2.2's lists are the ones to trust when this prose
and those tables disagree.

### 2.1 Closed: the five states whose execution side was half there

The previous two revisions of this section were each rewritten, so what
it concluded is worth keeping in one paragraph even though the work is
done.

Each of `timezone`, `environ`, `mount` and `zpool` registered only the
*reading* half of its execution module — `mount.active`, `environ.get`,
`timezone.get_zone`, `zpool.list` — so each was a state *and* the
mutating execution functions under it: two pieces rather than one. All
four are built, along with the `beacon` state, which really was just the
wrapper, and the `schedule` states, whose existing `absent` did not write
the running set back, so a job a state removed came back on the next
restart.

`zpool` is the one that cost something other than code, and §2.1a is why.

### 2.1a What `zpool` cost, and what it bought

ZFS is a kernel module and there is no userspace stand-in, so none of it
could be verified where the rest of this project is: a container shares
the host's kernel, and neither Docker Desktop's WSL2 kernel nor a macOS
VM kernel has `zfs.ko`. The module was therefore run against a real pool
inside a virtual machine with its own kernel, booted under KVM, and that
is now `make zfscheck` rather than an afternoon somebody has to repeat.

It was worth it on the first run. Two defects, both in reading `zpool
list`, and neither reachable from a fixture written from memory:

- Scripted mode indents **every** row under the pool by exactly one tab,
  whatever its depth. A reader that took the indentation for depth found
  every pool empty, and the state then warned that a pool it had just
  created was "nothing".
- The `logs`, `cache` and `spare` section headers are printed
  **unindented and space-padded**, ignoring `-H` in the middle of an
  otherwise tab-separated listing. A reader that took every unindented
  row for the pool's own row filed a pool's log device as an extra leg
  of the mirror above it.

The general lesson is the one §1 draws from Windows and §3.5 draws about
CI: a fixture written from memory tests the memory. The specific lesson
is that a kernel-backed subsystem needs a kernel, and that renting one
for ninety seconds is cheap.

### 2.2 Core modules missing entirely

Counted out of the ledger's own tables, which a test holds to the
registries in both directions.

**Execution, 3 of SPEC 15.2**: `blockdev`,
`nfs`, and `state` -- which is struck
rather than missing, for the reason below. `reboot` and `system` have
shipped since this row was written (DIVERGENCE 5.73), `shadow` and
`locale` since (5.180, 5.181), `selinux` after them (5.183), and
`logrotate` after that (5.186), and `kernelpkg` after that (5.187).

Re-measured against the registry on 2026-09-12. This row said 17. Seven
shipped together as the block this fleet's own FreeBSD host can
*demonstrate* rather than merely build -- `acl`, `at`, `data`, `sudo`,
`swap`, `tls` and `tmpfs`, each driven against its real tool as root and
each assertion confirmed by breaking the code (DIVERGENCE 5.72).

**And `state` was never missing**, which is the last of them. `state.apply` and
its seven neighbours are intercepted in `cmd/halostat-node` before the
execution registry is consulted and routed to the compiler, so they are
already reachable three ways. Registering a module for them would be a
second, thinner copy of the pipeline the node actually runs. The row is
struck rather than filled. `ps` shipped earlier (DIVERGENCE 5.61).

**State, 2 of SPEC 15.5**: `pro` and
`win_wua`. `kernelpkg`'s three states shipped with its execution
module (5.187); `latest_active` schedules its reboot through
`reboot.schedule` and never reboots at once, and has no conformance case
because its change is a reboot. `logrotate.set` shipped with its execution module (5.186),
on Debian 13 and on FreeBSD with the sysutils/logrotate port.
`at`, `reboot`, `locale` and `selinux` have
shipped since this row was written (`locale`, 5.181; `selinux`, 5.183),
and `acl` and `sudo` after them (5.184): `acl`'s four states with Salt's
arguments over both ACL families, which meant teaching the execution
module POSIX.1e first, and `sudo.present`/`sudo.absent`, a visudo-checked
drop-in each, since Salt has no state of that name to follow.

Re-measured against the registry on 2026-09-12: this row had said 14 and
still listed `iptables`, `lvm`, `mac_defaults` and `nftables`, all four
of which ship. §7.12 recorded them as done and this row was not updated
with it, which is the drift the header of this file warns about -- the
platform table of §2.3 is held to the registry by `internal/specaudit`
and these two counts are not.

`hostname`, `ssh_known_hosts` and `apparmor` have since shipped, which
is what moved both counts. `apparmor` moved three at once: SPEC names it
in 15.2, in 15.5 and in 15.3's Debian row, so it is the only remaining
item on this list that closes a platform gap as a side effect of closing
a core one.

Ranked by what the fleet's own tree reaches for. Not by "what a
migration is blocked on", which is how this list was ordered until
2026-09-06: the fleet is entirely on halostat and there is no migration
to block. §7 has the consequences.

1. ~~**`hostname`**, exec and state~~ — **done.** Four execution
   functions and the state, managing the running name and the persistent
   one together, because a node where those disagree renames itself at
   the next boot. Unix only and declared so: a Windows rename waits for a
   reboot, so a state that set one would report a change on every run
   until somebody rebooted — the shape §6's `win_registry` question is
   already about, and not worth shipping twice before it is answered.
2. ~~**`ssh_known_hosts`** state~~ — **done**, with `ssh.known_hosts`
   beside it, the way `ssh_auth` pairs with `ssh.auth_keys`. One
   deliberate break from Salt, recorded in the ledger: trust on first use
   is refused rather than performed. A key is declared outright or
   scanned and checked against a declared fingerprint; Salt scans and
   accepts, which pins whatever answered the day the tree first ran.
3. **`system`**, `reboot`, ~~`ps`~~, `status` depth. What an operator
   reaches for during an incident. **`ps` ships**: seven functions over
   the system's own `ps`, FreeBSD's libxo JSON where there is one, and
   both halves demonstrated on a real process table -- the mutating one
   against processes the test starts and marks, so it needs no root and
   touches nothing else on the machine. It also unblocked two of SPEC
   16.2's beacons, `proc` and `ps`, which were pending "a later phase,
   with a portable reader for it" -- **and both now ship**, leaving
   fifteen of that inventory. DIVERGENCE 5.61 and 5.62.
4. ~~**`selinux`**~~, `iptables`, `nftables`, ~~`sudo`~~, ~~`acl`~~ (states, 5.184). Platform-shaped
   and mostly Linux; see 2.3. `apparmor` is struck: it ships, with seven
   execution functions and the `apparmor.mode` state, and it closed
   15.2, 15.5 and 15.3's Debian row together. **`selinux` is struck
   too**: seventeen execution functions, seven states and file's
   context pair, built against Rocky 9.8 and AlmaLinux 8.10 (DIVERGENCE
   5.183). It shares nothing with `apparmor`, and having built both,
   that was right: the one question they have in common -- what does a
   state do about the running mode -- has different answers, because an
   AppArmor mode is a profile's and SELinux's is the kernel's, and the
   latter is decided again at every boot by a file this module will not
   write. `firewall` is struck: it
   ships as a virtual module with a ufw provider, which closed 15.2's
   execution module, 15.5's state and 15.3's `ufw` together. Its
   provider interface is shaped by the one provider it has, and
   `iptables` and `nftables` are the two most likely to reshape it —
   they replace a whole ruleset at once rather than adding rules one at
   a time, which is a different thing from what the interface currently
   asks a provider to do.
7. The rest — `at`, `blockdev`, `data`, ~~`kernelpkg`~~, ~~`locale`~~,
   ~~`logrotate`~~, `nfs`, `swap`, `tls`, `tmpfs`, `lvm` — each small, none
   blocking. `locale` ships (5.181), and `internal/migrate`'s gap test,
   which needs a state that does not exist, moved from `locale.system`
   to `logrotate.set`; `logrotate` ships (5.186), and the test moved
   again, to `win_wua.uptodate`. `kernelpkg` ships (5.187), on Debian 13
   through apt and on EL through dnf, and the test's other name moved
   from `kernelpkg.latest_installed` to `win_wua.installed`.

`state` is deliberately last. ~~`shadow`~~ was last beside it, on the
grounds that it overlaps `user.present`'s ageing arguments and building it
first would mean building it twice. **It ships** (DIVERGENCE 5.180), and
was not built twice: `shadow.info` and `user.present` read /etc/shadow
through one parser, and `shadow.set_password` and `user.present`'s
`password:` write through one chpasswd path. `state` as an execution module is `state.apply` callable from a
reaction, which the reactor already reaches another way.

### 2.6 `kmod`: closed

**Built on 2026-09-15** (DIVERGENCE 5.96), the same day it was agreed.
SPEC 15.2 and 15.5 do not list `kmod`, and §6 carried that as an open
question; the question is settled, because not naming a module is no
reason to leave a fleet's kernel-module controls uncompilable.

Seven execution functions and both states ship. What follows is the scope
as it was agreed, and it is what was built.

What the estate actually writes, in
`base/security/network/init.sls`, is one state implementing CIS Ubuntu
benchmark 3.5.1--3.5.4:

```yaml
base security network unload-protocols:
  kmod.absent:
    - name: modules_to_unload     # a placeholder; `mods` is the real list
    - persist: True
    - mods: [dccp, dccp_diag, sctp, tipc, rds, ...]
```

Three things that shape the work:

- **`mods` is the argument, and `name` is a placeholder.** The tree says
  so in its own comment. A single-module form has to keep working, since
  that is what Salt's own documentation shows, so `name` is the module
  when `mods` is absent and ignored when it is not.
- **`persist` writes `/etc/modules`**, which is what makes the control
  survive a reboot. Unloading without persisting passes a scan today and
  fails it after the next restart, so the two halves are one feature.
- **Linux only.** FreeBSD's `kldunload` is a different model with
  different names, and the fleet is four FreeBSD hosts to one Ubuntu --
  so this is Linux-first on purpose, declared and refused elsewhere
  rather than silently absent.

`kmod.present` and the execution side (`available`, `check_available`,
`load`, `remove`, `lsmod`, `mod_list`) come with it: a state that can
only remove is half a module, and `absent` needs the list of loaded
modules anyway.

### 2.3 Platform modules: 48 of 65

Every one is registered as refused-with-a-reason, so a tree naming one
gets "this build does not ship it yet" rather than "unknown module". That
is the difference between a gap and a typo, and it is already done.
Forty-eight ship, measured 2026-10-02 (`TestPendingPlatformModulesMatchTheSpec`
logs 17 pending): thirty-five modules and **thirteen aliases**, row by row
in the table below. **SPEC 15.3's FreeBSD row ships entirely**, and was the
first row to; Common Linux and SUSE have since.

**The aliases answered the open question this section used to end with.**
SPEC names both halves and both are true: 15.2's `pkg`, `service` and
`sysctl` pick a provider for the node, and 15.3 names `aptpkg`,
`freebsdpkg`, `systemd_service` and the rest as modules of their own.
The providers here had been carrying 15.3's names all along, so what was
missing was the name being callable. It is a module name rather than a
second set of functions, which is what keeps the counts honest, and it
refuses on a node whose provider does not match — naming the provider
that node *does* have, because `aptpkg.install` on a RHEL node is
neither a typo nor an unbuilt module but the wrong module for the
machine.

Only the names whose provider exists are aliased. `zypperpkg` and
`dnfpkg` stayed pending on the grounds that SUSE had no provider and the
dnf one covered repositories but not packages, so aliasing either would
turn "not built" into "built, and fails when you call it". The second
reason was never true and `dnfpkg` is an alias (DIVERGENCE §2.3); the
first stopped being true when a zypper provider was written on a real
openSUSE Leap 16.0, and `zypperpkg` is an alias too (DIVERGENCE 5.176).

`dpkg` is the other Debian arrival, and the one that pays off soonest,
because it is the half the virtual `pkg` module is deliberately not:
`pkg.list_pkgs` filters to what is installed, so a package left
half-configured by an interrupted upgrade is invisible there — and apt
refuses to do anything else until it is resolved, which makes it exactly
what an operator is looking for.

| Family | Missing | Why it ranks where it does |
|---|---|---|
| Debian and Ubuntu | 2 | **One host of five.** `dpkg`, `debconf`, `netplan`, `apparmor`, `snap` and `pro` ship (`pro`, DIVERGENCE 5.168 and 5.171); `aptpkg` and `ufw` are aliases. `debbuild` remains. `apt_key` is the second, declined rather than pending, and counted because the registry refuses it: apt-key was removed in Debian 12 and Ubuntu 24.04, and `pkgrepo` writes the keyrings that replaced it. |
| Common Linux | 0 | `systemd_service` is an alias. **`pam`, `quota`, `openssl_cert`, `lvm`, `iptables`, `nftables`, `journald`, `mdadm`, `modprobe` and `udev` ship** (DIVERGENCE 5.47-5.54), and **`authselect`** (5.173) -- the row is complete. `iptables`/`nftables` are deliberately **not** `firewall` providers. `journald` reads through `journalctl -o json` and does rotate/flush/sync over journald's own varlink socket via a new `internal/varlink`. `mdadm`/`modprobe`/`udev` are exec-only (no state -- SPEC 15.5 names none for any of them). `authselect` was deliberately left pending until a RHEL-family host existed to write it against; the lab's Rocky 9 and Alma 8 were that host. |
| Windows | 13 | Four ship, `win_pkg` is an alias. No user or group provider. |
| macOS | 1 | `mac_brew_pkg` and `mac_service` are aliases; `mac_defaults`, `mac_power`, `mac_user`, `mac_group`, `mac_shadow`, `mac_softwareupdate` and `mac_keychain` are modules (DIVERGENCE 5.41-5.46). **All seven are `hardware`** (5.114-5.118, 5.121), and `fleet.yml`'s `macos` leg drives them as root on every change to them, so the evidence stops being a run that happened once. `mac_assistive` was the eighth and is out of the build — SIP keeps its writes unreachable without a grant re-given on every rebuild (5.119). |
| RHEL | 1 | `yumpkg` and `dnfpkg` are aliases. **`rpm` and `chattr` ship** (DIVERGENCE 5.172), written against the real tools on Rocky Linux 9.8 and AlmaLinux 8.10 in the lab; **`dnf_module` ships** (DIVERGENCE 5.174), built and driven on the same two rows; and **`firewalld` ships** (DIVERGENCE 5.175), driven against a throwaway zone on both (firewalld 1.3.4 and 0.9.11), and deliberately **not** a `firewall` provider, for the same reason `iptables` is not plus one of its own -- a provider would act on the default zone, which is the one zone the lab could not safely change. `subscription_manager` remains: Rocky and Alma have no RHEL subscription to drive it against. |
| FreeBSD | 0 | **Four hosts of five, and the first row to ship entirely.** `freebsdpkg`, `freebsd_service`, `freebsd_sysctl` and `pf` are aliases; `pf` was the `firewall` module's second provider and the first to reshape that interface, refusing a default policy because pf has none (DIVERGENCE 5.31). `jail` reads `jls --libxo=json` and has its envelope checked against a real `jls` on CI's FreeBSD runner (5.32); its field names are no longer assumed either, and auditing them against the list `jls -h` publishes found one the module had invented (5.66). The FreeBSD half of the **Common Linux** row's `quota` was audited at the same time and had two defects, both from being read rather than run (5.65). |
| SUSE | 0 | **`zypperpkg` ships** as an alias of `pkg`'s new zypper provider (DIVERGENCE 5.176), written and driven as root on openSUSE Leap 16.0 in the lab: all four `pkg` states through the conformance harness, hold, a real upgrade and a pinned downgrade, and an install past an unreachable repository. The row is complete. Not covered: `pkg.upgrade` and SLES. |

Note the overlap with 2.2: `iptables`, `nftables` and `lvm` are named in
both 15.3 and 15.5, so building the module and building its state are one
piece of work.

### 2.4 Function-level shortfalls inside modules that ship

`file` has **48** of the ~50 SPEC 15.2 enumerates. ~~What is still
absent is `patch`, `sed`, `list_backups`, `restore_backup`, `seek_read`,
`seek_write`~~ — **all six ship** (DIVERGENCE 5.63). One thing is
still absent:

- ~~**The SELinux context pair**, `get_selinux_context` and
  `set_selinux_context`.~~ **Both ship**, with the `selinux` module of
  §2.2, built where it said they belonged: on two RHEL-family lab hosts
  with SELinux enforcing (DIVERGENCE 5.183).
- **`file.accumulated`**, which SPEC 15.5 promises by name because
  trees use it and which nothing implements. It is a *state*, not an
  execution function: a declaration that other states append to and
  that a `file.managed` then renders, so it needs the compiler to hold
  accumulated data across chunks rather than a new file operation.

`pkg` has 23 of 26 — `info_installed`, `file_dict`, `download`,
`list_downloaded` and `autoremove` landed in the apt provider (DIVERGENCE
5.40), leaving only `mod_repo`/`del_repo`, which `pkgrepo` already
covers. `service` has 16 of 18, `cmd` 12 of 13.

### 2.5 The rest of phase 5

- The agentless **reverse tunnel** (21.1). Trees go inline and anything
  over 4 MiB is refused by name.
- The `scan`, `cloud` and `terraform` **rosters** (21.2), each refused by
  name.
- **`minionfs`/`nodefs`** (13.2), a warning rather than a refusal:
  `cmd/halostat-hub/serve.go` logs "this build serves the roots, git, and
  s3 backends" and carries on.
- **No reference bridge ships.** SPEC 20.3 promises in-tree `postgres`
  and `sqs` as worked examples. The protocol, the sandbox, the adapter
  and the name lookup are all built, so all 16 bridged returners are
  reachable and unpopulated.

---

## 3. Phase 6: one item of it exists

Grouped by what each unblocks.

### 3.1 Two of the thirteen are measured (SPEC 30)

~~`grep "func Benchmark"` over the tree returns **zero**.~~ **Done for
the two rows that named a benchmark as their own method**, which is what
this item said was cheap. `internal/perf` carries all thirteen rows with
what measures each, held to SPEC's own table in both directions, and
`make perf` runs the measured two against their targets.

Both are met with room: the highstate compile of 500 states over 50 SLS
files takes **96 ms** against a 2 s target, and the cold pillar compile
of 200 pillar SLS takes **154 ms** against 500 ms. FreeBSD, Xeon E5-2620
v3, Go 1.26.8. DIVERGENCE 5.57.

Two things it does not settle. The pillar row's *cached* number has
nothing to measure, because there is no pillar cache — the same feature
§3.2's two missing metric families wait on. And the other eleven rows
still need the simulated node harness, a soak, or the integration
matrix: 20,000 nodes per hub, 10,000-node dispatch windows, 5,000
events/second, hub memory under 4 GiB, node memory under 40 MiB idle.
Each is tracked with what it waits on, which is a different thing from
being measured.

#### 3.1a The simulated node harness: run at 20,000 on Linux and FreeBSD

`tools/simfleet` is the harness those eleven rows wait on. It was first
run at **200 nodes on a development workstation**, against a real
`halostat-hub serve` on loopback, and since then at 1,000 to 25,000 on AWS
and on development hosts (below, and DIVERGENCE 5.279). The first run
showed only that the mechanism works: all 200 connected in 522 ms, a
`test.ping` returned from 200 of 200 (p95 225 ms) and a `state.apply`
dispatch reached 200 of 200 (last 43 ms), with no return errors. It is
not a measurement of any SPEC 30 row, and nothing here should be quoted
as one: 200 nodes is two orders of magnitude under the targets, and the
hub and the fleet shared one machine that is not a 16-core hub host.

What was found by running it, and is fixed in the working tree: `setup`
was not re-runnable. Growing a fleet from 200 to 2,000 identities
regenerated a key for `sim-00001`, which the hub correctly refused as
"already known by a different key". `setup` now keeps any identity whose
certificate is already on disk. ~~That fix has not itself been re-run.~~
**It has now been re-run, and broken on purpose** (2026-11-08,
DIVERGENCE 5.279): with the skip removed, a grow from 200 to 300 was
refused. With the skip in place, the grow succeeded and left
`sim-00001`'s certificate unchanged.

**Run at 1,000 and 5,000 on AWS (2026-11-08, DIVERGENCE 5.279).** At
1,000, both dispatch rows were met with room. **At 5,000 the hub did not
survive one `test.ping`.** Its resident memory passed 14 GiB on a
15.7 GiB host, only 1,508 returns were accepted, and the host had to be
rebooted. The likely cause is that every return re-reads every return
already filed for its job (`completeIfDone` → `Missing` → `Returns`).
That was a code reading at the time. **It was then fixed (#689), along with
the keystore's per-name scan (#688), and step 0 was re-run at 5,000 on
the same hosts:** 5,000 of 5,000 ping returns with p95 1.87 s, the apply
reaching every node in 842 ms, and hub memory peaking at 1.61 GB
(DIVERGENCE 5.279). Both rows are met at 5,000. Neither has been run at
its own size. `docs/simfleet-aws-plan.md` has the next steps.

**Step 1, on a dedicated 16-core hub (2026-11-09, DIVERGENCE 5.279).**
Raised with `contrib/tofu/aws-simfleet`, built from `0026d9fa`: at 5,000
nodes, ping p95 1.88 s and every node had the apply within 300 ms, with
no return errors, and no node disconnected in a 10-minute hold. The hub
peaked at 1.50 GB while 10,000 idle return connections were still open,
then held 5,000 streams in about 900 MB. That is about 180 KB a stream,
or roughly 3.6 GB at 20,000 by arithmetic, which is close enough to the
4 GiB row that only step 3 can say.

**Steps 2 and 3 (2026-11-11, DIVERGENCE 5.279).** Built from `23e12c1a`,
on the same hub size with four drivers. At 10,000 both rows are met: ping
p95 3.86 s, and every node had the apply within 769 ms. At 20,000 the
hub held every stream for 30 minutes without a disconnect, at 3.13 GiB,
but peaked at 4.36 GiB in a batch, and **died of Go's 10,000-thread
limit** twice: on a ping to all 20,000, and on a clean restart with
20,000 reconnecting at once. ~~The 20,000 rows wait on that fix.~~

**Step 3 again, with the fix (2026-11-11, DIVERGENCE 5.279).** Built from
`f321afee`, which bounds the hub's concurrent disk writes (5.657) and
stops metering a token bootstrap (5.658). At 20,000 both rows are met:
ping p95 7.85 s, every node had the apply within 783 ms, and ten more
pings 120 s apart did the same with no descriptor growth. The hub never
went past 88 threads, survived a clean restart with 20,000 back in 27 s,
and issued 2,000 of 2,000 token enrolments at 64 at once. Hub memory
was over the row: 2.87 GiB idle, but 4.26-4.51 GiB during every
20,000-node job, while each node's kept returns connection is open
alongside its stream. **Since 5.661 it is under it**: each node's
outbound queue holds pointers, and a hub peaked at 3.71 GiB on Linux
and 3.72 GiB on FreeBSD with ZFS and 3.80 GiB with UFS. Issue 718 tracks what
is left.

**Step 3F, a FreeBSD hub (2026-11-11 to 2026-11-13, DIVERGENCE 5.279).**
FreeBSD 15.1 arm64 on the same 16-core instance type, at 20,000. 20,000
connected and dispatch was met on UFS and on ZFS. `test.ping` was not:
p95 1 m 55 s on UFS and 14-17 s on ZFS. A profile showed every return
queued on its job's one `returns/` directory lock, which FreeBSD takes
even for a lookup. Two fixes followed, each measured on a ZFS hub:
5.659 (p95 10.5 s to 9.5 s) and 5.660, which spreads a job's returns
over 256 directories (p95 10.0 s to 2.3 s). A FreeBSD hub should keep
`state/` on ZFS: re-run after the fixes, UFS still took p95 about 37 s
(5.660.1). Memory was over the row on FreeBSD too (4.74-4.89 GiB), and
is under it since 5.661 (3.72 GiB on ZFS, 3.80 GiB on UFS). A development host's `i8254`
timecounter made every clock read a system call and invalidated the
first, jailed attempt.

**The reactor (2026-11-16, DIVERGENCE 5.668.1).** On a 16-core Linux hub,
a reaction that dispatches nothing met the 5,000 events a second row:
300,000 of 300,000, at most 4 queued. A reaction that dispatches a job
reached about 280 a second once 5.669 and 5.670 removed two whole-fleet
reads from every dispatch, and is bounded there by each job record's
durable write, which is a design choice.

**The first job, and the 25,000 cap (2026-11-27, DIVERGENCE 5.279).** On
FreeBSD development hosts, with the driver on a second host: the first
job to 20,000 nodes after a hub start met the ping row at p95 8.5-8.8 s,
and its cost was TLS handshakes, one per node for its returns connection.
The 25,000 cap held, refusing the 1,000 nodes past it, but the first job
to the 25,000 took p95 11.3 s, over the row, and the hub peaked at
3.90 GiB.

**Profiled at 20,000 (2026-11-30, DIVERGENCE 5.279).** The first run
through the hub's own `debug_socket` (5.765), on AWS with Ubuntu and
FreeBSD hubs. The return path, not the CPU, was the limit: a per-job
shard lock (5.766) and 64 write slots (5.767), then the volume's IOPS
on ext4. With both fixed, and with a node's returns on its stream's own
connection (5.768), a Linux hub on a 16,000-IOPS volume answered a warm
`test.ping` to 20,000 at p95 1.75 s and a first one at 2.2 s, using
13 s of CPU for the first instead of 34 s, and held 2,084 to 2,442 MiB
instead of about 3,400. On a default 3,000-IOPS volume a warm ping was
still 6.26 s. A FreeBSD hub on ZFS took 1.50 s warm with none of the three.

**The 25,000 cap and UFS, on AWS (2026-12-01, DIVERGENCE 5.279).** With
5.766 to 5.768, a 16-core Linux hub at the 25,000 cap answered the first
job at p95 2.71-2.81 s (11.3 s before, on a development host) and warm
ones at 2.11-2.23 s, refused node 25,001, and had all 25,000 back 2.7 s
after a restart. A FreeBSD hub on UFS still missed the ping row: p95
33.5-40.3 s warm and over 1 m 39 s for the first job, which waited 65-81 s
for an ID while the hub was still admitting streams. Its time goes to
`open` and `rename` in the job's and the node cache's directories, not to
`fsync`, so 5.766 and 5.767 did not reach it. Issue 718 has the rest, in
order.

The list below is what the 200-node run left unverified, kept as written.
What the AWS run answered is in 5.279.

What was not verified:

- Anything above 200 nodes. Connection ramp, hub resident memory, file
  descriptor and ephemeral-port limits are all untested.
- Hub memory. The 200-node run was given the wrong hub PID, so no
  resident-memory line was printed. `-hub-pid` must be the `halostat-hub`
  process, not a `pgrep -f` match, which also matches the shell that ran it.
- The jid attribution in `measure`. Any job arriving during the window is
  timed as the measured one, because a node can answer before `Submit`
  returns the jid. That is sound only while one job is in flight.
- The default of a new TLS connection per return (as `halostat-node` does)
  against `-reuse-client`; the cost difference has not been measured.
  (Since 5.641 neither does that by default: the node and simfleet keep
  one returns connection per node, and `-client-per-return` is the old
  behaviour.)
- FreeBSD, which is tier 1 and about 80% of production. The `ps`-based
  RSS reading is written to answer on both, but has only run on Linux.

Next steps, for a host that is suitable (the SPEC row says "one 16-core
hub", so the hub host should be that, with the fleet on a separate
machine; `-hub` and `-root` exist so that a copy of the `setup` directory
can drive it from elsewhere):

1. Raise the file descriptor limit on both hosts and check the ephemeral
   port range on the fleet host; 20,000 streams plus returns will meet
   both.
2. `simfleet setup -root DIR -n 20000` on one host (identity issue is
   2.4 s per 200 on a workstation; expect minutes), copy `DIR` to the
   fleet host, start the hub with `--names` covering the address the
   fleet will dial, and pass the real `halostat-hub` PID as `-hub-pid` when
   the hub is on the same machine as the harness. When it is not, read
   hub RSS on the hub host by hand and say so.
3. Step the fleet up (2,000, 5,000, 10,000, 20,000) rather than going
   straight to the target, and keep every step's output; a long run's
   output must survive it, so do not pipe it through `tail`.
4. Run `-ping` and `-apply` at each step, then `-ping -reuse-client` once
   at the top, to put a number on the per-return connection cost.
5. Record each result as the SPEC 30 row's own measurement with the
   machine, core count, versions and what the run did not cover, in the
   same change that records it, and regenerate whatever the generated
   docs and `internal/perf` need. Rows the harness cannot reach (5,000
   events/second, node idle memory) stay recorded as unmeasured.
6. The harness itself is landed: `make simfleet` builds `bin/simfleet`,
   and DIVERGENCE 5.279 records what it is, the one 200-node run and what
   that run did not cover. What remains is to put the real results in the
   same entry, as a subsection, when there are any.

### 3.2 The observability trio (SPEC 26): metrics are nearly done

This section has moved further than any other since the last revision.

- **31 of SPEC 26.2's 32 metric families are registered**, held in both
  directions by `TestLedgerMetricGapMatchesTheBuild`. The one that is
  not is `halostat_pillar_cache_hits_total`, which waits on a pillar cache
  that does not exist; `halostat_pillar_ext_failures_total` is registered
  now that external pillar exists (DIVERGENCE 5.23, 5.78). **It waits on
  a feature, not on a counter**, so no metrics work remains that is only
  metrics work.
- **The node serves its own metrics.** `metrics_listen` opens
  `/v1/metrics` and nothing else, off unless the address is set, TLS
  only. Eighteen families come from the node, including the three
  extension counters and the beacon queue's drop paths. It is DIVERGENCE
  1.11 — a listener on a machine SPEC 6.1 says has none — and it is the
  right trade, but it is a divergence and should stay named as one.
  **It needs a hub.** The listener is started only by `halostat-node
  connect`, which will not run until the node is enrolled, so a masterless
  node (`state apply --local` from cron) has no endpoint at all and
  `metrics_listen` there does nothing; the serving certificate is one the
  operator supplies, since there is no plaintext mode. Three ways to serve
  a hub-free node are open and none is decided: let the agent run
  unenrolled, have the node make its own certificate (which loosens "you
  supply it"), or write the exposition for a textfile collector (a
  one-shot's counters start at zero, so it says little).
- ~~**One trap survives and is worth repeating.**~~ **Closed with
  external pillar.** `halostat_pillar_failures_total` is still a
  *different* metric from the spec's `halostat_pillar_ext_failures_total{source}`,
  but both are registered now (`internal/hub/metrics.go`), so an alert
  written from SPEC 26.2's table against the latter matches something.
  It used to match nothing, silently, which is what it would also have
  done if the estate were healthy.
- ~~**Tracing (26.3) and `doctor` (26.4) still do not exist.**~~
  **`doctor` ships**, with all eleven of SPEC 26.4's checks, a remediation
  line on every finding that a guard makes mandatory, and the check set
  held to the specification's own sentence in both directions. It
  carries SPEC 27.4's FIPS mismatch warning, which had nowhere to live
  before. DIVERGENCE 5.30, including why a platform with no kernel FIPS
  mode is a skip rather than a warning — the fleet is four FreeBSD hosts
  to one Linux, and a check that warns on four nodes in five is one
  nobody reads. **Tracing (26.3) ships too**, machinery and wiring: a
  span per job, per state and per file transfer, `tracing` off the inert
  table, and a trace that survives the hop from hub to node and back
  across a file transfer. **SPEC section 26 is complete.** DIVERGENCE
  5.34, including the two defects the wiring found and the one thing it
  does not establish — no collector has read a span this build made.
- **Alerts and a dashboard ship, and they have been run.**
  `docs/metrics.md` holds 27 alert rules, accepted by `promtool` 2.55.1
  and held to the build by `TestEveryDocumentedMetricExists`; the example
  Grafana dashboard queries only registered families
  (`TestDashboardQueriesNameRegisteredMetrics`) and
  has a panel for every registered family, held by
  `TestEveryRegisteredFamilyIsOnTheDashboard` (DIVERGENCE 5.240), which
  found one the first sweep had missed. The rules were
  loaded into the Prometheus on the LAN that scrapes the production hub,
  API and beastie's node, and all 27 are healthy and inactive. Three have
  been run on `promtool test rules`, and that found two defects: an
  `increase()` alert misses the first event of a labelled counter (the
  hub now declares those series at 0, DIVERGENCE 5.235), and the
  evidence-stopped rule joined two series with no labels in common, so it
  could not fire (5.236, redesigned in 5.238).
  **Not done:** no rule has been seen to fire on live data; that
  Prometheus has **no Alertmanager**, so a firing rule notifies nobody;
  beastie's node metrics certificate expires on 2027-01-05 and nothing
  renews it; and `HalostatNodeEvidenceStopped` reads two counters that start
  at 0 now (DIVERGENCE 5.239), but only a node built from that change has
  them, and no node on the LAN is yet.

### 3.3 The security model's unbuilt half (SPEC 25)

Amended 2026-10-02: node-side evidence and detached job signing were
built after this section was written (DIVERGENCE 5.127, 5.128). The
other bullets stand as they were last verified.

- ~~**The render sandbox (25.4) does not exist.**~~ **Built**, in
  `internal/rendersandbox`, behind `render_sandbox: true` and off by
  default while the path is new. YAML parsing and template rendering
  happen in a child; module dispatch, template loading and gpg
  decryption stay in the parent, which is SPEC's own division. The
  pipeline is split at its serializer so that decrypted pillar never
  enters the unprivileged process. It costs 2.3 times the compile — 217
  ms against 96 ms on the SPEC 30 tree — and is still an order of
  magnitude inside that target. DIVERGENCE 5.58.

  Two parts of the same bullet remain. **The Linux seccomp allowlist and
  capability drop on the privileged *parent* are not built**, and they
  are a separate mechanism from the child. And **the unprivileged
  account is written and unexercised**: this project's hosts render as
  the developer's own account, so `Credential` and the network namespace
  both need a node running as root to be demonstrated. Do not mistake
  the bridge sandbox for either: `internal/bridge` confines
  *extensions*, and it is built.
- ~~**Node-side evidence (25.7) does not exist.**~~ **Built** (DIVERGENCE
  5.127): `internal/nodeevidence` keeps the hash-chained record and
  `halostat-node verify-evidence` checks it. It is the control that gives an
  investigator a record a compromised hub cannot rewrite. Its head hash
  has been anchored off the node since 5.229: the hub records each
  reported head and signs a receipt the node files in its own chain, so a
  node that rewrites what it had reported contradicts the hub's file
  (§7 item 9).
- ~~**Detached job signing (25.6) does not exist.**~~ **Built** (DIVERGENCE
  5.128): `internal/jobsign`, `halostat-hub run --sign-key`, and
  `require_job_signature` by function class, with a bridged `signer`
  extension since (5.170). Nothing has signed through a hardware token or
  a KMS. Orchestration steps are signed as a plan made off the hub since
  5.710 (issue 765); a plan has not been signed through a KMS either.
- **Signed state trees** are named in the 25.1 threat model and in phase
  6's contents. Do not mistake gitfs ref verification for it: that
  verifies a ref tip, not a tree manifest.
- **AES-GCM exists only for the last known good pillar**
  (`internal/pillarstore`, DIVERGENCE 5.577), under a key derived from the
  node's own key. There is still no ECDH or RSA-OAEP, so SPEC 25.3's
  encrypted-pillar stack is not built.

### 3.4 Testing layers that do not exist (SPEC 31)

- ~~**The chaos suite is entirely absent**~~ — **built.** All eight of
  SPEC's scenarios are registered in `internal/chaos` with a defined
  behaviour and a stated limit, and each has a test that names it. A
  ninth is registered that SPEC does not name: the concurrent-writer
  shape all three of the defects in §1.2 and §1.6 had, none of which
  any of SPEC's eight would have caught. Three guards hold the registry
  to SPEC and to the tests, and each was checked by breaking it.
  DIVERGENCE 5.29 has the account; `make chaos` runs the layer with
  `-v`, which is the point of it.

  **It found two things on its first run.** A reader resuming from a
  pruned event-bus offset was silently skipped forward — 380 events,
  measured — which is DIVERGENCE 4.12, **since fixed**. It was never an
  open decision: SPEC 17.2 names the behaviour and names the error
  (`subscriber_lag`), and its whole argument is that Salt loses events
  silently and this must not. Checked against Salt 3007.1 and 3008.2 in
  the differential container rather than recalled:
  `salt/utils/event.py` has no offset, replay or resume at all, and a
  subscriber that cannot keep up is dropped at a ZeroMQ high-water mark
  of 1000 without being told. Silently advancing a stale reader was the
  Salt behaviour by another mechanism. `subscriber_lag` had shipped as a
  *metric* and not as the error, which is how the row read as done.
  And the behaviour first written down for `hub restart mid-job` could
  not be tested as written, because stopping a hub *drains*: `Serve`
  waits for the batch goroutine, so a graceful stop never leaves the
  half-done batch the scenario is about.
- **The Salt differential runs** — `make saltdiff` builds a container
  carrying Salt's onedir bundle, and all three comparisons pass over ten
  trees; the container runs Salt 3008 only (3008.3), and the ledger
  records earlier runs against 3006.25, 3007.1 and 3008.2 (DIVERGENCE
  5.774). What it compares is still narrower
  than SPEC 31 asks: the low state, the pillar, and test-mode
  predictions, not applied results. Applying a tree twice under both
  implementations and comparing `changes` is the next step, and it needs
  the same container.
- **Coverage.** Two of SPEC 31's four correctness-core packages are below
  the 90% bar on the more forgiving statement metric: `internal/template`
  82.0% and `internal/target` 89.2% (`internal/yaml` 96.3%,
  `internal/state` 90.1%). Unchanged to the decimal since the last
  revision. Branch coverage, which SPEC actually requires, is unmeasured
  and will be lower.
- ~~**Upgrade testing**~~ — **built.** All three clauses of SPEC 31's
  Upgrade row have tests, and `internal/specaudit` holds the row to them
  in both directions so a fourth clause cannot sit there uncovered. What
  it establishes is the tolerance and the refusal; no two halostat
  versions have ever actually run against each other, because there has
  never been a second version. DIVERGENCE 4.13.
- **Integration testing** across the tier 1 matrix does not exist. The
  repository has two containers — the saltdiff image and the ZFS virtual
  machine of §2.1a — and each is a correctness harness for one subsystem
  rather than an integration matrix.

### 3.5 Packaging, release and CI (SPEC 4.3, 27.2)

- **No native package in SPEC 27.2 is built**: no `.deb`, `.rpm`,
  `.msi`, `.pkg` or FreeBSD package, no container image for the product
  itself, and no SBOM. The tarballs (`tools/disttar`) and the manual pages
  (`contrib/man`) are built; §3.6 says how. ~~No provenance attestation~~: keyless SLSA
  provenance is signed in `release.yml` since 2026-09-25, for the digests
  its two builders agreed on. `make release` builds bare binaries into `bin/`
  and has never been run. `contrib/` has systemd units, FreeBSD rc.d
  scripts and example configuration, and with the tarballs that is the
  whole packaging story.
- **CI exists**, in `.github/workflows/`. SPEC 4.2 opens by saying the
  dependency policy "has teeth: CI enforces it", and until now nothing
  did. `ci.yml` runs every leg of `make check` on push and on every pull
  request — `fmt-check`, `vet` and `policy` as one fast gate, then
  `build-all` across all sixteen targets of SPEC 27.1, tier 3
  included, the suite and the race detector on Linux, Windows, macOS and
  FreeBSD, `fips-test`, and the Salt differential that
  SPEC 31 calls the primary correctness gate and that had been green by
  not running. The jobs are split by make target so a failure names the
  leg rather than the word "check".
- **Reproducibility is two builders on a tag**, in `release.yml`: the
  same tag built on two runner images, compared by digest. `make repro`
  remains the cheap half and still runs on every change, because a build
  that is not reproducible from two paths on one machine will not be
  reproducible across two.

  **Two builders is still two GitHub Ubuntu images, and that is not yet
  "two machines".** SPEC 4.3 says two builders *on two machines*. On
  2026-09-25 a `linux/amd64` build in the `golang:1.26.6` container on an
  Apple-silicon Mac, from the same commit with the same stamps, was not
  byte-identical to CI's. It was deterministic run to run, and its build
  info and dependency list matched CI's exactly (DIVERGENCE 5.155). The
  leading suspect is that the container ran amd64 under emulation. Two
  stamping defects that also made builds differ were found on the way and
  fixed (5.154, 5.155).

  **Next: test a native Intel (amd64) Linux build that is not a GitHub
  runner.** A lab host from `contrib/tofu`, or this estate's Ubuntu
  machine if it is amd64, building the same commit with `make dist` under
  the pinned toolchain, with its `SHA256SUMS` diffed against the one the
  release workflow keeps. The outcome decides what comes next:
  - **Identical:** the Mac difference was emulation, and the claim holds
    for native builders. Record it, and consider adding that machine as a
    third builder the release workflow compares against.
  - **Different:** the build has a host-dependent input nobody has named.
    Rebuild both sides *without* `-s -w`, so the symbol tables show which
    symbol differs, before changing anything.

  arm64 is a different case. It has been built and run natively, on
  `ref-salt1` (EC2, Ubuntu 22.04, FIPS kernel; item 13, DIVERGENCE 5.83
  and 5.84). What has not been measured is whether a native arm64 build is
  **byte-identical** to the binary CI cross-compiles for `linux/arm64`, and
  `ref-salt1` is the machine to do it on. Same procedure: `make dist` at a
  commit the release workflow has built, diffed against its
  `SHA256SUMS`.

  **This estate's own Ubuntu development host is amd64** (`uname -m`:
  `x86_64`), so the first bullet above is not blocked on finding a lab
  host — it is a `workflow_dispatch` run of `release.yml` away, from
  here:

  ```sh
  # trigger a dispatch run (no tag needed) and note its commit
  gh workflow run release.yml
  gh run list --workflow=release.yml -L1

  # once it finishes, fetch the digests it produced (the build job's
  # own copy of dist/SHA256SUMS, one per builder image)
  gh run download <run-id> -n digests-ubuntu-24.04

  # on this host, at the same commit
  git checkout <commit>
  make dist
  diff dist/SHA256SUMS digests-ubuntu-24.04.txt
  ```
- **What CI does not yet do.** *Updated 2026-09-25:* `release.yml` now
  signs keyless SLSA provenance for what its builders agreed on, and
  keeps the binaries for three days as a workflow artifact. *And
  2026-09-25 again:* on a `v*` tag its `publish` job now creates the
  GitHub release, with the per-platform archives and SHA256SUMS (§3.6
  item 2). *And 2026-10-10:* `v0.1.0` was tagged, and the job published
  it, as a pre-release; an operator then added the detached signatures
  (docs/releasing.md). The rest of this bullet, as written: it does not publish anything: SPEC 27.2's
  artifacts do not exist to publish (§3.5's first bullet is unchanged),
  so `release.yml` proves the build is reproducible and stops there. It
  runs on GitHub-hosted runners, which is a dependency SPEC does not
  discuss.
- Toolchain provenance — fetch by digest from an internal mirror — is not
  implemented.
- **`cross` now publishes tier 3 too**, which is the second half of what
  that tier promises. It is nine more binaries per release and nothing
  has run any of them; see §1.5 for what that does and does not mean.

**CI was the highest-leverage item in this document, and it is done.**
The argument for it was never abstract. `internal/builtin` did not
compile on Linux for two weeks. The suite went red on 2026-09-04 over a
one-line assertion that cannot hold on Windows and stayed red until
somebody looked. The race detector, which had been run on FreeBSD and on
Linux, had never been run *often enough* to catch a race that appears in
one sweep out of three (§1.2). Every correction in §0.1 drifted for the
same reason: the only thing that ran any of these was a person deciding
to.

**It earned its place on the first run**, and on the legs this document
predicted: six jobs green, both Windows jobs red, five failing tests
across four packages, two causes and neither of them a Windows defect.

**Line endings, four of the five.** There was no `.gitattributes`, so
line endings were whatever each checkout's `core.autocrlf` said. Every
machine this project is developed on uses LF; GitHub's Windows runners
default to CRLF. That breaks every test that reads the project's own
files — `buildpolicy` reported that `go.mod` has no `toolchain`
directive, `docsaudit` reported the generated pages as out of date with
code that had not changed, and `specaudit` made two accusations against
DIVERGENCE.md that were not true. A checkout setting nothing pinned, and
sharper than the tests: `contrib/docker/race/run.sh` under CRLF is
`#!/bin/sh\r`, which no kernel will exec, so a Windows clone with stock
settings produced a `make racecheck` that could not start.

**A privileged account, the fifth.** The runner is a local
administrator, and `permtest.DenyRead`'s DENY entry did not deny — so
`TestFileManagedRefusesAnUnreadableFile` failed reporting the code under
test for a condition the environment never created. It is §1.2's root
problem on the other platform, and the fix is the container's rather
than the unix one's: CI runs the Windows suite as a standard account,
which keeps the coverage instead of skipping it, and is the account a
hub runs as anyway.

**And then, once the Windows suite could run at all, a defect in a
durability guarantee.** The webhook returner's spool names each file by
its nanosecond timestamp, on the reasoning that two returns cannot be
spooled in the same nanosecond. They can: `time.Now` is only as fine as
the platform's clock, and on Windows that is about half a millisecond —
the same granularity as §1.1. Three returns shared a timestamp, the sort
fell through to the content digest, and the backlog went upstream as 3,
2, 1, against the oldest-first guarantee the spool exists to provide.

Fixing it turned up a worse one by inspection: the **relay** spool names
files by timestamp and drop count, so two returns inside one tick are
the *same file* and the second silently overwrites the first — in the
one mechanism whose stated purpose is that an outage delays returns
rather than losing them. No test reached it, and none would have on a
machine with a fine clock.

None of the four was reachable from any machine this project is
developed on. That is the argument for CI restated as a measurement,
four hours after the argument stopped being necessary — and the last of
them is silent data loss in a property `docs/DIVERGENCE.md` advertises
as something Salt's syndic does not do.

### 3.6 Building the artifacts: an order, and four decisions

Asked for 2026-09-16. §3.5 says no artifact in SPEC 27.2 is built; this
says in what order they should be, and what has to be decided by a person
first. The first of the four is answered, in the same sitting: the
Makefile stays the producer.

**What is emitted today, precisely.** `make cross` already
cross-compiles all three binaries for all sixteen targets into `dist/`
— forty-eight artifacts, fifty-one before darwin/amd64 left (DIVERGENCE
5.193) — with the release environment and build flags.
`make build-all` is a different thing: it runs `go build ./...` with no
`-o` to prove the targets compile, and discards. `make release` builds
the three binaries for the *host* into `bin/`.

An earlier revision of this paragraph said nothing was emitted, which was
wrong and would have sent the first step off to build a producer that
exists. What is missing is not the binaries; it is a manifest over them,
and a gate that reads it.

**Reproducibility is the constraint that shapes all of it.** SPEC 4.3
requires two builders to agree on every tag, and an archive is much
easier to make unreproducible than a binary: tar and zip embed mtimes,
entry order, uid, gid and mode; `.deb` and `.rpm` embed build timestamps
of their own. Every step below has to pin those the way `SOURCE_DATE_EPOCH`
already pins the binaries, and the existing "two builders agree" job is
the natural gate to extend — it should compare *artifact* digests, not
only binary ones. Getting that wrong is discovered late and is tedious
to unpick, which is the argument for doing the machinery before the
variety.

**The order.** By what this estate actually uses, and by what each step
unblocks rather than by how hard it is.

1. ~~**Emit and checksum the binaries.**~~ **Done 2026-09-16.**
   `make cross` already emitted them; `make dist` adds
   `dist/SHA256SUMS` over the fifty-one, sorted under `LC_ALL=C` and in
   `sha256sum -c` format on both FreeBSD and Linux. `release.yml` now
   builds with `make dist` and compares *that* between its two builders,
   where it previously compared the three host binaries in `bin/` — three
   of fifty-one, all one platform, so a cross-compile that was not
   reproducible for windows/arm64 could not have been caught by the job
   whose purpose is catching it. The manifest is also what every later
   artifact kind attaches to: a tarball, a package or an image is
   reproducible against a line in it, and SPEC 27.2's SBOM and signature
   are per artifact, which is per line.
2. ~~**Tarballs.**~~ **Done 2026-09-25, with the release publish job.**
   `tools/disttar`, standard library only, assembles one archive per
   platform in `make dist`, before SHA256SUMS, with every time, owner,
   mode and order pinned; the two-builder compare now holds 68 lines
   (51 binaries, 17 archives). `release.yml`'s `publish` job uploads the
   archives and SHA256SUMS on a `v*` tag, after the gate, the compare and
   the attestation, having checked the files against the compared
   manifest; `v0.*` and suffixed tags are pre-releases. A manual run does
   everything but publish. SPEC 27.2 describes them as "static binaries plus
   example configuration and the manual pages, for air-gapped and
   container use", and every one of those inputs already exists in
   `contrib/`. This is the artifact this fleet would actually use, since
   §0 records that it installs from source, and it is the cheapest place
   to get the reproducible-archive discipline right before anything more
   elaborate depends on it.
3. **SBOM, signatures and provenance.** *Provenance done 2026-09-25*
   (keyless, in CI; SPEC 4.3's signing paragraph). *Detached signatures
   done 2026-10-10:* `tools/relsign` signs every artifact and the manifest
   with a key held in AWS KMS, by an operator after the workflow
   publishes (docs/releasing.md), and v0.1.0 is the first release signed
   that way. *SBOM done 2026-10-10:* `tools/sbom` writes a CycloneDX
   document per archive from what each shipped binary's build information
   says linked (DIVERGENCE 5.277). SPEC 4.3 requires all three per
   artifact, and doing them *now* rather than after the artifact kinds
   multiply means each later kind inherits the machinery instead of
   retrofitting it. The SBOM is specified as CycloneDX generated from
   `go version -m` on the *shipped binary* — "what linked, not what was
   declared" — which is a small in-repo tool over output this project
   already parses, and therefore does not need a new external dependency.
4. **The FreeBSD package.** Tier 1 as of §6.12, 80% of this estate's
   production, and the rc.d scripts are already written. It is the
   native package with the highest value here and the smallest gap
   between what exists and what ships.
5. **`.deb` and `.rpm`.** The largest surface, and the one with real
   missing *contents*: SPEC 27.2 says these carry a systemd unit,
   sysusers, tmpfiles, logrotate, the manual page, default configuration
   and a postinstall that creates the account and directories **but does
   not start a service with a default configuration**. Only the units and
   the manual pages exist; sysusers, tmpfiles, logrotate and the
   postinstall are unwritten, and SPEC 27.3's "every packaged file and
   directory has an explicit mode and owner. No file is created with a
   mode derived from the process umask" is a property that has to be
   asserted somewhere rather than hoped for.
6. **Container images.** `FROM scratch`, one per binary, static binary
   plus CA bundle and tzdata. Straightforward once 1 and 3 exist.
7. **`.msi` and `.pkg`.** Last: the most platform-specific tooling and
   the least use here. Windows and macOS are tier 1 and tier 2
   respectively, and neither is run in this estate.

**Four decisions that need a person.**

- ~~**How a packaging tool is obtained.**~~ **Answered 2026-09-16: the
  Makefile stays the producer.** SPEC 27.2 no longer names a tool,
  because the table specifies contents; what follows is which shape was
  chosen and what was rejected.

  The constraint applies to anything picked: SPEC 4.3 disables the build
  network and pins the Go toolchain *by digest from an internal mirror*,
  and a Go packaging tool added to `go.mod` would put a module outside
  the section 4.2 allowlist into the dependency graph, which CI fails on
  by design. So any such tool is a pinned external binary fetched by
  digest, on the toolchain's terms — never a module.

  **GoReleaser was evaluated and is not the fit here**, for one specific
  reason rather than a general objection. Its clean shape for this
  project would be `builder: prebuilt` — the Makefile builds, GoReleaser
  only assembles — and that is **GoReleaser Pro**. Checked against
  v2.18.1: `internal/builders` carries `golang`, `rust`, `zig`, `bun`,
  `deno`, `node`, `poetry` and `uv`, and no `prebuilt`; the documentation
  page for it is marked Pro. With the OSS build (MIT), GoReleaser *owns*
  `go build`, which puts `-trimpath`, `-buildvcs=true`, `CGO_ENABLED=0`,
  `-mod=vendor`, `GOPROXY=off` and the version ldflags in a second file
  alongside the Makefile. Those flags are not incidental — they are what
  SPEC 4.3's guarantees rest on — and two lists that must agree is this
  repository's commonest defect. It is neutralisable with a test holding
  the two together, in the idiom of `TestEveryPlatformTheSpecTiersIsBuilt`,
  so this is a cost rather than a disqualification.

  What tips it is that the two things SPEC specifies most *precisely* are
  the two GoReleaser delegates onward. The SBOM is required to be
  CycloneDX from `go version -m` **on the shipped binary** — "what
  linked, not what was declared" — and GoReleaser's `sboms` shells out to
  syft, which produces a different and richer document. Signing delegates
  to cosign or gpg. So adopting it wholesale means three pinned externals
  where one or none will do. In its favour, and worth recording because
  it is the part that is hard: reproducibility is supported, with
  `mod_timestamp` on builds and `mtime`, `mode` and deterministic
  ordering on archives.

  **The shape chosen.** The Makefile stays the single source of build
  truth — it already emits reproducible binaries and is what the
  two-builder gate verifies — and everything else is assembled around it:

  - *Archives and checksums*: `archive/tar`, `compress/gzip`,
    `archive/zip` and `crypto/sha256`. Standard library, no tool, and
    the place where reproducible-archive discipline gets established
    once (fixed mtime from `SOURCE_DATE_EPOCH`, sorted entries, fixed
    uid, gid and mode).
  - *SBOM*: a small in-repo tool, because the specification describes a
    transform of `go version -m` output this project already parses.
  - *`.deb` and `.rpm`*: the only place an external tool earns its keep,
    and even there it is optional — `.deb` is an `ar` archive of two
    tarballs and `.rpm` a documented header plus a cpio payload, both
    emittable from the standard library. Start with a pinned tool if it
    is quicker; the format is the fallback, not a rewrite.
  - *Containers and `.msi`/`.pkg`*: unchanged in the order below, and
    each can take its own tool on the same terms.

  Net new external dependencies: at most one, possibly none, and none of
  them in `go.mod`. **Before any of it is committed to, the two-builder
  gate has to compare artifact digests rather than only binary ones, and
  archive reproducibility has to be proven on a throwaway tag** — cheap
  now, expensive to discover after five artifact kinds depend on it.
- ~~**Where the signing key lives.**~~ **Answered 2026-10-09: an
  asymmetric P-256 key in AWS KMS**, used by an operator at a
  workstation after `release.yml` publishes, never by a hosted runner;
  the public half is `contrib/keys/halostat-release.pub`. v0.1.0
  (2026-10-10) is signed with it. Since DIVERGENCE 5.789 (2026-12-07) the
  tool takes only an ECC_NIST_P384 key, signing SHA-384, and that key is
  still to be made. What follows is the history.
  *Partly answered 2026-09-25:
  provenance first, keyless, in CI.* `release.yml`'s `attest` job signs
  SLSA provenance through Sigstore with the workflow's OIDC identity, for
  the manifest the two builders agreed on and only after the gate
  passes. The detached per-artifact signature is still open, and the
  question below is still the one to answer for it.
  The original question: A detached signature per artifact and
  an in-toto/SLSA attestation naming the source commit, the toolchain
  digest and the builder identity. This estate already keeps PGP keys
  for pillar; whether release signing shares that custody, and whether
  a GitHub-hosted runner is allowed to hold the key at all, is Ed's
  call. §3.5 already notes that hosted runners are a dependency SPEC
  does not discuss, and this is where that stops being academic.
- ~~**How far the `-fips` set goes.**~~ **Answered 2026-09-25: Linux
  only, for the time being** (`linux/amd64`, `linux/arm64`). SPEC 27.4
  now says so. The Makefile's `FIPS_TARGETS` was already that list,
  under a comment that said "tier 1", and `TestFIPSTargetsAreLinuxOnly`
  now holds the two together.
- ~~**Whether tier 3 ships packages or only binaries.**~~ **Answered
  2026-09-25: binaries only, for now.** SPEC 27.1's tier 3 row and
  27.2 say so: tier 3 platforms appear in the tarball and the checksum
  manifest, and get no native package.
- ~~**The old tags.**~~ **Removed 2026-09-25.** `v0.7.0` to `v0.12.0`
  belonged to the deleted proof of concept. They were deleted with their
  six GitHub releases, and **origin** has no tags now. Every tagged
  commit is in `main`'s history, so the git history lost nothing.

  **A clone that predates the deletion still has them**, because deleting
  a remote tag does not delete a local one. On the development host today
  `git describe --tags --always --dirty --abbrev=12` answers
  `v0.12.0-676-ga60577a`, so a local `make build` stamps the deleted
  proof of concept's version onto a v1 binary, while CI — a fresh clone
  of a repository with no tags — stamps the commit. DIVERGENCE 5.155 has
  the measurement; `git tag -d` the six, or expect it.

  **Both halves of that paragraph are dated 2026-09-25 and no longer
  describe today.** `origin` carries `v0.1.0` and `v0.1.1`, so a fresh
  clone is no longer a repository with no tags and CI no longer stamps a
  bare hash: `git describe` answers `v0.1.1-387-g94de7ce82af6` on `main`
  at `94de7ce8`, which the Makefile strips to `0.1.1-387-g…`. That is the
  stamp working as intended, not a defect. The deleted proof of concept's
  tags are still the trap for a clone that predates their deletion.
  DIVERGENCE 5.662.

- ~~**The pre-1.0 numbering scheme.**~~ **Answered 2026-09-25: the first
  tag is `v0.1.0`.** Not a resumption of the proof of concept's numbering,
  which reached 0.12.0 — that line is deleted and its tags are gone, so
  the count starts again from the rewrite.

  Three things already agree with it and needed no change.
  `release.yml`'s `publish` job treats `v0.*` as a pre-release, so the
  first tag is marked as one without a flag. `fetch-depth: 0` on the
  build matrix means the tag is an input to the stamp, which is what
  makes two builders agree on a version at all. And the `v*` trigger
  matches, so tagging is the whole of the release action.

  It also ends the stale-tag problem above: once `v0.1.0` exists, `git
  describe` finds a nearer tag than `v0.12.0` in every clone, so the
  local and CI stamps agree again for the first time since the tags were
  removed.

  **1.0.0 is unchanged** and still gated on SPEC section 32's phase 6
  exit criteria. What `v0.1.0` says is that the rewrite is worth tagging
  and shipping archives for before it is worth calling 1.0.

**What this does not change.** `make install` from source keeps working
and stays the path this fleet uses. Packaging is for other people's
machines and for air-gapped copies of this one, which is the honest
framing §0 already gives it.

---

## 4. Settings that are accepted and do nothing

Six keys are **inert**: they warn at startup naming what the operator
gets instead, which is the honest half, and they still do nothing.
`job_cache`, `startup_states`, `socket_dir`, `node_data_cache`,
`hub_type`, `legacy_acl`. Counted 2026-11-21 from `InertKeys` in
`internal/config/inert.go`; `ext_pillar_fail` and `tracing` left it when
external pillar and tracing were built, `pillar_cache_disk` when the
last known good pillar was (DIVERGENCE 5.577), `quiesce` and
`quiesce_allowlist` when quiesce was (5.694), and `parallel_jobs` when
it was (5.698).

Three more are unread with a reason (`UnreadKeys`): `log_level_file`,
`regex_engine` and `node_id_source` are settings with one value.
`job_signer_keys` and `require_job_signature` are read since detached
signing was built (DIVERGENCE 5.128).

---

## 5. The conformance tail

Lowest priority, and all three suites pass with tables enforced in both
directions, so nothing here is silently rotting. Re-measured, and
unchanged.

- **YAML (SPEC 10.1):** 402 cases, 331 agree, 40 deliberate, **31 gaps**.
  The direction that matters: **15 of those gaps are documents halostat
  accepts that the reference implementation refuses** — a tree Salt
  would not load, loads here. It was 20, and the five that went were
  tabs: four the parser now refuses between a block indicator and what
  it introduces, and one that turned out never to have been a defect at
  all, because on that document the suite and PyYAML disagree and SPEC
  10.1 picks PyYAML. DIVERGENCE 5.64. ~~One `gapChomping` case the suite itself calls "the most
  damaging gap in this table".~~ **Measured and closed, and it was not
  what the label said.** That case was an `!!binary` value the
  comparison could not represent; chomping itself had never been
  measured, and a 126-document matrix against PyYAML found the real
  defect — a block scalar whose file ends without a final newline came
  back with one, so `contents: |` wrote a file the source does not
  contain. The agreement count fell by one in the process, because two
  suite cases assert a line break that PyYAML and libyaml both decline
  to add and SPEC 10.1 picks the implementations. DIVERGENCE 5.56.
- **Templates (SPEC 10.2):** 198 cases, **164 agree, 25 outside the
  subset, 9 gaps** — and the 9 are the corpus-extractor artifacts, so
  **no engine gap remains**. The six that were real are closed:
  calling a filter result, string `indent(width=…)`, `groupby` with a
  numeric attribute, `{{ self.foo() }}`, a `caller=none` macro default,
  and the `is in` test. DIVERGENCE 5.68. A seventh closed with them: a
  case labelled as needing the Python object model was mismeasured, and
  was only `dict.items()` yielding a list where Jinja yields a tuple.
- **PyYAML differential:** 240 documents, 230 agree, 10 deviations, zero
  unexplained. Done. The count grew with the chomping matrix of
  DIVERGENCE 5.56.

- ~~**`salt['x.y'] is defined` always answers true**~~ — **fixed**
  (DIVERGENCE 5.69). It was found while building
  the render sandbox. `template.Dispatcher.HasModule` exists, is
  implemented by every dispatcher in the tree, and is called by nothing:
  a subscript of `salt` returns a dispatch value whatever the name, so
  the guard `{% if salt['foo.bar'] is defined %}` takes the true branch
  on a node that does not have the module and fails at the call instead.
  Salt answers false, because its loader raises and Jinja turns that
  into undefined, so this is a migration defect as well as a wrong
  answer. The fix is confined to the subscript spelling: a name with a
  dot in it can be checked, and a bare `salt['pkg']` used as a prefix
  for `salt.pkg.version` cannot, so only the first consults the
  registry. It changed what an existing tree means, which is why it
  waited for a change of its own: a tree guarding an optional module had
  been running the guarded branch on every node.
- **The regex engine (SPEC 10.4):** `internal/regexcompat` refuses 11
  PCRE constructs by name with a workaround apiece and hands the rest to
  RE2. The estate's real tree produced **zero regex findings across 193
  files**, which answers SPEC 33 question 8: the backtracking engine
  stays in phase 6 and on this evidence could be dropped. ~~One cheap
  defect, still open: detection is a raw substring scan with only an
  escape check, so a construct spelling inside a character class —
  `[(?=]` — is a false positive, and no test covers it.~~ **Fixed**
  (DIVERGENCE 5.67): the scan tracks bracket expressions, including the
  literal `]` first in a class and POSIX sub-expressions, and the
  detection direction is tested hardest because breaking it would be
  worse than the false positive. Nothing in the tree had tripped it.

---

## 6. Questions that need a person, not a commit

1. ~~**The `cmd.run` shell default (SPEC 33.3).**~~ **Answered
   2026-09-12 as a setting, and 2026-09-14 as the built-in default:
   `cmd.run` follows Salt and runs through a shell.** 54 of the estate report's 93 review findings were one
   category -- a `cmd.run` naming a program with arguments, pipes or
   `||`, which this build treats as a single program name because it runs
   without a shell. Those 54 call sites are not rewritten; the setting
   carries them.

   **Superseded 2026-09-14: the built-in default now follows Salt.**
   The paragraph that stood here said this was a setting rather than a
   code change, that SPEC 15.2's default stayed an argument vector, and
   — in as many words — that nobody should "fix" the built-in default to
   match the estate, because that would be a SPEC break made by
   inference rather than by decision. That warning was honoured: this
   was decided, not inferred, and SPEC 15.2, SPEC 33.3 and the
   compatibility table were all changed with it.

   What the 2026-09-12 decision demonstrated is why the default was
   wrong. An estate that turns a setting on fleet-wide on day one, to
   carry 54 call sites it is never going to rewrite first, is an estate
   overriding a default that does not fit it — and a default every
   estate immediately overrides is the wrong default. The security
   argument for the inversion still stands, and it is now attached to
   `cmd_default_shell: false`, which is the hardened setting an estate
   takes *after* converting its call sites rather than before it can run
   anything at all. The audit flag inverted with it, to
   `--no-cmd-default-shell`.

   Two consequences worth stating where the decision is recorded. A
   command run through a shell is re-interpreted by it, so anything
   reaching `cmd.run` from pillar or a template is now shell syntax
   rather than an opaque argument -- which is exactly Salt's own exposure
   and is the compatibility being bought. And the setting has had a
   defect of its own: it once applied to states that *had* said which
   form they were in, so a converted state silently stopped passing its
   arguments -- the `cmd_default_shell` row in DIVERGENCE 5.9, found by
   running the estate's own tree. That is fixed, and it is the reason to
   turn this on deliberately rather than quietly.
2. **Modules SPEC never planned for** but the estate uses:
   `alternatives` (3 references), `docker_container`/`docker_image` (2),
   `rabbitmq_policy`/`user`/`vhost` (3), `macpackage` (1).
   Amend SPEC, bridge them, or rewrite the tree.

   ~~`kmod` (1)~~ is **answered and moved to §2.6**: it is to be built.
   It was listed here on the reasoning that SPEC does not name it, which
   is true and is not a reason to leave an estate's CIS controls
   uncompilable.
3. **A `win_registry` state.** SPEC 15.5 does not name one, so none
   ships — the `win_registry` *execution* module does. Salt has
   `reg.present` and an estate migrating from it will want the same; a
   registry value that can only be set through `module.run` reports a
   change on every run.
4. ~~**Detached job signing (33.6) and node-side evidence.**~~ **Both
   built, 2026-09-23** (DIVERGENCE 5.127 and 5.128), and this item's own
   advice is what decided the shape: they were done together, and the
   thing that came out of doing so was that a signature has to cover the
   target *and* the node has to check that target against itself, which
   neither feature would have produced alone.

   What is left of the threat is named in §7 item 9: no hardware token or
   KMS has produced a signature this build accepted. The evidence head
   has been anchored at the hub since DIVERGENCE 5.229.
5. **State functions that reject arguments Salt accepts.** Re-measured
   2026-09-15, because this row named several that have since been
   closed, and checked against the signatures again on 2026-10-02. What
   remains: `user.present`'s `optional_groups`, and `file.replace` and
   `pkg.installed`, which this row names without saying which arguments,
   so the 2026-10-02 check could not reach them. `user.present`'s
   `mindays`, `maxdays`, `inactdays`, `unique` and `enforce_password`,
   `group.present`'s `system` and `members`, and `file.managed`'s
   `skip_verify` and `keep_source` are all declared now
   (`internal/builtin/user.go`, `internal/builtin/file.go`).

   ~~`archive.extracted` (5)~~ and ~~`git.latest`~~ are closed:
   `archive.extracted` took `user`, `group` and `keep_source` (5.92) and
   `git.latest` took `fetch_tags` (5.91), all of them found by compiling
   the estate's own tree. `x509`'s arguments closed the same way (5.90),
   as did `cmd.run`'s `bg`, `file.recurse`'s `template` and
   `host.present`'s list of addresses (5.93, 5.95).
7. **What `TestMode`'s levels should mean, and what its default should
   be.** Raised by the audit in DIVERGENCE 5.135, which found 21 functions
   breaking the `--test` promise, and both halves of this are a decision
   rather than a defect.

   `signature.TestReliable` — "makes no change, and predicts the change
   accurately" — is the **zero value**. A module that never considered test
   mode makes the strongest promise in the system by saying nothing, which
   is the exact inverse of the evidence model in the same package, where
   `Assumed` is the zero value on purpose so that "nobody looked" cannot
   read as "this is fine". Every one of the 21 was a signature nobody had
   thought about. Making the zero value the weakest claim would mean
   classifying all 271 mutating functions deliberately, which is the work
   the evidence table already did once for modules.

   And `signature.TestUnreliable` is carrying two meanings: "cannot
   honestly predict what it would change", which is what it is documented
   as, and "runs anyway under a dry run", which is what `cmd.run` and its
   family actually do — deliberately, because `onlyif`, `unless` and
   `creates` are built on them. An operator reading `unreliable` cannot
   tell which they have. A fourth level would say it; so would a sentence
   in each affected function's documentation.

   DIVERGENCE 5.308 narrowed the second meaning without settling it.
   `pro.*` and `dnf_module.*` declared unreliable and acted under a
   direct `--test` call; they now run nothing and say which command they
   would have run, which is the documented meaning. The ten `cmd.*`
   functions are now the only mutating functions whose code never reads
   Test at all, named in a closed list in
   `internal/builtin/testmode_reach_test.go`. That is a statement about
   the source, not a proof that every other unreliable function withholds
   its work: reading the flag is not the same as obeying it.

7a. **Done: 7 of 132 to 131 of 132, one excused.**
   ~~The conformance harness covers 6 state functions of 132~~ — the count
   was 7 when it was measured rather than 6, which is one more hand-written
   number that had drifted from the thing it described.

   `internal/states/states.go` said in its package comment that every state
   module must pass the harness. It does not say that now; what it says is
   what is true, and `internal/builtin`'s `unconformed` table names every
   function without a case, one line each, with the reason. A new state
   function with neither a case nor an entry fails the build, so the gap can
   be argued with and shortened but not forgotten. DIVERGENCE 5.157.

   **The approach guessed here was not the one that worked.** Synthesising
   arguments from the signature is what 5.131's execution-function audit
   did, and it would have produced cases that reach a state without meaning
   anything, because a conformance case is mostly its `Setup` and its
   `Probe` — the arguments are the easy part. What the work actually needed
   was to sort the 132 by *what the function touches*: confined to a
   directory the test owns, or applying to the machine the suite runs on.
   Eighteen were the former and now thirty-five are.

   Two things were learnt rather than written:

   - **Six functions had no case because the harness could not express
     them**, not because nobody had written one. `cmd.wait` and the
     `test.*` fakes change nothing at all, and every phase of the harness
     assumed a state with work to do. A missing capability had been filed
     as a missing effort. `Conformance.Unchanging` covers them now, and the
     six is counted by the test rather than written here.
   - **The harness checks the contract, not the result.** An
     `ssh_auth.present` that replaced the file instead of appending to it
     passed the whole package, because destroying the file once is then
     idempotent. That is the shape 5.157's second half is about, and it is
     why a state whose outcome matters needs a test beside its case.

   The fifteen that needed "the node's own roots redirected" went the same
   way, taking coverage to **50 of 132**. Redirecting them was less than the
   phrase suggested: the node's configuration reaches a module through hooks
   on `exec.Context`, so a case supplies them and points them at a temporary
   directory. Writing them found a third live defect — `grains.present`
   could not converge on a node whose static grains file names the grain,
   because the file it writes is merged *before* that one — and a `--test`
   guard on `environ.setval` that no test held.

   The eighty-two that change the machine went to a machine. `TestLive*`
   drives the same harness against a real system, and **thirty-eight of them
   have a case** — coverage 88 of 132 — behind `HALOSTAT_CONFORMANCE_LIVE=1` as
   well as `HALOSTAT_SYSTEM_LIVE=1`, because these apply a state four times
   rather than restoring what they found. Run in the lab on Alpine, Debian
   13, Rocky 9 and FreeBSD 14; the sixteen packet-filter functions run inside
   a private network namespace.

   It found two live defects on the first two attempts. `dnf install -C`
   could not download the package it was installing, so `pkg.installed` did
   not work on the RedHat family at all — on the row whose `distros.tf`
   comment says "dnf provider (never driven)". And `nftables.flush` reported
   a change against an already-empty table for ever, three lines below a
   sibling branch that counted first.

   The twelve storage states followed — **100 of 132** — on storage the cases
   make for themselves: LVM on loop devices, ZFS on a single file vdev, and
   `mount` on `tmpfs` with its table redirected, so `/etc/fstab` is never
   touched. That tranche also fixed `acl.wipe`, which had been unusable on
   FreeBSD 14 since 5.113 was written: the fix for that entry reached one of
   its two call sites, and the live ACL test had been failing on the
   `freebsd14` row ever since, read as a fact about the machine.

   The nine Windows and macOS states followed — **108 of 132**, with
   `win_dacl.owner` excluded for a reason of its own — and the split turned
   out not to be by platform: `win_dacl`'s other three act on a path,
   so they are in-process cases running on `windows-2022` with every pull
   request, while `win_task`, `win_service` and `mac_defaults` change the
   machine and run on legs that are discarded. That needed a `windows` leg,
   which `fleet.yml` had never had, and the `macos` leg to be given the
   variable the conformance suite asks for.

   The six language managers followed — **114 of 132** — and gave the list a
   third criterion. `npm` and `pip` can be confined to a directory, so by the
   earlier test they belonged in-process; they are live because **installing a
   package needs the network**, and `go test ./...` must answer without one.
   `pip` goes into a virtualenv through `bin_env`, which is also how it gets
   past PEP 668 on a modern Debian or Ubuntu.

   The four `firewall` states followed — **118 of 132** — and they could not
   go in a namespace, being a virtual module over a provider that writes
   `/etc/ufw` and asks the running system to load rules. Three of them never
   enable the firewall at all, because ufw edits its stored rules whether or
   not it is active; the fourth enables it with both defaults set to allow and
   restores them after. The `pf` provider stays uncovered with its reason
   recorded: its `SetDefault` refuses by design, so a case there would cover
   `pfctl -e` and nothing else.

   The last thirteen followed — **131 of 132** — and the sentence above about
   them being "where the row stops being a backlog" was wrong in two places,
   which is worth leaving written down rather than editing out.

   Thirteen of the fourteen were excused by one sentence, "changes the machine
   the suite runs on", written in the same change that counted 18 of 132 — that
   is, *before* `TestLiveConformance*` existed. It named as the reason a case
   could not exist precisely the thing that was built four steps later, and it
   went on reading as a reason for another eighty cases. **An excuse that has
   stopped being true is worse than a long list**, because nothing audits it and
   nobody re-reads it.

   And `pkg.latest` did not need "a package with two versions in the
   repository". Reading `pkgLatest` rather than its name: an absent package's
   installed version is the empty string, so the state installs it, and the case
   stages exactly what `pkg.installed`'s does. What it checks is better than the
   excuse implied — that the newest version a provider *offers* is spelled the
   same way as the version dpkg reports once it is installed, which if it is not
   makes every highstate report an upgrade it already did.

   `reboot.scheduled` did need a gate of its own, and `liveCase.needsRebootGate`
   is it. Writing that found what the row was not looking for: **nothing had ever
   set `HALOSTAT_REBOOT_LIVE=1`**, so `reboot`'s two mutating tests had never run
   anywhere, on any leg, since they were written. The `linux` leg sets it now,
   and not the `freebsd` one — there a cancel is a kill by pid rather than a
   flag, and the leg is one emulated VM whose loss ends the run.

   **One is left.** `win_dacl.owner`, for the reason recorded when it was
   written: no *change* can be staged, because every runner refused both
   `Administrators` and `SYSTEM` as an owner. Two things are covered by
   something other than a conformance case and are named in 5.157 so that 131
   is not read as more than it is: `firewall`'s `pf` provider, and
   `pkgrepo.managed`'s refresh, whose failure is a warning by design and whose
   success is established by the debian container's own repository test.

7b. **A coverage claim, measured at last — and the claim itself was wrong
    twice.** ~~"22 live tests match no leg's `-run` filter"~~ was read off
    the filters rather than observed, and does not survive contact with a
    runner. Two legs, `debian` and `freebsd`, use a bare `-run TestLive`,
    so **every** live test matches some leg's filter. The framing could not
    have been right.

    It was wrong in a second way: **the filter selects and the environment
    decides.** There are two gates, not one. `HALOSTAT_SYSTEM_LIVE=1` is set
    by the `linux`, `freebsd` and `macos` legs; `HALOSTAT_FLEET_LIVE=1` is
    exported by `contrib/docker/fleet/run.sh` and is what the Debian tests
    read. So the `debian` leg selects all 124 and can run only the
    `HALOSTAT_FLEET_LIVE` ones, and its catch-all filter buys nothing for the
    rest.

    **Measured on Fleet run 36116721474 (2026-09-25), all four legs
    green**, by reading each leg's own PASS and SKIP lines: 124 `TestLive*`
    functions, **106 pass somewhere, 18 never pass anywhere**. Those 18 are
    three different things and only one is a defect:

    - **13 need a machine CI does not have** — three `TestLiveAPK*`, five
      `TestLiveOpenRC*`, five `TestLiveSysvinit*`. They are the lab's rows,
      and the lab did drive them (5.124, 5.126). Correct as they stand; a
      leg would have to be an Alpine and a sysvinit host.
    - **1 is deliberate.** `TestLiveRebootSchedulesAndCancelsWithoutRebooting`
      wants `HALOSTAT_REBOOT_LIVE=1` on top, and says so: *"deliberately not
      covered by HALOSTAT_SYSTEM_LIVE alone"*. It schedules a real reboot.
    - **4 could have run on the `linux` leg and never did**, which is the
      defect. `TestLiveSnapReadsTheRealList`,
      `TestLiveSnapChannelAgreesWithSnapInfo`,
      `TestLiveModprobeReadsRealModules` and `TestLiveUdevReadsRealDevices`
      are Linux-only and `HALOSTAT_SYSTEM_LIVE`-gated, so the `linux` leg is
      the only place they can execute — and its filter named
      `TestLiveModprobeLoadsAndPersists` and `TestLiveUdevControlAsRoot`,
      the *siblings*, and no `TestLiveSnap` at all. **Fixed**: the filter
      says `TestLiveModprobe`, `TestLiveUdev` and `TestLiveSnap`, which
      selects those four and nothing else — 40 selected became 44, none
      lost. `internal/builtin/snap*.go` went into the leg's trigger paths,
      which it was not in, and the leg's name now says `snap`.

    `firewall` **is** `Hardware` with no `TestLive*` anywhere, which the
    old text got right and is the part still open. It is the one claim here
    that nothing has measured, because there is nothing to measure: the
    level rests on work recorded in the ledger rather than on a test that
    runs. Either a live test exists for it or the level is an assertion.

    A sibling added tomorrow would have been lost the same way, so
    `TestTheLinuxLegsFilterNamesFamiliesNotTests` in `internal/buildpolicy`
    holds the filter to a rule: a pattern must name a **family prefix**,
    never a complete test name, because a prefix picks up a sibling and a
    complete name cannot. It also fails on a pattern that matches nothing.
    Both demonstrated by reinstating the old filter and by misspelling a
    pattern.

    **Measured after the fix** (Fleet run 36144631929, `linux` leg green):
    `TestLiveModprobeReadsRealModules` and `TestLiveUdevReadsRealDevices`
    **pass**; both `TestLiveSnap*` still **skip**, because the
    `ubuntu-24.04` image has snapd and no snaps, so there is no `snap list`
    table to parse. Two of the four, and the leg was green either way —
    which is this item's own lesson arriving a second time. See 7c.

    **Its blind spot, stated:** a family nobody has named *at all* is still
    invisible — which is exactly how `TestLiveSnap*` was missed, and what
    found it was reading four legs' logs by hand. The guard catches three of
    the four, not the fourth. Closing that needs a way to know which tests
    *should* be runnable on a given runner, which depends on the tools
    present and is not in the tree.

7c. ~~**`snap`'s reading is `Captured` and CI still does not perform it.**~~
    — **done 2026-09-25 (5.151).** The `linux` leg installs `hello-world`
    after waiting on `snap wait system seed.loaded`, so `snap list` has a
    table and both `TestLiveSnap*` run: the header-driven split, every column
    of every row, and each channel cross-checked against `snap info`.

    Closing it found a defect in the test. It named one row to check —
    `snapd` — on the stated grounds that *"snapd itself is a snap on every
    machine that has snapd"*, which snapd does not guarantee: installed from
    a deb it is not itself a snap, so a host carrying only a `core`-based
    snap lists no `snapd` and the test **fatalled for a host that is
    perfectly well**. Unreachable until something was installed, which is why
    nobody had seen it. Every row's every column is checked now.

    Two steps went with it. The leg prints *"tests that ran / tests that
    skipped, with the reason each gave"* — it had been running `go test -v`
    into the job log with nothing reading it, which is how two tests sat
    unrun while it was green, and the `freebsd` leg has had that step for a
    while. And a `TestLiveSnap*` **skip now fails the leg**, because the
    install exists only so those two can run and a report would repeat the
    original mistake.

    **Still not established**, and it is the interesting half: the
    truncation. `hello-world` tracks `latest/stable`, and 5.112's defect
    needs a channel long enough for `snap list` to shorten with U+2026. The
    guard runs over whatever channels exist and sees none truncated, which
    shows the reader does not *introduce* truncation rather than that it
    handles it. A snap on a long track is the only thing that would show the
    original defect. Candidates exist in the store — a snap tracking
    something like `1.2/stable/ubuntu-22.04` — and picking one means checking
    it is small, stable and unlikely to be renamed, which is a store
    question rather than a code one.
8. ~~**`module.run` argument pass-through.**~~ — **done.** `module.run` and
   `module.wait` now take `AnyKwargs`, the way `beacon.present` and
   `schedule.present` already did for the same reason: the keys belong to
   the thing being called, not to this state. A bare keyword written
   directly on the state — Salt's own syntax, no `kwargs:` nesting needed
   — is collected and forwarded, with an explicit `kwargs:` entry winning
   a name collision because it says what it is. A second, unrelated
   defect was found writing the test for the first: `run` parsed `args:`
   into a `positional` slice and then called the half of the dispatcher
   that binds with no positional arguments at all, so an `args:` list was
   accepted and silently dropped before ever reaching the function it
   named — the same pairing `internal/runner`'s own structured
   `unless`/`onlyif` dispatch gets right two lines apart. DIVERGENCE
   5.167.
9. ~~**systemd over D-Bus, or `systemctl` shell-out?**~~ **Resolved
   (DIVERGENCE 5.39): D-Bus, as SPEC 15.2 says.** `internal/dbus` is a
   direct ~470-line wire client; the systemd provider issues its whole
   surface over `org.freedesktop.systemd1`, waits on `JobRemoved` for
   job completion, and falls back to `systemctl` only when the bus
   cannot be reached. Driven against real systemd 255.
10. **Do reference bridges ship?** SPEC 20.3 promises in-tree `postgres`
   and `sqs` as worked examples, and no destination extension exists.
11. **Does `apparmor` stop depending on the `aa-*` tools?** No longer the
   blocking question — DIVERGENCE 5.55 closed the release gate on
   `apparmor` by route 1 below (a host whose tools work), so the module
   ships. This is now about the *other* kind of host: one whose
   `apparmor-utils` cannot parse a profile it has, the way Ubuntu
   24.04's could not parse `abstractions/passt` on the runner 5.37
   found it on. On such a host `apparmor.enforce`, `complain` and
   `disable` are still inoperable by any means, and `apparmor.status`
   says so by name (`tools_reason`) rather than silently. DIVERGENCE
   5.37 has the reproduction.

   `apparmor_parser` is C, ships by default, parses everything the
   kernel does, and this module already uses it for `reload`. It can
   load a profile in complain mode directly. **The catch is
   persistence:** `aa-complain` edits the profile file to add
   `flags=(complain)` so the mode survives a reboot, and
   `apparmor_parser --complain` changes no file, so the next boot loads
   the profile as written and the mode is gone.

   So the choice is between a module that works on Ubuntu but forgets
   its mode at the next boot, a module that works on Ubuntu and owns an
   AppArmor profile parser — a larger surface than it looks, and the
   sort §5.31 was about — and leaving it as it is with the fact
   recorded. It is a security control, so the third is not obviously
   wrong; that is why it is here rather than in §7.

   **Action, if this is ever revisited:** the host this needs is the
   *opposite* of the one that closed the release gate — one that still
   has the stock `passt` package (a default install on current Ubuntu
   desktop images; this project's own development host happens not to
   have it, which is why 5.55 closed cleanly here and 5.37 did not on
   the CI runner). Install `passt` and confirm `aa-enforce
   /usr/bin/man` fails the way 5.37 recorded, then decide between the
   three options above with a real reproduction in hand rather than
   5.37's.

   **Example state that would exercise whichever choice is made** —
   the real one, `apparmor.mode`, not a hypothetical:

   ```yaml
   /usr/bin/man:
     apparmor.mode:
       - mode: enforce
       - persist: true   # the flag the third option would add; today
                          # the mode does not survive a reboot on a
                          # host `aa-complain` cannot run on
   ```

12. ~~**Should FreeBSD be SPEC 27.1 tier 1?**~~ **Answered 2026-09-16:
    yes, and the table has moved.** §0 raised it and deferred it here.
    The reasoning it was deferred *with* turned out to be the reasoning
    that settles it: FreeBSD carries 80% of this estate's production, it
    is four hosts against one Ubuntu, and it was already past tier 2's
    promise in both directions — CI runs the whole unit suite *and* a
    functional leg on every change.

    **What the move obliges, and what it does not.** Tier 1 promises
    full CI, functional tests, and packages.

    - *Full CI* — kept. `test (freebsd)` and the fleet's `freebsd` leg
      both run on every change.
    - *Functional tests* — kept, and more broadly than any other
      platform: `jail`, `pf`, `zfs`, UFS quotas, `sysrc` and the rc.d
      scripts run against the real tools, several on no other platform
      at all.
    - *Packages* — **not kept, and not FreeBSD's problem alone.** No
      packaging exists for any platform: there is no packaging
      configuration in the tree, and the release workflow builds, compares
      and attests binaries but produces no package. The consequence below discounts
      it twice, since this fleet installs from source.

    Two things the move makes it honest to state plainly, both of which
    were true before and unsaid:

    - **The architecture clause is a goal.** Tier 1 says "all on amd64
      and arm64" and every tier 1 CI leg runs on amd64; the project's
      only arm64 machine is one Ubuntu host. That was already true of
      Windows and Linux and is now also true of FreeBSD. FreeBSD/arm64
      is cross-built and untested, like the rest.
    - **The hub already runs on FreeBSD.** SPEC 27.1 said "the hub and
      the API are supported on tier 1 Linux only" while this project's
      own hub has been serving from a FreeBSD host throughout. The
      sentence now says Linux and FreeBSD, which is a description rather
      than a new promise.

    The real cost of the move is not in this list: tier 1 is a promise
    about what *stays* tested. The FreeBSD legs were already the ones
    most likely to be waved through, because the development host makes
    them feel covered — §5.77's `/sbin/shutdown` failure passed locally
    and failed in CI for exactly that reason.

Question 9 of the previous revision — strict undefined (33.4) — is
answered and struck: `CatUndefined` is implemented and the migration
report emits the undefined-reference row SPEC 28.5 requires.

---

## 7. Suggested order

**This section was re-ranked on 2026-09-06, and the premise it had used
through every previous revision was wrong.**

It ranked by "what the migration is blocked on", and by "the estate is
Ubuntu". Neither is true. The fleet is **100% on halostat** — the
migration is finished, so there is nothing left to be blocked. And it is
**four FreeBSD hosts** (two physical, two cloud instances) **to one
Ubuntu**,
built from source and installed with `make install`. Every item below
moved, and two of them moved a long way.

Three consequences, before the list:

- **FreeBSD carries 80% of production and is SPEC 27.1 tier 1**, as of
  2026-09-16. This paragraph used to end "whether the table should move
  is a question for §6 rather than a commit"; it has been decided and the
  table has moved. Tier 2 promised "built and unit-tested; functional
  tests on a subset", and FreeBSD was already past that in both
  directions: CI runs the whole unit suite *and* a functional leg on
  every change, and the live coverage — `jail`, `pf`, `zfs`, UFS quotas,
  `sysrc`, the rc.d scripts — is the broadest of any platform, several
  of those on no other platform at all. Ranking Linux work above FreeBSD
  work, which this document did, was ranking one host above four.

  What the move obliges is in §6. Two of tier 1's three promises are
  already kept; the third, packages, is unbuilt for **every** tier 1
  platform and is discounted twice over here by the consequence below.
- **Deploying from source demotes packaging and promotes upgrades.**
  SPEC 27.2's `.deb`, `.rpm`, `.msi` and `.pkg` serve nobody on this
  fleet. What `make install` from source *guarantees* is that a hub and
  its nodes run different versions for as long as an upgrade takes,
  because five hosts are not rebuilt in the same instant. SPEC 31's
  Upgrade row — hub at N with nodes at N−1 and N+1 — went from a
  theoretical gap to a condition this fleet enters deliberately, every
  time, and nothing establishes what happens.
- **The Salt differential now guards a translation, not a system.** SPEC
  31 calls it the primary correctness gate on the strength of "a corpus
  of real SLS and pillar trees from this estate". The estate runs no
  Salt. It remains the only check that can say an existing tree means
  the same thing under a reimplementation, and it is worth keeping — but
  deepening it to compare *applied* results, which this list had at
  number three, is work for a migration nobody is doing.

~~**Stand up CI.**~~ ~~**`hostname` and `ssh_known_hosts`.**~~ ~~**The
chaos suite.**~~ ~~**`subscriber_lag`.**~~ ~~**`doctor`.**~~ ~~**Compile
for tier 3.**~~ ~~**Run the suite on macOS and FreeBSD.**~~ All done.
§7.1 keeps the reasoning from the ones whose argument still earns its
place.

**Before 1.0, 2026-12-21.** This block reads SPEC 32's phase 6 row
against the build, rather than ranking what is cheapest next. The row
has three exit conditions: the section 30 targets are met, the review
findings are closed, and the migration report shows no blocking items
for the estate. None of the three is fully met. The phase also names
two pieces of work that are not built, and SPEC 27.1's tier 1 promises
are not kept.

How this was found: SPEC 30, 31, 32 and 33, `internal/perf`'s target
table, DIVERGENCE §7 and the 2026-12-10 audit's entries were read on
`main` at `001da453`. The one thing run was
`TestPendingPlatformModulesMatchTheSpec`, which logged "65 modules, 17
pending". No scale run, soak or audit was repeated for this block.

The 2026-11-17 block below is partly stale. #733, #748, #608, #613,
#306 and #718, which its items 26 to 30 and 25 cite, are closed. The
open issues on 2026-12-21 are #1215, #1209, #1055, #1054, #1053, #995,
#937, #643, #616 and #311.

33. ~~**Close finding 66 of the 2026-12-10 audit**~~ Done 2026-12-22
    (#1226 closed #1215). FreeBSD's NFSv4 and POSIX.1e trees and Linux
    trees set the ACL through a descriptor (DIVERGENCE 5.888.1 to
    5.888.3). macOS has no subsection of its own. What the item said
    before it was done:

    (#1215, DIVERGENCE
    5.888). It is the one finding of that audit that is still open, and
    it can give root to an account that can write inside a tree an
    `acl` state manages with `recurse: true`. It is on hold since
    2026-12-18. The fix sets the ACL through a descriptor. On FreeBSD
    the syscall numbers are already in Go's `syscall` package, and the
    work is the `struct acl` layout. Both ACL families can be tested on
    the lab's `freebsd15ufs` row. Linux and macOS need their own check.
    The ledger has entries for 106 of the audit's findings. That count
    is a grep for "Finding N of the 2026-12-10 security audit", not a
    reading of each entry or of `THREAT-MODEL.md` against them, so it
    does not show that every other finding is closed.

34. **The backtracking regex engine** (SPEC 10.4, 33.8). Phase 6 names
    it, and nothing of it exists: `regex_engine` accepts only `re2`,
    and `internal/regexcompat` refuses the constructs by name. This
    estate's migration is finished, so its report may already have no
    blocking items. But the engine is still a deliverable of the row,
    and other estates need it. The owner decided on 2026-12-31 that it
    stays a 1.0 requirement (SPEC 33.8), so SPEC does not change instead.

35. **The SPEC 30 rows that are not met.**
    - **Measured for minutes to hours, not soaked (DIVERGENCE 5.993,
      5.994):** node idle memory and CPU are met on FreeBSD, Linux and
      macOS: 25 to 34 MiB and at most 0.40% of a core with all nine built
      beacons, the most on FreeBSD.
    - **Memory held for days, CPU not (DIVERGENCE 5.994.1):** the
      estate's Prometheus kept 15 days of node memory for three FreeBSD
      nodes and one Linux node, at most 33.1 MiB with no upward trend,
      across builds that each ran up to about 125 hours. It kept no node CPU,
      so idle CPU is still measured for hours only. A node that exports
      its own CPU counter and start time records both by running.
    - **The CPU soak is running, not done (DIVERGENCE 5.1005, 5.1008.1):**
      every daemon has exported `process_cpu_seconds_total` and
      `process_start_time_seconds` since 5.1005. The estate's Prometheus
      began recording them for all four nodes on 2026-12-30, and they
      restarted again that evening when the fleet moved to halostat
      e29d5054, so the soak counts from 2026-12-31 04:36 UTC. First read
      on 2027-01-01 after 37.8 hours (5.1005.1): no restarts, no gaps, and
      every node's worst hour under 0.11% of one core against 0.5%, flat
      from the first six hours to the last. The owner chose to read it
      again at seven days, about 2027-01-07, before calling the row met;
      5.994.1's 15 days is the comparison.
    - **A figure, not the row:** cold start to first highstate. The
      integration scenario logs it on every run, from the hub starting to
      the first highstate back from three enrolled nodes: 6.7 s on beastie
      and 6.3 s on system76-pc, against 15 s (DIVERGENCE 5.1010). One
      host on loopback is not SPEC's method, which is the integration
      matrix of item 36.
    - **The pillar row's cached half:** under 5 ms cached cannot be
      measured, because no compiled-pillar cache exists. That is a
      feature, and it would also give `halostat_pillar_cache_hits_total`
      something to count (§3.2).
    - **A measured miss:** `test.ping` p95 on a FreeBSD hub whose state
      is on UFS, 33 to 40 s against 10 s (DIVERGENCE 5.279).
    - **Met on Linux only:** the reactor row. FreeBSD is not run.
    - **Met:** nodes per hub, relays, dispatch, hub memory and the file
      server, by recorded runs; the two compile rows by `make perf`.
      SPEC 31 says a release does not wait on scale runs. The rest of
      the scale work is #1054, #1055 and #1053.

36. **SPEC 31's integration matrix.** A containerized hub and nodes on
    every tier 1 platform, exercising enrollment, highstate, pillar,
    beacons, reactors, orchestration, agentless mode and the API.
    **Step 1 is done** (approved 2026-12-31, DIVERGENCE 5.1010):
    `internal/integration` runs one scenario of a hub, the API, three
    nodes and a real `sshd` as separate processes on loopback, through
    every capability the row names, in `make test` on Linux, macOS and
    FreeBSD; `internal/specaudit` fails if the row names a capability no
    step exercises. **Step 2 is done** (approved 2027-01-01, DIVERGENCE
    5.1011): `.github/workflows/integration.yml` runs the same scenario,
    unchanged, in a container of each of the twelve Linux tier 1
    distributions on amd64 and arm64, twenty-four cells, each failing
    on a skipped step. **Step 3 is done** (approved 2027-01-01, DIVERGENCE
    5.1012): four more cells run it in a virtual machine of FreeBSD 14.5
    and 15.1, on amd64 under KVM and on arm64 translated, and ci.yml's
    FreeBSD leg now fails on a skipped step too. **Step 4 is done**
    (approved 2027-01-01, DIVERGENCE 5.1016): `contrib/tofu/windows-lab`
    (`make winlab-up` ... `winlab-down`) raises a Linux hub host and a
    node each on Windows Server 2019, 2022 and 2025, plus a Linux control
    node, on AWS, and every step but agentless passed on all three
    Windows releases across the network; a Windows node's cold start to
    first highstate was 9.0 to 11.5 s. It is a lab run by hand per
    release, not CI, and it is driven through its own mailbox because the
    profile may not use SSM. Agentless mode cannot target Windows (issue
    1321), and the node still has no Windows service. Still open: no
    cell starts a service through rc.d or runs in a jail, a container
    has no init system, and the hub in the cross-host run is Linux, not
    FreeBSD. Item 35's cold-start row has these figures, one network and
    four nodes, and not a measurement by SPEC's method. Chaos and
    upgrade testing are built. Reproducibility is met by two builders
    from one provider, and nobody outside the project has reproduced a
    digest.

37. **Issue 321's last follow-ups** (#616, #643). Closed 2026-12-25 by
    the v0.3.0 release: `docs/upgrading-from-0.2.0.md` and the
    CHANGELOG's "Before you upgrade" section replaced the checklists,
    checked by a lab upgrade from the 0.2.0 archive on FreeBSD 15.1 and
    14.5. The boxes were not ticked one by one: 4 of #616's, 47 of
    #643's and 11 of #995's are unticked as they were closed. Whether
    the review read `internal/transport` is still recorded neither way.
    What the item said before:

    The owner ruled on
    2026-11-08 that issue 321 is SPEC 31's external review. Its upgrade
    checklists are still open: 4 boxes of #616 and 47 of #643, most of
    them waiting on the AWS estate's deployed configuration. #995 is
    the same kind of list for the crypto changes. Whether the review
    read `internal/transport` is recorded neither way.

38. **Tier 1, as SPEC 27.1 promises it.**
    - **Packages:** none is built for any tier 1 platform (`.deb`,
      `.rpm`, `.msi`, the FreeBSD package), and no container image is
      built. Tarballs, SBOMs, provenance and signatures ship.
    - **CI:** every Linux tier 1 distribution now runs the integration
      scenario in a container, on amd64 and arm64 (5.1011), but Ubuntu
      22.04 and 26.04, Debian 13, RHEL, Rocky 8, Alma 9 and Amazon Linux
      2023 run nothing else: no unit suite and no live leg. FreeBSD 14
      runs the scenario in a virtual machine (5.1012) and nothing else,
      and Windows Server 2019 and 2025 have no CI at all. They have a lab
      instead: Windows Server 2019, 2022 and 2025 nodes ran the
      integration scenario against a hub on another host on 2027-01-01
      (5.1016), by hand, and that is still not CI. The unit suite
      and the live legs are amd64 only; Linux and FreeBSD arm64 run the
      scenario and nothing more, FreeBSD's translated by QEMU. No Windows
      arm64 host has run anything: Amazon publishes no Windows image for
      arm64.
    - **Windows service:** the node has no SCM service wrapper, so on
      Windows it runs as a foreground process or a scheduled task, which
      is how the lab runs it (5.1016).
    - **Windows parity:** 13 of the 17 pending platform modules are
      Windows. Eleven are to be built; `win_dsc` and `win_lgpo` are
      meant as extensions. The `win_wua` state is missing too. The
      other four are `debbuild`, `subscription_manager` (needs a RHEL
      subscription), `apt_key` (not planned) and `mac_assistive` (out
      of the build on purpose).

    This fleet installs from source and has no Windows host, which is
    why the earlier blocks demote packaging. SPEC still promises both.
    Item 39 asks which one moves.

39. **Decisions that need the owner, not a commit.**
    - ~~**The name** (SPEC 33.1)~~: decided 2026-12-30, Halostat
      (DIVERGENCE 5.1008). The repository is `halostat/halostat`, and the
      whole estate (hub, API and four nodes) moved to it the same day by
      `docs/upgrading-from-halite.md`, its first FreeBSD run (5.1008.1).
      The `alias/halostat-release` and `alias/halostat-release-mldsa87`
      KMS aliases `make release-sign` now asks for were created on
      2026-12-31, on the same keys as the `halite` ones. Their public
      halves match `contrib/keys`; the first signature through them is
      the next release.
    - ~~**The scope of 1.0**~~: decided 2026-12-31. Packages (SPEC
      27.2), the Windows set (SPEC 33.9) and the regex engine (item 34)
      all stay 1.0 requirements. So items 34, 36 and 38 are 1.0 work, not
      candidates to move.
    - **The compatibility horizon** (SPEC 33.2), decided 2026-12-31 to be
      undated for now: the shim's removal date is set once post-quantum
      TLS is available across the tier 1 platforms. The trigger is
      decided; the date is not.
    - **`tlsauth=no256ecc`** (#1209), the same: no date for refusing P-256
      and Ed25519 keys in TLS until post-quantum TLS is available across
      the platforms.
    - ~~**Who may publish a release**~~ (#311): decided 2026-12-31. The
      owner is the only releaser for now, because the halostat
      organization has no other members. Revisit when it gains one.

40. **The documents.** The handbook and the generated pages are held to
    the code by audits. This file is not, as its own note says, and its
    counts drift between amendments. Re-measure §0's table and §2.3's
    counts before the release that calls itself 1.0.

Suggested order: item 33, because it is a security hole on the
production platform; then item 39's decisions, because they decide
how large items 34, 36 and 38 are; then a node soak for item 35, which
needs one machine and time rather than a lab.

Amended 2026-12-30: item 33 is done, and so is the memory half of item
35's soak (5.994.1). What is left of that order is item 39's decisions,
then the CPU half of the soak, which needs the node to export a CPU
counter first.

Amended again the same evening: the counter exists (5.1005) and the CPU
soak is recording, counted from the fleet's move to halostat (5.1008.1).
What is left is item 39's four remaining decisions, and reading the soak
once it has run for days.

**What is left, 2026-11-17.** Every block below this one is done,
demoted, or waiting on something it names, so this block is the ranked
order as it stands. The others stay for the reason §7.1 gives, and the
numbers run on rather than being reused, for the ledger's reason: a
number somebody has already cited should not come back meaning
something else.

Two things changed since the re-rank, and they change the ranking
rather than its premise. The first is that October and November's work
landed through **issues** rather than through this list — nine are
open, each holding its own measurements, its own "not verified"
paragraph and, in two cases, a checklist against the real estate. Each
row below names the issue that tracks it; the issue is the authority
for the numbers, and this list is only the order. The second is that
the fleet has now been **scaled on real hardware**, so the SPEC 30
rows that used to say "needs a harness" say which number was measured
on which hub, and what is left of that section is named row by row,
down to the machine or the link each one still wants.

24. **The two upgrade checklists, read against the real configuration**
    (#616, #643). First because it is the only row where work that is
    *already merged* can stop a production hub: this fleet installs
    from source, so the next `make install` carries all of it, and
    several of the issue 321 fixes **refuse a configuration that used
    to start**. **47 of #643's 89 boxes are unticked, and 4 of #616's
    14**, with a refresh adding 22 more to #643 that nobody has
    checked. What has been ticked was read against the Terraform
    templates and the Salt states that *write* the configuration,
    rather than against a deployed `hub.yaml`, `node.yaml`,
    `policy.yaml` or `api.yaml` from a running host. **#616 has now
    been read against one** — a FreeBSD hub, API and node, with the
    live Prometheus beside them (DIVERGENCE 5.679). Its four unticked
    boxes are still four: the `fun`-label one closed on the alert rules
    and stays open on the Grafana dashboards, and `--timeout`, `--thin`
    and `verify-evidence` stay open on root's crontab and operators'
    practice, neither of which is readable from an unprivileged
    account. Two of its *struck* boxes were struck on a premise the
    deployed files contradict. **#643 has still been read against no
    FreeBSD host's configuration**, which is four of the five hosts and
    the platform this document keeps rediscovering it has not checked.
    Four bite as read: the Salt-managed systemd units have neither the
    exit-78 handling nor the node unit's `ProtectKernelModules`, the
    starting policy's API role has no `act_for`, the only extension
    bundle in the state tree is the old arm64-only 1.0.0, and
    `pillar_cache_disk` defaults to on for nodes whose pillar holds
    secrets. The first of those **does not bite on the host now read**:
    its policy already grants the API's own certificate `act_for`,
    scoped to the local accounts and kept out of the scraper role, and
    the hub has served 5550 authorisation decisions with none denied.
    So the real `policy.yaml` has been read on one host, and the other
    policy-wide item, and every other host, still want it.

25. **SPEC 30's remaining rows** (#718, DIVERGENCE 5.279). Five of the
    seven harness rows have results now, got by running the thing:
    20,000 nodes connected to a Linux hub and to a FreeBSD hub on both
    UFS and ZFS; `test.ping` p95 7.85 s at 20,000 on Linux and 2.34 s
    on FreeBSD with ZFS; `state.apply` dispatched to all 20,000 in
    783 ms; hub memory 3.71 to 3.80 GiB at peak once each node's queue
    held pointers (5.661); and the reactor row met on a 16-core Linux
    hub at 5,000 events a second (5.668.1). §3.1's heading still says two
    of thirteen are *measured*, and that is still right — none of those
    five is a benchmark `make perf` can repeat, which is what each
    row's own `Waiting` line in `internal/perf` says it waits on.

    What is left, in the issue's order: the **reactor row on
    FreeBSD**; **relays** (100,000 per estate through two tiers, since
    met on AWS on 2026-12-04, 5.779.1) and the
    **file server** (10 Gb saturated, since given a harness and measured
    on 2026-12-04, 5.784), neither started then, because
    `tools/simfleet` had no file-server client and had never been
    pointed at a relay's identity handling; and three rows the harness
    cannot reach at all — node idle memory and node idle CPU want a
    soak, and cold start to first highstate wants SPEC 31's integration
    matrix, which does not exist. One row is a measured **miss**: a
    FreeBSD hub with `state_dir` on UFS took p95 36 to 40 s against the
    10 s target even after both fixes (5.660.1), and still 33.5 to
    40.3 s with 5.766 to 5.768 on 2026-12-01, when the 25,000 cap was
    also run on AWS and met the row (5.279). The handbook says UFS is
    not recommended for a large FreeBSD hub rather than claiming the
    row.

    These runs **bill**. Raise the lab and tear it down in the same
    session; the issue marks which steps cost money.

26. **The install runbook runs** (#733). Eight of ten open, and the two
    that have had code written for them are not closed by it: the
    hyphen-first bootstrap token — the rc script passes `--token=`
    (5.666) and the hub no longer mints a secret beginning with `-`
    (#745) — has still not been through a real enrolment by rc(8) on a
    FreeBSD host, and the lab's hub-port variable (#735) has only been
    applied against a mocked provider. The rest are the legs that
    *feel* covered because their opposite number ran: **cloud-init and
    FreeBSD's nuageinit**, never run on a new instance; `make install`
    from a source checkout **on Linux**, run only in a FreeBSD jail; a
    **Linux** upgrade by a state, and a whole-fleet upgrade, run on
    FreeBSD only; the agentless bootstrap to a **Linux** target;
    FreeBSD **over a wire** rather than through tunnels, and a FreeBSD
    node surviving a reboot; mail off the machine for chapter 24's
    drift report; and LDAP, OIDC and TOTP with a role map for a
    directory group.

27. ~~**Nothing bounds a client to SPEC 6.5's 64 streams per connection**~~
    (done: each client holds its short requests to 63, DIVERGENCE
    5.665.3; what is left is a reconnection storm of event watchers,
    which the bound deliberately does not count). Kept as it was found:
    (#748, DIVERGENCE 5.665.1). The hub's half is enforced — #691 caps
    node connections and advertises 64 where the hub had been
    advertising `net/http`'s 250 — and the client half is not bounded
    anywhere: a client that opens a 65th stream has it reset, and which
    code comes back is a race, `REFUSED_STREAM` before its `SETTINGS
    ACK` arrives (which `net/http` retries invisibly) and
    `PROTOCOL_ERROR` after it, which it does not. **The measurement
    comes first and may close the issue**: nothing has shown that a
    real client ever bursts past 64 on one connection, and the obvious
    source does not exist, because `internal/state` runs states
    serially and `parallel: True` is accepted with a warning and not
    acted on. Implementing that is what turns this live, which is the
    reason to settle the policy before then rather than after.

28. **Windows: the two leads an elevated session is needed for** (#608,
    L23 and L24). The rest of that issue closed between 2026-11-07 and
    11-10 on a native Windows 11 host, each fix with a test that failed
    on the unchanged code — and the account was in Administrators
    *without* an elevated token, which is exactly what the two
    remaining leads need: `winsvc`'s write path asks for
    `SC_MANAGER_ALL_ACCESS` on the manager rather than scoping to the
    one service a delegated ACL might grant rights on, and
    `Start`/`Stop` race a service's own state transitions. Both need a
    service somebody can construct with administrator rights.

    **L23 is fixed** on its own branch (DIVERGENCE 5.746, 2026-11-25),
    shown on an elevated Windows 11 session with a standard account
    granted rights by `sc.exe sdset`. **L24 is fixed** on a branch
    stacked on it (DIVERGENCE 5.747): `Start` and `Stop` wait out a
    pending state, and `Restart` takes running dependents with it.
    Left open by 5.747 for the owner: whether `service.dead` should stop
    a service's dependents rather than refuse, naming them.

29. **`awsauth`'s three, which need real AWS** (#613). EKS Pod Identity
    cannot be reached through the container-credentials path at all,
    because nothing reads `AWS_CONTAINER_AUTHORIZATION_TOKEN`; an IMDS
    `401` on a read is not retried with a new token; and
    `canonicalQuery` sorts by the raw parameter name where SigV4 sorts
    by the encoded one, which no caller in this build triggers. All
    three were run against a local HTTP server standing in for the
    endpoint, which is the shape this project does not close on. They
    need an EKS pod with Pod Identity, an EC2 instance whose metadata
    service is bounced mid-run, and a published vector with a key that
    sorts differently encoded.

30. **FIPS: what the arm64 runs left, and the questions they opened**
    (#306, DIVERGENCE 5.282 and 5.587). The `-fips` binaries have run
    on Ubuntu FIPS kernels — a hub, an API and a node, enrolled by
    token, under the shipped systemd drop-ins, on arm64 with `main`.
    The 2026-11-23 runs added amd64 `main` in RHEL's FIPS mode, and on
    Ubuntu Pro `fips-updates` arm64: the v0.2.0 archive, `make fips`, an
    upgrade by hand from v0.2.0 to `main`, a reboot with start at boot,
    and TOTP refused under FIPS. A later run that day put `main` on
    Ubuntu Pro's certified `fips` kernel, which exists only for 20.04
    and older, on amd64. It moved that host into FIPS mode with halostat
    already running, and the grain and `doctor` followed. The same move
    was then run on arm64 with `fips-updates`, because no arm64
    certified kernel exists: the certified pocket publishes no arm64.
    The last two machine items, an upgrade by a state and a move out of
    FIPS mode, were run on a third arm64 host the same day, so nothing
    is left that wants a machine, and issue 306 is closed. Three
    questions those runs opened want a person instead (issue 840), and
    each is the shape CLAUDE.md warns about — two things that must
    agree and do not: the hub accepts Ed25519 client signatures under
    `fips140=on` while SPEC 27.4 says Ed25519 is unavailable; the
    operator CLI dials `localhost` when `listen` names a specific
    address; and SPEC 14.1 says `fips_mode` reads Ubuntu Pro state,
    which the code does not.

31. **Release signing through SSO or an assumed role, and who may
    publish** (#311, DIVERGENCE 5.618). v0.1.1 was signed with static
    credentials in the environment, so the SSO and assumed-role path
    `docs/releasing.md` describes has never been exercised; that waits
    for the next real release. The other half is a decision:
    `verify-release.yml`'s `signatures` job checks *what* was signed
    after a publish — and has not yet run on GitHub at all, since it
    first runs on the next publish — while anybody with write access
    can publish a draft from the UI, which no gate sees. Detecting a
    bad publish is not preventing one.

32. **The module inventory's remainder**, which items 11 to 14 rank and
    §2.2, §2.3 and §2.5 count: `blockdev` and `nfs` of SPEC 15.2's
    execution modules and `pro` and `win_wua` of SPEC 15.5's states, as
    §2.2 counted them on 2026-09-12; **17 of SPEC 15.3's 65 platform
    modules**, which `TestPendingPlatformModulesMatchTheSpec` still
    logged as 17 on 2026-11-17; and phase 5's own tail — the agentless
    reverse tunnel, the `scan`, `cloud` and `terraform` rosters,
    `minionfs`, and the `postgres` and `sqs` reference bridges SPEC
    20.3 promises as worked examples. Every one of them refuses by name
    rather than reading as a typo, which is why none of it is urgent on
    a fleet that runs without them, and every one is a row somebody
    else's estate would need.

**Still open from the blocks below, unchanged.** Item 9's remainder is a
**PIV or YubiKey signer** behind the bridge `internal/extsigner`
already provides — the AWS KMS one is built and demonstrated. The
orchestration signing question was decided for a pre-approved plan and
is built (5.710, issue 765); a plan-checking signing service, which would
lift the plan's expiry bound, waits for real use to show it is needed. Item 14's remainder is
`subscription_manager`, which wants a RHEL subscription rather than a
host. Item 19b's is launchd's `user/` domain, and agents whose plist is
on disk but not loaded. Items 10 to 13 stay demoted, for the reasons
they give.

**Two accepted gaps, written down so they stay decisions rather than
drift.** `internal/extconform` keeps the first twenty lines of an
extension's stderr and no tail (19d) — the right end for a fatal and
the wrong one for an extension that logs its way to a quiet death. And
`ledger cites --require` is a condition of pushing only in a clone
where somebody ran `make hooks`: nothing makes anyone run it, CI does
not require the list, and `--no-verify` leaves no trace (5.677.1).
Neither is expensive to close, and neither is closed.

**Now — the fleet this actually runs on**

1. ~~**`pf`**~~ — **done**, the same day the re-rank put it first, and
   **run on a real FreeBSD host the same evening**, which found a defect
   in it. It manages an `anchor` rather than pf.conf, refuses to load
   rules into an anchor pf.conf does not reference — which would report
   rules the firewall never evaluates — and refuses a default policy,
   because pf has none. That last is the `firewall` interface being
   reshaped by its second provider, exactly as its own comment
   predicted, and it needed no change to the interface.

   The defect is the more instructive half. pf does not print back the
   text it is given — it reprints from its parsed form, `port = 9999`
   with a pass rule's default flags and state tracking appended — so no
   rule ever matched itself, both of `mail.edlitmus.info`'s rules were
   reported as added on every run, and `firewall.absent` could remove
   neither. The module's own comment had asserted the opposite and
   nothing had checked it, and the idempotence test passed because its
   fixture was written in the module's own spelling. That is §1.4's
   lesson about fixtures, repeated by whoever had just written §1.4, in
   a form §1.4 did not cover: it generalised about code branches and
   applies equally to another program's output. DIVERGENCE 5.31.
2. ~~**Upgrade testing**~~ — **done**, and it found a defect on the way.
   A job record carried no version marker and round-tripped through
   `job.Job`, so an older hub reading and writing back a record a newer
   hub had written silently dropped every field it did not know —
   eleven keys in and nine out, measured. That is the rollback case, one
   `git checkout` and one `make install` away on a fleet built from
   source. The record now carries `halite.job/1`, and a schema this
   build does not know is readable and refused for writing.

   It also **corrected an assumption**: Salt requires its server
   upgraded first and halostat does not, because the wire is tolerant in
   both directions. That tolerance was accidental — `encoding/json`'s
   defaults and one `default:` branch — and is now a guarantee with a
   test on each direction. The ALPN is the only place skew is fatal, and
   it is frozen. DIVERGENCE 4.13.
3. ~~**`jail`**~~ — **done**, and written against what `pf` cost. It
   reads `jls --libxo=json` rather than the table, because parsing the
   human interface where a structured one exists is choosing the surface
   that bit `pf`; and `TestJailReadsWhatARealJlsPrints` runs the real
   `jls` on CI's FreeBSD runner and feeds the parser what came back,
   which is the test `pf` did not have. What is still assumed — the
   field names inside a jail entry — is marked as assumed and needs a
   host with a jail running. DIVERGENCE 5.32. **SPEC 15.3's FreeBSD row
   now ships entirely.**

4. ~~**Module evidence**~~ — **done**, and it is the generalisation of
   items 1 and 3 rather than a new idea. `pf` was the third time a
   fixture written from expectation had passed while asserting nothing
   (§1.3, §1.4, DIVERGENCE 5.31), and after three the shape is the
   finding. Every module that changes something now declares what has
   actually been demonstrated about it — run against the real tool on a
   real machine, run against it but only reading, or written from
   documentation — with a note naming the tool and the doubt.

   `sys.evidence` answers per module, `doctor` gains a **module
   verification** check that names the root-mutating ones nobody has
   demonstrated, a failing mutation carries the note, and
   `make release-gate` refuses a release in which any root-mutating
   module is still an assumption. The gate has one failure mode — a
   release does not happen — which is why it can be a gate rather than a
   warning. DIVERGENCE 5.33.

   Writing the table also found three wrong cross-references in the
   ledger, including one where CI's coverage was *weaker* than the
   document implied.

**Then — closing the gate, which this fleet can do**

5. ~~**Demonstrate the modules the gate is still red on.**~~ —
   **done, 2026-09-18. `make release-gate` passes:** *every module that
   changes a machine as root has been run against its tool.*

   The arithmetic is worth stating plainly rather than buried, because
   the count went up before it went down. It was nine, then two, then
   **eleven** when the macOS row arrived — a module arrives
   undemonstrated and that is the correct state for new work. `make
   fleetcheck` closed four, the two live CI legs closed two more,
   `netplan` (DIVERGENCE 5.38), `quota` (5.48) and `lvm` (5.50) closed
   on real hosts, `apparmor` followed (5.55), and `snap` closed against
   a real snapd in the lab (5.112) — where the no-network rule turned
   out not to be the obstacle, since the lab is not `fleetcheck`.

   That left the eight macOS modules, and all eight closed in a day:

   - **Six driven by hand** on a real Mac under `sudo` — `mac_defaults`
     first, finding two defects no unit test could reach (5.114); then
     `mac_user`/`mac_group`/`mac_shadow` as one account arc (5.115);
     then `mac_power` (5.116) and `mac_keychain` (5.118).
   - **`mac_assistive` taken out of the build** (5.119). Its writes go
     to a database SIP keeps readonly to root, and the only way to
     demonstrate them is a person granting Full Disk Access to the
     compiled test binary and doing it again on every rebuild. A module
     nobody can demonstrate and nobody intends to would have held the
     gate red forever, which turns a gate into a thing to explain rather
     than a thing to act on. Taking it out is the second of the two ways
     past the gate that the gate's own text offers.
   - **`mac_softwareupdate` demonstrated on CI** (5.121). Its mutating
     surface is `--download` alone, because installing restarts the
     machine and no state file expresses that failure mode. It fetched
     a real payload from Apple and the machine reported the same version
     afterwards.

   **The lesson of the whole item is the last step rather than the
   first.** Driving six modules by hand made them `hardware` and made
   the evidence decay-prone: a run that happened once, on somebody's
   laptop, is not a run that happens again when the module changes. The
   `macos` leg of `fleet.yml` (item 18) is what makes the six stay
   closed, and it found a defect on its first run that the hand-driven
   passes never could — `RunAs` fails for an account in more than
   sixteen groups, which a CI account is and a personal one is not
   (5.120).

   **Nothing here demonstrates an install path, deliberately and
   permanently.** An agent that restarts a machine mid-run has a failure
   mode the hub cannot tell from a node that has bricked itself. The
   refusals say so by name.

   ~~**`quota`**~~ — **done**, and it cost six CI runs of which five
   were about the machine rather than the module. The leg makes an ext4
   filesystem in a file, mounts it through the loop driver, sets a limit
   through `setquota` and reads it back through `repquota -O csv`; it is
   green, and `quota` is `hardware`.

   The five runs are the useful part. Two were wrong guesses at ext4's
   two quota mechanisms — the feature was blamed for the classic route's
   failure on the strength of the symptom alone, and the next run
   disproved it. The run that settled it was the one that stopped
   guessing and **probed**: the runner's kernel was missing the
   `quota_v2` module *file*, present in `linux-modules-extra` and absent
   from the image, which neither mechanism works without. One
   `apt-get install` and it passed first time.

   Three lessons, and only the first is about quotas. A symptom is not a
   diagnosis. A probe is cheaper than a guess, measurably: two runs went
   on hypotheses and the third produced the answer outright. And a test
   that runs and skips **looks like progress in a log and is not** —
   five of those runs were a green Fleet job with a skipping test inside
   it, so the ledger now separates three things where it had two: the
   test existing, the test running, and the test reaching its
   assertions.

   What is still assumed is the *BSD* half. The fixed-width parser is
   written to `repquota.c`'s own printf calls, which is better than a
   fixture and is not a demonstration, and this fleet has no UFS
   filesystem to make one on. `edquota -e` remains an argument vector
   only.

   This stays the highest-ranked *unbuilt* item because nothing else on
   this list can ship a release until it is done.

   ~~`dpkg`~~, ~~`debconf`~~, ~~`pkgrepo`~~ and ~~`timezone`~~ are done,
   driven against a real Debian's own tools in a disposable container —
   destructively, because these are the mutating modules and a parser
   that reads correctly says nothing about whether the write took. It
   reaches no network, it runs nightly rather than gating pull requests,
   and each note names the distribution and what it does not cover.
   DIVERGENCE 5.35.

   ~~`hostname`~~ and ~~`sysctl`~~ are done too, and needed no new
   infrastructure at all — which is what the previous revision of this
   item was about to reach for. Neither can be done in a container:
   `sysctl` is the kernel and a container shares the host's, and Docker
   bind-mounts `/etc/hostname` so the atomic replace cannot work there.
   The machines were already in CI — a GitHub runner is a fresh virtual
   machine per job, and the FreeBSD one boots on every change. The two
   legs exercise *different branches*: `hostnamectl` and a sysctl
   drop-in on Linux; `sysrc`, rc.conf and `/etc/sysctl.conf` on FreeBSD,
   which is the branch §1.4 found had no test at all. DIVERGENCE 5.36.

   ~~`netplan`~~ is done, on this fleet's one Ubuntu host as forecast.
   The obstacle it was ranked for never applied: the module does not run
   `netplan apply` unless a declaration names it, so the test writes a
   document, has real `netplan generate` validate it, reads it back
   through `netplan get`, and removes it — none of which touches an
   interface, so the CI Linux leg runs it too. What is *not* covered is
   `netplan apply` itself, deliberately and by name. DIVERGENCE 5.38.

   **What is left, and what each actually needs**, in the order the
   effort is worth it:

   1. ~~**`apparmor`**~~ — **done**, and the "afternoon on a host that
      has one" §6 named as route 1 turned out to be this fleet's own
      Ubuntu host. The GitHub runner 5.37 used has the stock `passt`
      package, whose `abstractions/passt` apparmor-utils 4.0.1 cannot
      parse — breaking `aa-enforce`/`aa-complain`/`aa-disable` on
      *every* profile there, `/usr/bin/man` included, because the
      `aa-*` tools parse the whole tree before doing anything. This
      fleet's host has no `passt` package, so it has none of that
      syntax, and the same apparmor-utils 4.0.1 works on it: 148 real
      profiles read in all four modes, and a throwaway profile loaded,
      moved complain → enforce by name through the real tools, disabled
      with its reboot symlink confirmed, and unloaded. `apparmor` is
      `hardware`; the gate is red on nine, not ten. §6 item 11's actual
      question — teaching the module to change a persisted mode without
      the `aa-*` tools, for the host that *does* have an unparseable
      profile — is still open; DIVERGENCE 5.37 and 5.55 have the detail.
   2. ~~**`snap`**~~ — **done**, and the obstacle named here was the
      wrong one. `fleetcheck` has a no-network rule; the **lab** does
      not, and two Ubuntu instances settled it in an hour. What it found
      was worse than an unverified parser: `snap list` truncates a long
      channel with an ellipsis, `--unicode=never` does not stop it, and
      no option asks for the whole value — so `snap.installed` compared
      a declared channel against a prefix, never matched, and would have
      run a real `snap refresh` on every run while reporting a change,
      on a node already in exactly the state asked for. A state that
      cannot converge is worse than one that fails, because nothing
      about it looks wrong. DIVERGENCE 5.112.

   Two lessons from doing the first seven, both worth carrying.

   The Debian run found six defects on its first attempt and every one
   was in the *test*, not the module — wrong argument names and wrong
   return shapes, written by somebody who had just read the interfaces.
   Expect that, and expect it to be the useful part.

   And **a live test that passes is not yet a test**. Of the two breaks
   pushed at `hostname` and `sysctl`, one was invisible to every
   assertion in the file, because `set_hostname` writes both halves and
   a module that confuses them agrees with one that does not. The two
   had to be pulled apart deliberately before anything could tell them
   apart. Break every live assertion on purpose before believing it.

**Then — phase 6, on a fleet that is in production.** Two of the four
were closed while this revision was being written, so the first genuinely
unbuilt item here is number 7.

6. ~~**Tracing**~~ — **done**, and it took two commits because the
   first was half of one. `internal/tracing` landed with the
   propagation, the span model, the sampler and the OTLP/HTTP JSON
   exporter and with nothing starting a span, which the ledger recorded
   and which was not sufficient: a package carrying a specification
   section's name reads as a feature whatever a document says.

   It is wired now. Three settings, `tracing` off the inert table, and a
   trace that runs from an operator's submission through the hub's
   dispatch, the node's job, each state that actually executed, each
   file that state fetched, and the hub's side of that transfer. The
   state span deliberately covers the states that *ran* rather than
   every declaration in the highstate, and carries whether the state
   changed anything, because a converged run is nearly every run.

   Two defects fell out of the wiring, which is the argument for doing
   it rather than shipping the seam: `Tracer.Stop` panicked when called
   twice, on the shutdown path, and a file transfer ignored its caller's
   context — so `jobs kill` did not stop a fetch. DIVERGENCE 5.34.

   **What is not established**: no span this build produces has been
   read by a real collector. That is the same shape as §5 above, one
   layer up, and the first estate to set `tracing: otlp` settles it.
7. ~~The two SPEC 30 benchmarks that need no harness~~ (§3.1) —
   **done.** Both targets are met with room, 96 ms against 2 s and
   154 ms against 500 ms, and the other eleven rows are now tracked with
   what each waits on rather than being thirteen numbers nobody had
   checked. The generated trees are asserted to the shape SPEC names,
   because a benchmark cannot fail and one measuring nothing reports an
   excellent number. DIVERGENCE 5.57.
8. ~~The render sandbox~~ (§3.3) — **done**, and the two things it did
   not settle are named rather than implied. The mechanism works on
   every platform the tree builds for and enforces different amounts on
   each, which `Describe` reports and the node logs; what is unexercised
   is the unprivileged account, because nothing here runs a node as
   root. Running it is what turned up both of its defects — an error
   message that named the file twice, and a `render_sandbox_user` that
   was accepted and ignored on any node that could not drop privilege.
   Neither was reachable from a test that passed. DIVERGENCE 5.58.

   **Action:** a node running as root — a real installed service, not
   `halostat-node call --local` on a developer's own account — with an
   unprivileged account named for it to drop to. **Example config**
   (`node.yaml`):

   ```yaml
   render_sandbox: true
   render_sandbox_user: halostat-render
   render_sandbox_group: halostat-render
   ```

   What to check afterward is a real privilege drop, not just that
   compilation still succeeds: a template that would behave
   differently under the two accounts is the test, for instance a
   `salt['cmd.run']('id -un')`-style check is the wrong shape (`cmd`
   runs in the parent, not the sandbox, by SPEC 25.5's own division) —
   what proves the drop is the render *process's* own euid while a
   compile is in flight (`ps -o user= -p <pid>` against the child PID
   the node logs), or a pillar SLS file only `halostat-render` (not root)
   can read after a deliberately wrong ownership, which should refuse
   under the sandbox and would not without it.
9. **Node evidence and detached signing** (§6). Supply chain, and it
   matters more now that the thing being supplied runs everything.

   **Node evidence is done, 2026-09-23** (DIVERGENCE 5.127).
   `internal/nodeevidence` is the hash-chained record; the node writes a
   record for every job it accepts, refuses and finishes, for every
   extension bundle that changes, and for the configuration in effect at
   each start; `halostat-node verify-evidence` checks it and `doctor`
   reports whether it is being kept at all. Demonstrated with a hub and a
   node as real processes, including a restart and two kinds of
   tampering, because `connect` is the only path that opens the chain and
   no unit test reaches it.

   It found the defect the item was worth doing for: **the job message
   carried no principal.** SPEC 25.7 requires the record to name who
   asked, the hub has kept `submitter` and `on_behalf_of` on the job
   record since the audit trail was written, and `messageFor` sent
   neither — so a node's own account of what it ran could say only that a
   hub had asked. Both are on the wire now, recorded as *claimed*,
   because the comparison with the hub's copy is the whole value and a
   field that read as fact would be believed as one.

   **Detached job signing is done too, the same day** (DIVERGENCE
   5.128). `internal/jobsign` signs and verifies, `halostat-hub keys signer
   create` makes the key, `halostat-hub run --sign-key` signs, and
   `require_job_signature` takes SPEC 25.6's per-function-class form —
   `[arbitrary_code, state]` is the recommendation and it works. Both
   settings are out of `UnreadKeys`. Demonstrated on real processes:
   unsigned refused, signed accepted, an untrusted key refused, and the
   per-class rule letting `test.ping` through while refusing `cmd.run`.

   It found the thing worth finding, which SPEC does not ask for: **a
   signature that covers the target is worth nothing unless the node
   checks the target against itself.** The hub chooses who a job is
   written to, so without that check a signed job for one host is equally
   good delivered to every other, and the section's own promise does not
   hold. A node evaluates it now, and a nodegroup target — which a node
   cannot resolve — is refused rather than waved through.

   **What is left on this item**, and it is the same shape at both ends:
   ~~nothing anchors an evidence head hash off the node~~ (done, below),
   and nothing has produced a signature from a hardware token or a KMS. Orchestration is
   not signed, and the bridged `signer` extension SPEC 25.6 mentions is
   not built. Those four are the remainder; the mechanism is in.

   ~~The bridged `signer` extension~~ is **done**: `internal/extsigner`
   bridges it the way `internal/extpillar` bridges `pillar`, and
   `cmd/halostat-ext-signer-local` is the reference implementation,
   demonstrated end to end as a real subprocess signing a real digest a
   real `jobsign.Verify` accepts (DIVERGENCE 5.170). It is explicitly not
   a hardware token or a KMS — this project has access to neither — so
   it proves the bridge protocol rather than closing "a signature from a
   hardware token or a KMS" above; that remainder needs an actual one to
   write `handle` against.

   **The remaining three collapse to two.** Looking for where to attach
   an orchestration's signature (DIVERGENCE 5.169) found that "orchestration
   is not signed" and "the bridged signer extension is not built" were
   never independent: SPEC 25.6's own field list — `jid`, target,
   function, arguments, environment, expiry, the exact shape
   `jobsign.Payload` already is — is chosen by an offline signer *before*
   the hub sees the request (`cmd/halostat-hub/run.go`'s `signJob` mints the
   `jid` client-side, for exactly that reason), and an orchestration
   step's target and job `jid` are both decided by the hub itself,
   mid-run, compiling against its own pillar and dispatching against its
   own clock. An external signer cannot sign a `Payload` it has not seen.
   Closing orchestration signing for real needs the *live* half of what
   this item just built — the bridge calling out per step, at dispatch
   time, rather than an operator signing ahead of a submission — or a
   pre-approved-plan workflow neither SPEC.md nor this plan specifies. A
   hub-held key that signs its own orchestration's steps would make
   `require_job_signature` pass mechanically without delivering the
   property signing exists for: a compromised hub could sign anything it
   liked for itself. So what remains is ~~the evidence-head anchor, and~~
   a real hardware-token or KMS-backed signer behind the bridge that now
   exists — which is also what orchestration signing needs, once the hub
   itself calls it per step rather than an operator calling it once per
   submission.

   ~~The evidence-head anchor~~ is **done, 2026-10-06** (DIVERGENCE
   5.229). A node reports its head to `POST /v1/evidence/anchor` when its
   stream opens and after each job; the hub files it in
   `<state_dir>/evidence-anchors/<node>.jsonl` and answers with a receipt
   signed by the enrollment CA's key, which the node files in its own
   chain. `halostat-node verify-evidence --anchors` then catches a chain
   rewritten after it was reported, and a hub that dropped a line it
   signed for. Each node's reports are rate-limited at the hub (5.231).
   It does not cover records written after the last accepted report, or
   a node and hub compromised together.

   Running it found four more things, each a ledger entry: a hub that
   stopped mid-append left a torn last line that locked the node out
   until the file was edited (5.234); the conflict alert would have missed
   the first conflict (5.235); a receipt arriving as the agent stopped was
   counted as a lost record, which pages `HalostatNodeEvidenceNotWritten`
   on a clean shutdown (5.237); and a node whose evidence log failed to
   open was silent to every evidence alert, which `halostat_node_evidence_log_open`
   and `HalostatNodeEvidenceNotKept` now report (5.238). Seen on the
   production hub and beastie's node: anchors accepted, a receipt filed
   after a real `test.ping`, no conflicts.

   **Action for the hardware/KMS signer:** access to one real signer —
   a PIV/YubiKey with a P-256 or P-384 slot, or a cloud KMS (AWS KMS,
   GCP Cloud KMS, both support ECDSA P-256) with a key an account can
   invoke `Sign` on. Write a new `handle` for
   `cmd/halostat-ext-signer-local`'s shape (or a new
   `cmd/halostat-ext-signer-<kms>` binary) implementing `sign`/
   `public_key` against that service instead of a local PEM file
   — `internal/extsigner.Bridged` and `--sign-extension` need no change
   at all, since they already speak the generic protocol.
   ~~This action~~ is **done for AWS KMS, 2026-10-10** (DIVERGENCE
   5.276): `cmd/halostat-ext-signer-kms` is a `handle` over
   `internal/awskms`, the client release signing built, with its own key
   (`alias/halostat-jobs`), not the release key. A node with
   `require_job_signature` and that key's public half in
   `job_signer_keys` refused an unsigned `test.ping` and ran the one the
   extension signed through KMS. A PIV/YubiKey signer is still unwritten,
   and needed only by an estate that wants one. **Example**
   once one exists:

   ```sh
   halostat-hub run '*' state.apply --sign-extension ./halostat-ext-signer-kms
   ```

   **Orchestration signing is built** as a plan of pre-signed jobs
   (DIVERGENCE 5.710, issue 765), not as a call per step, because a
   signer the hub can call signs whatever the hub sends it. What is left
   is driving a plan through the KMS signer on a lab node:

   ```sh
   halostat-hub orch plan my-orchestration.deploy --tree ~/estate/state \
       --sign-extension ./halostat-ext-signer-kms --out deploy.plan.json
   halostat-hub orch run my-orchestration.deploy --plan deploy.plan.json
   ```

**Demoted, with the reason**

10. **Packaging** (§3.5) — was fifth, on the argument that the fleet
   needs a way to deploy. It has one. `make install` is FreeBSD-aware
   already: rc.d service files, `pw useradd` in its own error message.
   If any of SPEC 27.2 is built for this fleet it is a **FreeBSD port or
   pkg** rather than a `.deb`, and neither ranks above `make install`
   continuing to work. The reproducible-build half is done regardless.
11. **The Debian and Ubuntu row** (§2.3) — was first, through three
   revisions. ~~`pro`~~ is **done**: seven exec functions (`version`,
   `status`, `is_attached`, `attach`, `detach`, `enable`, `disable`), no
   state, reads run for real against this fleet's own Ubuntu Pro-attached
   development host. The design question that had blocked it is answered:
   a Pro-enabled FIPS node and a `GOFIPS140` build are **two** claims and
   both are required, which is what `doctor`'s FIPS check already says
   out loud, and `pro.status`'s per-service `fips`/`fips-updates` entry is
   where the first of those two claims now answers for itself. The
   mutating quarter — `attach`/`detach`/`enable`/`disable` — shipped
   `Assumed` on purpose: each changes what a real host is entitled to
   install and patch, and this project's only Ubuntu Pro-attached host
   is the one the suite runs on. DIVERGENCE 5.168.

   ~~`enable`/`disable`~~ are **`Hardware`, since** (DIVERGENCE 5.171):
   this project's own Ubuntu Pro-attached development host is not
   critical, by its operator's own word, and `usg` toggled off and back
   by hand and then by a gated live test cost nothing to try. `attach`
   and `detach` stay `Assumed` — detaching this host loses its
   subscription until someone reattaches it with the token only an
   operator holds, which is a cost worth naming rather than spending on
   the strength of "why not". `make release-gate` is green again; `pro`
   was the only module holding it red.

   **Action for `attach`/`detach`:** a second Ubuntu host (or this one
   again, later) with a spare contract token — a fresh free personal
   subscription costs nothing to generate at
   `ubuntu.com/pro/dashboard` and does not touch the token already
   attached here. `pro` has no state yet -- SPEC 15.5 names one, and it
   is one of §2.2's two missing states -- so for now the state layer's
   path to it is `module.run`, the same bridge DIVERGENCE 5.167 fixed the
   argument pass-through on this session:

   ```yaml
   attach-pro:
     module.run:
       - name: pro.attach
       - token: {{ pillar['pro_contract_token'] }}
       - no_auto_enable: false

   # later, to prove the reverse direction too
   detach-pro:
     module.run:
       - name: pro.detach
   ```

   Run each once by hand first (`halostat-node call pro.attach
   token=...`), the way `enable`/`disable` were, before trusting a
   state wrapping it — `TestModuleRunPassesTopLevelKwargs` proves the
   plumbing, not that `pro.attach` itself does what its doc comment
   says on a real contract.

   **`debbuild` remains, on one host,** and is worth less than it was
   when the estate was imagined to be Ubuntu. **Action:** this host
   already has `dpkg-buildpackage`/`dpkg-source` (via `build-essential`)
   but not `devscripts`, `debhelper` or `lintian`, which Salt's own
   `debbuild` module wraps — `sudo apt install devscripts debhelper
   lintian` and write the module against a small real source package
   (`apt source hello` is a reasonable, tiny, non-controversial choice)
   rather than a fixture. **Example**, once built:

   ```yaml
   build-hello-deb:
     module.run:
       - name: debbuild.build
       - runas: builder
       - tgt: /home/builder/hello-2.10
   ```
12. **The Common Linux row** (§2.3) — was eleven modules and is now
    none: `authselect`, the last, was built once the lab had RHEL-family
    hosts (5.173). ~~`pam`, `quota` and `openssl_cert`~~ are **done**, taken
    first for the reason this item gave: they are the three that mean
    something on FreeBSD, which is four hosts of five. DIVERGENCE
    5.47-5.49. ~~`lvm`~~, ~~`iptables`~~ and ~~`nftables`~~ are **done**
    too, the next three, each closing a 15.5 state as well. `lvm`: the
    JSON report, grow-not-shrink, a loopback live leg on this fleet's
    Ubuntu host (5.50). `iptables` and `nftables`: idempotence from
    `iptables -C` and from nft comment tags respectively, `flush`
    guards on both, and live tests that run inside an **unprivileged
    network namespace** so nothing touches the host firewall and they
    need no CI gate — so both are `hardware` (5.51). All three are off
    the release gate. `iptables`/`nftables` are deliberately not
    `firewall` providers; §2.2's "reshapes the interface" prediction was
    the same one `pf` disproved.

    Two of the three cost more thought than the count suggests, and both
    lessons generalise. `pam` has **two include mechanisms** that are not
    spellings of each other — Debian's untyped `@include` and the typed
    `include` the BSDs and RHEL use — so a reader written on either
    platform reports a truncated chain on the other. And Linux's
    `repquota` report is **genuinely ambiguous**: a blank grace column
    means a row has six to eight numbers depending on the state of the
    filesystem, and a grace under an hour prints as a bare number, so no
    rule recovers which column is missing. That one is refused rather
    than guessed at, and Linux is read through `-O csv` instead.

    `openssl_cert` came out at `hardware` on the first afternoon, which
    is unusual here and worth naming: its mutating path writes a file it
    is told to write, in a directory a test owns, needing no root and no
    network — so the round trip through the real tool costs a
    `t.TempDir()` and runs wherever the suite does. It found a defect
    that way, an unreadable trust file being reported as an untrusted
    certificate.

    ~~`journald`~~ is **done**. The design note resolved pragmatically:
    the literal "native export protocol over a socket" is unreachable
    without a dependency (no cgo read API; the varlink socket only does
    rotate/flush/sync; compressed data objects need LZ4/XZ/ZSTD), so
    reads go through `journalctl -o json` — the `jls --libxo=json`
    precedent, a machine format not the aligned columns SPEC objects to
    — and the *control* verbs really do go over journald's varlink
    socket, through a new ~130-line `internal/varlink`. Both halves
    driven against real systemd 255. DIVERGENCE 5.52.

    ~~`mdadm`~~ is **done**, exec-only: 13 functions over `mdadm
    --detail` (parsed as `Label : Value` + a member table) and
    `/proc/mdstat` (the resync/recovery/reshape progress, the way
    `zpool status` reads a scrub). `create` refuses an existing array
    or a member that already carries an md superblock without `force`.
    A loopback live leg on this fleet's Ubuntu host built a RAID1 with
    a spare and ran fail/remove/add/save_config/stop against it.
    DIVERGENCE 5.53.

    ~~`modprobe`~~ and ~~`udev`~~ are **done**, both exec-only and both
    small: `modprobe` (10 functions) parses `/proc/modules` and
    `modinfo` directly and persists across the two files the kernel
    actually reads — a bare name in `/etc/modules-load.d` for "load at
    boot" and a `denylist-<name>.conf` in `/etc/modprobe.d` for "never
    load", the latter still spelled the old way inside the file because
    that is modprobe.conf(5)'s own directive; `udev` (6 functions)
    reads `udevadm info --export`/`--export-db` and can `trigger`/
    `settle`/`reload_rules`. Both driven against a real kernel and udev
    on this fleet's Ubuntu host, the mutating halves gated on root.
    DIVERGENCE 5.54.

    That closes eleven of the Common Linux row's twelve. **`authselect`
    was left pending, deliberately, not built from documentation** --
    and was built once there was a machine: see item 14 and DIVERGENCE
    5.173. It
    is Fedora/RHEL 8+ only in reality, whatever row SPEC 15.3 files it
    under; Debian and Ubuntu manage PAM through `pam-auth-update`,
    which `pam`'s own module already handles, and this project has no
    RHEL host to verify authselect against. It waits for the same
    reason `subscription_manager` still does — shipping
    fixtures for a tool nobody here has run is exactly the mistake
    DIVERGENCE 5.31 found and this document keeps citing. Items 14-19
    below say exactly what machine closes each.
13. Deepening the Salt differential to compare applied results (§3.4).
    See above: it guards a translation that has already happened.

**Blocked on platform access**, as these were written — nothing here
was unbuilt because it was skipped; each was waiting on a machine this
project had never had. Most have since had one, and items 15-19 are
done; what is left of item 14 is `subscription_manager`, which waits on a
RHEL subscription rather than a machine. The pattern items 1-13 set holds: don't ship a fixture for a
tool nobody has run against it (DIVERGENCE 5.31).

**The next four used to say "get a host". The hosts exist.**
`contrib/tofu` raises seven Linux distributions and FreeBSD 14 and 15 on
demand, all of them passing a full sweep, so RHEL 9, Alma 8, Alpine and
openSUSE are a `make lab-up` away and the work is now writing the
modules rather than acquiring the machine. What none of them is, is
arm64: Vultr sells none, so that half of tier 1 stays with `ref-salt1`.

14. **A RHEL or Fedora 8+ host.** ~~`authselect`~~ is **done**
    (DIVERGENCE 5.173): eight functions, `hardware`, driven as root on
    Rocky Linux 9.8 and AlmaLinux 8.10 from the lab -- both of which
    ship authselect 1.2.6, so no 1.3+ feature (`opt-out`) was built.
    What is left is the RHEL row's own seven — `yumpkg`, `dnfpkg`, `rpm`, `firewalld`,
    `subscription_manager`, `dnf_module`, `chattr` (§2.3, all seven
    unbuilt, not merely unverified, when this item was written; `rpm`,
    `chattr`, `dnf_module` and `firewalld` since built, below) — and lets the `pkg` module's
    dnf/yum provider be run for the first time. **It has been since**:
    the four `pkg` states through the conformance harness in the lab,
    where `pkg.installed` did not work until that run (DIVERGENCE 5.157),
    and again in CI's `rpm` legs on Rocky 9.8 and AlmaLinux 8.10 (5.178);
    file ownership was fixed from what the lab printed (5.177). Not
    evidenced anywhere: `pkg.hold` through the `versionlock` plugin and
    repository listing on dnf, and `upgrade` (evidence.go's `pkg` note).

    ~~`rpm`~~ and ~~`chattr`~~ are **done** (DIVERGENCE 5.172), both
    written against what the real tools printed on a Rocky Linux 9.8 and
    an AlmaLinux 8.10 lab instance, which differ where it matters:
    lsattr's column is 20 characters on one and 22 on the other, and
    rpm's own Lua `rpm.vercmp` compares raw versions on 4.14.3 and EVRs
    on 4.16.1.3. `rpm` is read-only (`Captured`); `chattr` set and
    cleared `i` and `a` as root on both (`Hardware`).

    ~~`dnf_module`~~ is **done** (DIVERGENCE 5.174), on the same two
    rows: every function run as root against dnf 4.14.0 and 4.7.0,
    reading the host's choices from `/etc/dnf/modules.d` rather than
    the human table, which it reads only for what the repositories
    offer (`Hardware`).

    ~~`firewalld`~~ is **done** (DIVERGENCE 5.175), with a
    `firewalld.present` state: twenty functions under Salt's names,
    driven against throwaway zones on firewalld 1.3.4 and 0.9.11, and
    not a `firewall` provider (`Hardware`). That leaves the row's
    `subscription_manager`, which needs a real RHEL subscription that
    neither lab row has.

    **Action:** `make lab-up` a RHEL 9 or Alma 8 row from
    `contrib/tofu` (already in its distro list, per §7's note above
    that "the hosts exist"); write each module against what the real
    tool prints, the DIVERGENCE 5.31 way, not from `man dnf`. Tear the
    lab down the same session (`make lab-down`) — it bills while it is
    up.

    **Example states, once each module exists**, in roughly the order
    a migrated tree would need them:

    ```yaml
    # pkg's dnf provider — exercised today on apt, never on dnf.
    # hold is its own exec function (pkg.hold(name)), not an
    # `installed` parameter, so a tree reaches it through module.run —
    # and pkg.hold's own argument happens to be named `name` too, the
    # same as module.run's own "which function" argument, so it has to
    # go through `kwargs:` rather than as a bare key. A bare `name:`
    # here can only ever mean "call pkg.hold"; DIVERGENCE 5.167 fixed
    # module.run to forward a bare key at all, but this collision is
    # exactly why the nested form still exists.
    httpd:
      pkg.installed: []

    pin-httpd:
      module.run:
        - name: pkg.hold
        - kwargs:
            name: httpd   # dnf's versionlock plugin, per DIVERGENCE §2.5

    # firewalld — a zone and a service, the way an estate's own
    # tree is likely to have written it under Salt. Built (DIVERGENCE
    # 5.175), with one difference from Salt: `default: true` is
    # checked, not set. This example itself was never applied -- it
    # changes `public`, which on the lab hosts carries the SSH session;
    # the state was driven against throwaway zones. Naming a zone that
    # is not the default fails and
    # prints the `firewall-cmd --set-default-zone` that would make it
    # so, because changing the default zone moves every interface
    # without one of its own -- on the lab hosts, the SSH session's.
    public-http:
      firewalld.present:
        - name: public
        - services: [http, https]
        - default: true

    # subscription_manager — attach and enable a repo, the RHEL
    # analogue of pro.attach/enable this project just drove for real
    # on Ubuntu
    rhel-subscription:
      module.run:
        - name: subscription_manager.register
        - activationkey: my-activation-key
        - org: my-org-id

    # dnf_module — built (DIVERGENCE 5.174). SPEC 15.5 names no state
    # for it, so a stream choice goes through module.run; `enable`
    # of an already-enabled stream is a no-op, and of a different one
    # is refused by dnf -- use switch_to for that. The functions were
    # driven on the lab hosts; this state, through module.run, was not.
    nginx-stream:
      module.run:
        - name: dnf_module.enable
        - modules: [nginx:1.24]

    # authselect — a profile selection, which is the whole module.
    # Built (DIVERGENCE 5.173): the argument is `features`, authselect's
    # own word, not the `options` this example first guessed. The
    # select itself was run on AlmaLinux 8 through halostat-node call.
    sssd-auth:
      module.run:
        - name: authselect.select
        - profile: sssd
        - features: [with-mkhomedir]
    ```

    `firewalld` is done: `firewalld.present` and twenty exec functions,
    Hardware on both lab distributions (DIVERGENCE 5.175), as are
    `authselect` and `dnf_module`. The `subscription_manager` state
    above is still aspirational until its module is written —
    it is Salt's own real argument shape for that module, given
    as the target rather than invented, so whoever builds the module
    is writing to a known usage rather than guessing one from a man
    page and then guessing again at the state that wraps it.
15. ~~**A SUSE host.**~~ — **done, 2026-09-30**, on the lab's openSUSE
    Leap 16.0 (zypper 1.14.101). `pkg` has a zypper provider and
    `zypperpkg` is its alias, like `dnfpkg` (DIVERGENCE 5.176). Every
    fixture was captured on that machine, and what it taught is mostly
    exit codes: 106 means one repository was skipped *and the install
    happened*, 104 is an answer for a search and a failure for an
    install, and a pin below the installed version is a silent exit 0
    without `--oldpackage`. Not covered: `pkg.upgrade` (a whole-system
    update), repository priorities, SLES. What follows is the item as
    it was written.

    Closes `zypperpkg`, the SUSE row's one missing
    module (§2.3) — nothing built yet, not merely unverified, since
    this project has never had a SUSE machine to write it against.

    **Action:** `make lab-up` an openSUSE row (also already in
    `contrib/tofu`'s distro list); write `zypperpkg` against real
    `zypper` output the same way `pkg`'s apt provider was written
    against real `apt`/`dpkg-query`.

    **Example**, once built:

    ```yaml
    vim:
      pkg.installed:
        - refresh: true   # zypper refresh before the install
    ```
16. ~~**An Alpine host.**~~ — **done, 2026-09-18**, on the lab's Alpine
    row (3.24, kernel 6.18), and it was two jobs rather than one.

    The `service` module's **openrc provider did not exist**, though
    SPEC 15.2 has always listed it. What an Alpine node got instead was
    decided by a detail of the machine: OpenRC keeps its scripts in
    /etc/init.d and ships a `service` shim, so the *sysvinit* provider
    matched and half worked — start and stop through the shim, and a
    boot state that could not work at all, since `chkconfig`,
    `update-rc.d` and `/etc/rc3.d` are none of them there. The new
    provider is asked before sysvinit, and the live test asserts both
    that sysvinit matches the host and that it is not what gets picked.

    The `pkg` module's **apk provider ran for the first time**: install,
    `list_pkgs`, `version`, `file_list` — the owner capability's first
    run anywhere — and remove, each checked against apk itself. Not
    covered there: `list_upgrades` parsed an empty answer because the
    instance had nothing to upgrade, and `pkg.upgrade` was not run.

    DIVERGENCE 5.124. Two of that day's three test defects were the
    test's own assumptions rather than the module's behaviour, which is
    the shape the Debian container's first run recorded.
17. ~~**A non-systemd Linux with sysvinit**~~ — **done 2026-09-19**, and
    the row had to be made rather than chosen: there is no Devuan in
    Vultr's catalogue, so `debian13sysv` is the same Debian 13 image as
    `debian13`, converted with `sysvinit-core` at first boot and
    rebooted into it. The two rows differ in PID 1 and nothing else.
    **All four `service` providers have now been driven on a machine
    that uses them.**

    The provider's own arc passed first time. What the machine found was
    two things around it:

    - **The boot state was read from the wrong runlevel.** Debian boots
      to 2 and the provider asked `/etc/rc3.d`, so a service declaring
      `Default-Start: 2` — which has a link in rc2.d and nowhere else —
      read as not starting at boot when it does. Fixed; the runlevel is
      asked now. DIVERGENCE 5.126.
    - **Two tests took `systemctl`'s presence for systemd running**, and
      one of them was in the *unit* suite: `go test ./...` failed on any
      sysvinit Linux. A converted Debian keeps every systemd binary and
      changes only PID 1, which is the case the module itself always
      handled and no machine had been able to contradict.

    That second pair is the row's real yield, and the argument for the
    lab in one line: the suite's assumptions are only visible on a
    machine that violates them.

18. ~~**A Mac that writes preferences, with a CI leg that is one.**~~ —
    **done**, and in that order: a real Mac closed six modules by hand,
    and then `fleet.yml` gained a `macos` leg so they stay closed. The
    leg is a hosted `macos-15` runner, which is a better machine for
    this than any Mac somebody owns — these tests create an account,
    rewrite a power policy and import into the System keychain, and what
    that needs is root on a machine whose state nobody depends on
    afterwards. It is also already paid for, and cannot be forgotten and
    left billing.

    It found `RunAs` broken on its first run (5.120) and demonstrated
    `mac_softwareupdate` on its second (5.121). See item 5.

    ~~**What it does not close:** the `service` module's launchd
    provider, which this item also claimed.~~ **Closed on 2026-09-18**
    by item 19b, on this leg, and it found a restart that reported
    success while the service was down (DIVERGENCE 5.122). The
    prediction in this paragraph held exactly: `mac_service` is an alias
    rather than an exercise of that provider, and nothing had reached
    it.

19. ~~**A Linux host with a FIPS kernel, and one hardened to CIS Level
    2.**~~ — **mostly done.** It was the newest item here and the one
    with the most behind it, because an estate that would actually run
    this is Ubuntu LTS with a FIPS kernel from a vendor channel, and
    everything below was a claim this project had made against a machine
    of a different shape. One host turned out to be all of those shapes
    at once: Ubuntu 22.04 on **arm64**, kernel `5.15.0-1114-aws-fips`
    with `fips_enabled` reading 1, `/tmp`, `/var/tmp`, `/var/log` and
    `/var/log/audit` each on their own partition mounted
    `nodev,nosuid,noexec`, systemd 249, netplan 0.107.1, apparmor-utils
    3.0.4. DIVERGENCE 5.83.

    The most useful thing on it was not on this list at all. The host
    also ran **Salt**, so the grains could be compared against the
    reference implementation for the first time — 53 grains in common,
    17 disagreeing, **13 defects**, including an `osarch` that had been
    reporting the CPU's name instead of the package architecture on
    every Debian host since the grain existed, and a `systemd` version
    grain that returned the string `systemd`. SPEC 31's differential
    compares low state and has never compared a grain. DIVERGENCE 5.82.

    - ~~**The FIPS artifacts have been run nowhere**~~ (DIVERGENCE 4.5).
      **Built and run here**, which is the first time any has executed
      anywhere. One host is not the tier 1 matrix and nothing has been
      assessed, but "shipped and never started" is closed.
    - ~~**`doctor`'s FIPS consistency check has never seen a kernel that
      says yes.**~~ **It has now, and it was right.** The branch that
      matters — a compliant kernel under a build that is not one, which
      reads as compliant and is not — reports exactly that and names the
      artifacts to install. No change was needed; what it lacked was a
      witness. §3.2 and DIVERGENCE 5.30.
    - **A vendor's FIPS channel is two claims and the grain reports
      one.** A certified frozen kernel and a patched one from an
      updates channel both write 1 to that file, and for an assessment
      they are different answers. The natural place to say which is the
      `pro` module, built since (item 11): `pro.status` carries the
      client's own `fips` and `fips-updates` service entries. Whether that tells
      the two apart on a FIPS host has not been checked.
    - ~~**Every Linux evidence note was captured on one release.**~~
      **Re-run one LTS older**: systemd 249 rather than 255, netplan
      0.107.1 rather than 1.1.2, apparmor-utils 3.0.4 rather than 4.0.1.
      The suite passes on all three. What that establishes is that none
      of the four readers is broken on the older line — not that each
      was exercised to the same depth as on the newer one.
    - ~~**Linux arm64 compiles and nothing more**~~ (DIVERGENCE 4.5).
      **The suite runs natively on arm64, and so does a hub and a node**
      — both `-fips` artifacts, enrolled, dispatching jobs over mutual
      TLS and compiling the estate's real 603-file tree. That is the row
      SPEC 27.1 reserved for amd64. It found nothing arm64-specific in
      the tree; what it found instead was `cpu_model`, empty on every
      arm64 machine (DIVERGENCE 5.82), and a compiler defect that has
      nothing to do with the architecture: every relative include in
      every `init.sls` resolved one level too high, in states and pillar
      alike, which on a tree that has a same-named file at the parent
      level includes the wrong one silently. DIVERGENCE 5.84.

      The same run leaves an inventory: with the include fixed the tree
      compiles 42 errors down to 33 — 13 unimplemented state arguments,
      2 unbuilt state modules, 2 template gaps, three refusals that are
      three different problems, and the rest configuration. That is the
      real remainder of a migration, measured rather than guessed.

      All three are now built and the tree is at 30. `gid` resolves a
      group name, `opts` takes a list, and `shell` takes both spellings
      because they do not overlap — a boolean is SPEC 15.2's opt-in, a
      path is Salt's, and the named shell is the one that runs the line.
      **And the default is Salt's now too**, which answers SPEC 33's
      third open question and closes half of §6 item 21. The security
      argument for the inversion stands; what it cost was a migration
      that could not start, since every `cmd.run` in an existing tree is
      a shell line. `cmd_default_shell: false` is the hardened setting
      an estate takes *after* converting its call sites, and the audit
      flag is `--no-cmd-default-shell`. DIVERGENCE 5.81.
    - ~~**A CIS Level 2 host will exercise a path that is written and
      unexercised, and probably break it.**~~ **The refusal is built**,
      which is the half that needed no such host. The agentless mode
      caches the pushed binary under `/var/tmp/halostat-thin` and executes
      it there, and hardening benchmarks commonly mount `/var/tmp`
      `noexec`; every step up to the last one succeeds on such a host,
      so what an operator used to get was "Permission denied" about a
      binary installed successfully a moment earlier. The staging
      directory is now proved rather than assumed: the same script that
      creates it writes a probe, runs it, and removes it, and a target
      that will not execute is refused by name with `noexec` and
      `thin_dir` in the message. It is the check `OpenNodeCache` already
      makes for itself, asked about execution rather than about writing,
      and it costs no extra round trip. DIVERGENCE 5.60. **What still
      needs the host is the demonstration**: the script is exercised
      against a real `/bin/sh` and a real directory, and no `noexec`
      mount has ever refused it, because making one needs root on a
      hardened machine.

    **What is left on this item** is the half a single machine cannot
    give. A vendor's FIPS channel is still two claims where the grain
    reports one — a certified frozen kernel and a patched one from an
    updates channel both write 1 to that file, and saying which is what
    the `pro` module's `fips`/`fips-updates` entries are for (item 11),
    which no FIPS host has been asked yet. And this was one
    CIS-hardened host rather than a benchmark run: the partition layout
    is the control that bit, and the rest of Level 2 is untested.

    **One module is genuinely broken on a FIPS host.** `openssl_cert`'s
    PKCS#12 pair, in both directions: the bundle's MAC is keyed by
    PKCS12KDF, which is not an approved derivation and is absent from
    OpenSSL 3's FIPS provider, so such a host can neither build one nor
    verify one — not even on a bundle it just wrote. Both functions now
    refuse with a message that names FIPS and the opt-out, rather than
    passing openssl's "no PKCS12KDF support?" through unexplained.
    DIVERGENCE 5.83.

    **One thing found here belongs to no platform.** GnuPG cannot
    *encrypt* on a FIPS host — libgcrypt refuses the cipher GnuPG picks
    from a recipient key's preferences and gpg aborts — which is not
    halostat's defect, and is not in halostat's path either, since SPEC
    12.6's renderer only decrypts. It was in four test *fixtures*, and
    those now force an approved cipher. Underneath it was a real one:
    `internal/render` generated a fresh OpenPGP key per test, which
    costs two minutes each here, and the package ran past Go's
    ten-minute timeout and failed the suite — reported as a timeout,
    which says nothing about gpg. One keyring per package now, under a
    deadline, so a machine where gpg cannot be driven skips with a
    reason instead of hanging. DIVERGENCE 5.83.

**Opened by the work of 2026-09-17/18, and small**

These are not phases. They are the loose ends of a day that closed the
release gate, listed because each one is cheap and each one is a thing
somebody would otherwise rediscover.

19a. ~~**Find out what kills the `extpillar` extension.**~~ — **done,
    2026-09-18, and the wait-and-read worked exactly as this item said
    it would.** The next occurrence named the cause, on a `fips-test`
    leg of an unrelated pull request:

        runtime: failed to create new OS thread (have 5 already; errno=11)
        fatal error: newosproc

    `RLIMIT_NPROC` is **per real UID, not per process**. The default
    sandbox's `Processes: 32`, handed to an extension sharing the
    agent's identity, bounded the whole account — so the extension died
    at whatever moment the rest of the machine was busy, which is
    exactly the intermittency nobody could reproduce. Sixty local runs
    could not, because this development host is idle.

    The limit is applied now only to an extension with an account of its
    own. DIVERGENCE 5.125.

    **Two lessons rather than one.** The first is that the diagnostic
    was worth more than the investigation: three commits spent on a
    stderr tail (5.104) paid for an answer nobody could find by looking.
    The second is that the first test written for the fix **passed on
    the break branch** — it held threads and then asked only whether the
    extension could still answer, which the echo extension can. A
    reproduction that reproduces nothing reads as evidence and is worse
    than none.

19b. ~~**The `service` module's launchd, sysvinit and openrc
    providers.**~~ — **done.** Three inits, none ever run when this was
    written; all three driven within two days, each on the machine that
    uses it. ~~**launchd**~~ is **done**, on the
    `macos` leg, and it found the defect this item was ranked for: a
    restart that reported success while launchd had only *scheduled* the
    respawn, leaving the service down for the ten seconds launchd
    throttles a respawn by. The provider now waits on launchd's own
    spawn counter, which is what the systemd provider has done with
    `JobRemoved` since it was written. DIVERGENCE 5.122.

    Two things that item is worth carrying. The **first run passed** —
    six green tests, one of them 10.19 seconds against a ten-second
    deadline — and the pass was the finding: a bound somebody guessed
    hid a measurement worth having. And the useful assertion was not
    "the job is running afterwards" but **"the job is running when the
    call returns"**, which is the assertion the systemd test already
    made and the one nothing else here would have caught.

    ~~openrc still needs the lab's Alpine row (16)~~ — **done the same
    day** (item 16, DIVERGENCE 5.124), and the provider had to be
    written before it could be run. ~~**sysvinit is the one left**~~ —
    **done 2026-09-19** on a lab row that had to be built rather than
    chosen (item 17, DIVERGENCE 5.126). **This item is closed: all four
    providers have been driven.** ~~What launchd leaves open
    is its `gui/` and `user/` domains~~ -- the console user's `gui/`
    domain is **done** (DIVERGENCE 5.150): a label the system domain does
    not have is found and driven there. The `user/` domain, and agents
    whose plist is on disk but not loaded, are still open.

19c. ~~**A FreeBSD row for `fleetcheck`, or an honest note that there
    is not one.**~~ — **done**, and the answer is the second thing
    written down and the first thing closed somewhere else. `fleetcheck`
    stays Debian: its container is a real Debian with real dpkg, and
    there is no FreeBSD container to make a row from. **FreeBSD's row is
    the `freebsd` leg of `fleet.yml`**, which now drives the whole live
    suite as root rather than `hostname` and `sysctl` alone.

    **38 live tests run there where six did**, and the gap was not
    missing code: `quota` on real UFS, `swap`, `sudo`, `ps`, the process
    beacons, `at` and `tmpfs` were all written and ran automatically
    nowhere. Two more were closed by making the test bring what a stock
    machine lacks — `jail` skipped on all five for want of an
    `/etc/jail.conf`, and `acl`'s NFSv4 round trip skipped because
    `t.TempDir()` is only ZFS on one host in the world — and the rc
    provider, which `evidence.go` said "still only reads", was driven
    for the first time. DIVERGENCE 5.123.

    It found a defect of the worst shape immediately: `service.start` on
    a service rc.conf has not enabled **did nothing and reported
    success**, because rc.subr refuses a disabled service by exiting 0.
    `service.dead` had it in the other direction.

    Still uncovered automatically, and named rather than implied: `pf`
    (it manages a real firewall, which is why it is not in an unattended
    suite) and `zfs` (its own `make zfscheck`). ~~`pkg`'s pkgng
    provider~~ is driven on the same leg now: all four `pkg` states
    through the conformance harness, as root (evidence.go's `pkg` note).

19d. **`extconform` keeps only a head.** The bridge now keeps both ends
    of an extension's stderr; `internal/extconform` keeps the first
    twenty lines and no tail, which is the right end for a fatal and the
    wrong one for an extension that logs its way to a quiet death. Left
    deliberately, noted here so it is a decision rather than drift.

19e. ~~**`internal/pki` does not use `internal/fileperm`**~~ — **done**
    (DIVERGENCE 5.161). `Ensure` and `WriteKey` go through `fileperm` now, so
    the CA private key and the directory holding it are access-control
    restricted on Windows as well as on unix, and the package's own sentence
    about 0600 and 0700 is kept on both platforms rather than one.

    Two things learnt rather than assumed. The assertion that bites on every
    platform is the **pre-existing** directory: `MkdirAll` on one that exists
    returns nil and changes nothing, so a 0777 directory made by hand stayed
    0777. And removing `fileperm.ApplyFile` from `WriteKey` leaves the suite
    green on FreeBSD — measured — so the `test (windows-2022)` leg is the only
    witness that half has, and the test says so in its own words.

    **The sweep this row asked for is done** (DIVERGENCE 5.164), and the twelve
    it counted was wrong: it was **fifty-one calls in thirty-one files**, and the
    seventeen the greps missed were found by the audit written to hold the rule
    afterwards rather than by a third grep. All of them go through
    `fileperm.MkdirAll`, `fileperm.WriteFile` or `fileperm.OpenFile` now, and
    `nocreates_test.go` fails the build on a fifty-second.

    The judgement that row expected to differ per site did not: in every one the
    mode said "only this account" and the platform discarded it. What did need
    judgement was the opposite direction — the helpers must not *widen* a
    permission somebody chose, which two tests in other packages caught within
    minutes of the first version.

19f. ~~**Nine direct `os.Rename` calls outside `atomicfile`.**~~ — **done**
    (DIVERGENCE 5.165), and the judgement this row expected to make eight times
    turned out to be one judgement. On unix `atomicfile.Rename` *is*
    `os.Rename` — one line — so the conversion changes nothing on any platform
    this estate runs on. On Windows it waits up to two seconds for the two
    sharing errors that mean "somebody has the destination open", and returns
    the last error unwrapped when the window closes, so the row's worry about a
    retry hiding a conflict does not hold.

    At two of the eight it is a fix rather than a convention. `file.move` and
    `movePath` fall back to a **copy** when the rename fails, so a Windows
    reader holding the destination open for a microsecond turned an atomic move
    into a copy-and-remove — a new inode, hard links lost, no error.

    `norenames_test.go` is the rule now, and the comment on
    `TestNothingElseWritesThroughATempFileAndARename` that said the opposite is
    corrected.

19g. ~~**The unreferenced-symbol sweep is not worth trusting yet.**~~ —
    **done, 2026-10-06** (DIVERGENCE 5.227), with `deadcode`'s call graph
    run per platform rather than a text search. 107 functions are
    unreachable on every platform that builds them. 78 of those are
    called only by tests, mostly test infrastructure. 29 are called by
    nothing: 28 were leftovers and are deleted, and one,
    `config.LoadSaltConfig`, was a missing call and is its own change. The 25
    and the 49 were both wrong, in opposite directions.

19h. ~~**`halostat-hub migrate` does not flag a `user.present` with
    `groups:`**~~ — **done** (DIVERGENCE 5.162). A new category,
    `CatSemantics`, for the class `CatPillarGrain` was the first member of:
    a declaration that is valid here and means something different from
    what it meant in Salt. Review severity, naming the file and the line
    of the `groups:` key, and silent when the declaration already states
    `remove_groups` — either value, because both are the operator having
    decided.

    Found one in this project's own Salt tree, `users.sls:19`, which is the
    measurement rather than a fixture. `docs/from-salt.md` item 5 no longer
    tells the reader to grep.

19i. ~~**Nothing stops a tenth repo-walking audit being written without the
    other-checkout check.**~~ — **done** (DIVERGENCE 5.166), and the tenth was
    already written. `internal/config`'s `TestEveryDeclaredKeyIsReadOrRecorded`
    walked the repository with **no skips at all** — not `vendor`, not
    `testdata`, not `OtherCheckout` — so it could count a configuration key as
    read because another commit's code read it.

    The row asked for a guard and the sweep found more than one fault. Six
    different skip lists across seventeen walkers, so every audit claiming to
    read "the whole tree" read a different tree:
    `TestNothingClaimsADeliveredPhase` read 512 files where the repository has
    484, auditing `golang.org/x/sys` for claims about halostat's delivery phases.
    And two audits were reading `contrib/tofu/.terraform/`, an untracked,
    gitignored provider cache — so they gave different answers here and in CI.

    The root was found five ways: `filepath.Join("..", "..")` in eleven places
    and five byte-identical `go.mod` walkers. A grep found three of the five;
    the audit found the other two.

    `repotree.Walk` and `repotree.Root` are the one way now, with
    `nowalkers_test.go` enforcing both. The row's hard part — that some walks
    are of a `t.TempDir()` and only repository walks need the check — is handled
    by following one assignment to the root and treating a `filepath.Join` with
    extra components as a subtree. One exemption, `buildpolicy.Scan`, because
    SPEC 2.3's lexicon policy deliberately scans more than Go source; and an
    exemption from the walker is not an exemption from `OtherCheckout`, which
    the audit checks.

**Blocked on a decision**

20. ~~Whether FreeBSD belongs in SPEC 27.1 tier 1~~ — **answered
    2026-09-16: it does**, and SPEC 27.1 has moved. It carries 80% of
    production, is four hosts to one, and CI already ran the whole unit
    suite and a functional leg on it — more than tier 2 asks for. §6
    item 12 records the reasoning.
21. ~~The `cmd.run` default~~ (answered: follow Salt, DIVERGENCE 5.81),
    the unplanned modules, a `win_registry` state, and job signing (§6).
22. ~~Whether a follower that falls behind the event bus should stop or
    resume.~~ — **answered in DIVERGENCE 4.12, the day the refusal was
    built**, and this item was not struck when it was. A reactor whose
    offset was pruned resumes at the oldest event the bus still holds,
    because that is the nearest surviving point to where it was; one
    whose offset file is unreadable jumps to the end, because a corrupt
    file says nothing about where it was. The loss is recorded three
    ways: a warning, a `halostat/reactor/lag` event and
    `halostat_events_dropped_total{reason="subscriber_lag"}`. An operator's
    stream gets a 410 instead. `TestChaosAReactorThatFellBehindResumesAtTheOldest`
    holds the reactor half. Stopping instead would be a change to that
    decision, not the answer to an open question.

**Last**

23. ~~The YAML over-acceptance set~~ — **closed, 2026-10-06**
    (DIVERGENCE 5.226). Each of the 15 was put to PyYAML 6.0.3 first:
    two were its dialect, one was a wrong value, and twelve are refused
    now as PyYAML refuses them. Ten suite-valid documents PyYAML also
    refuses moved to deliberate with them. No over-acceptance is left.
    The rest of this item was already done when that was written: the
    six real template gaps closed in DIVERGENCE 5.68, and the regexcompat
    character-class false positive in 5.67. This item had kept listing
    both, and the closing note above repeated it.

---

### 7.1 What the closed items are kept for

**CI** held the top of this list through three revisions, and the cost
of it ranking second was paid three times: two weeks of a package that
did not compile on Linux, a day of a red suite on Windows, and a race
detector that ran when somebody remembered rather than on every change —
which is not often enough to catch a one-in-three race.

**macOS and FreeBSD in CI** was wrong twice before it closed. It said
"neither is a GitHub-hosted runner"; macOS is one and always was, and
the sentence was written about FreeBSD and let macOS ride along
unchecked. Then it said FreeBSD needed "a decision about infrastructure
rather than a morning's work", on the reasoning that emulation would be
too slow to sit in front of a pull request: `test (freebsd)` runs in
**1m44s**, faster than the Windows leg. Between them the two runners
found five defects in a day, and FreeBSD has since found two more that
no other runner did — which reads differently now that FreeBSD is most
of the fleet.

**Tier 3** was the fifth time §1's argument was made. Nothing had ever
built for OpenBSD, NetBSD, Solaris, illumos, or Linux on riscv64,
ppc64le or s390x, so the one tier whose whole promise is "compiles" was
the one tier nothing compiled; four of nine targets failed on the first
attempt. It has since caught a defect within a working day, in
`doctor`'s free-space code. What it does **not** establish is that
anything runs on those seven platforms — which is exactly the claim SPEC
27.1 makes for tier 3, and no more.
