# Runbook: upgrading and rolling back

<!-- abstract: Moving a hub, an API and a fleet of nodes to a new release: verify, read, back up, canary, roll, confirm, and how to go back. -->
<!-- kind: runbook -->
<!-- index: upgrade; downgrade; rollback; version skew; manage.versions; release verification; SHA256SUMS; attestation; CHANGELOG; canary upgrade; halostat-node version; foreign schema; halite.job/1; backwards compatibility; before 1.0; ALPN; restart; zero downtime -->

**Use this runbook to** move the estate to a new release without taking the
fleet out of service, and to go back if the new release misbehaves.

**You will end with** every program on the new version
(`halostat-hub runner manage.versions` shows one version and `mismatched: []`),
a record of what changed, and a rehearsed way back.

## Before you start

- **Expect no backwards compatibility before 1.0.** Until halostat reaches
  version 1.0, a release does not promise to read what an earlier release
  wrote, or to be readable by one. The job cache, event log, key store and
  other files under `state/`, the configuration, and the protocol between
  hub, API and nodes can all change. A release says in `CHANGELOG.md` what
  it breaks; it does not keep the old form working. So plan every upgrade
  as one you can undo only by restoring the backup you take below, and
  finish moving the hub, the API and every node to the new release rather
  than leave the estate mixed for long. The skew rules below say how the
  current releases behave when versions are mixed, not what the next
  release will keep.
- **From halite, read [Upgrading from halite](../upgrading-from-halite.md)
  first.** halostat reads none of the old paths, variables or service names,
  and a hub started before its files are moved makes a new CA.
- **From 0.2.0, read [Upgrading from 0.2.0](../upgrading-from-0.2.0.md)
  first.** Its crypto changes include flag days, and the order that
  page gives is the one that was run; this chapter's says how to replace
  each binary.
- **Read what changed.** The release's section of `CHANGELOG.md` (operator-visible
  changes), the [divergence ledger](../DIVERGENCE.md) entries it cites, and
  `EVIDENCE.md` in the archive (what has and has not been demonstrated for each
  module, so you know which modules in your tree changed status). A change that
  alters what an operator sees is in the changelog; a change to a module's
  behaviour is in the ledger.
- **Know the skew rules**, because they decide how careful the order must be.
  halostat is pre-1.0 and changes, but the project has tested what happens
  across a version boundary and written it down:

  | Situation | Behaviour |
  |---|---|
  | A **newer hub** and **older nodes** | A message type an old node does not know reaches a branch that logs it and carries on; the stream stays open. |
  | A **newer node** and an **older hub** | Nothing rejects unknown fields; a request carrying fields the hub never heard of is accepted and the fields ignored. |
  | **The transport identifier** (ALPN `halite/1`) | The one place skew is fatal. A change to it breaks both directions at once. Expect it to be called out in the release notes as a breaking change. |
  | A **newer API** (or `halostat-hub runner`) and an **older hub** | A hub older than DIVERGENCE 5.713 refuses the `async` argument that `runner state.orchestrate` and `POST /v1/orch` now send. Every orchestration then fails before it runs. Upgrade the hub first (DIVERGENCE 5.717). |
  | **P-256 and P-384 keys**, mixed | A hub from DIVERGENCE 5.789 on makes and certifies only P-384, and refuses a request on a P-256 key. A node of an older build renews on its P-256 key and is refused, so upgrade each node before its next renewal; the hub can go first. A node of this build makes a P-384 key at every renewal. An existing P-256 CA keeps issuing P-384 certificates until `keys rotate-ca` moves it. [Upgrading from 0.2.0](../upgrading-from-0.2.0.md) is the order, run end to end. |
  | A **hub rolled back** over data a newer hub wrote | Records stamped with a schema the old hub does not know are **readable but not writable**: `jobs list` still works, and writes are refused (`ErrForeignRecord`) rather than truncating the record. |

  So **neither upgrade order is forced**, and a rolled-back hub does not
  silently lose fields from the job cache. The tolerance is a tested guarantee,
  but the *safe order* is still hub, then API, then nodes (below).
- **What has been run with release binaries.** The table above is held by
  tests that build one source tree. This is the run with separately built
  releases, on FreeBSD 15.1 amd64, unprivileged, one machine:

  | Step | Hub | Nodes | Result |
  |---|---|---|---|
  | Enrol and converge | 0.2.0 | 0.1.1, 0.2.0, `main` after 0.2.0 | All three enrolled by token, answered `test.version`, and applied a highstate reading pillar, returns recorded |
  | Upgrade the hub | 0.2.0 to `main`, same `state/` and `pki/` | unchanged | The job 0.2.0 recorded was read back by the new hub with its three returns; the next highstate applied on all three |
  | Renew certificates | `main` | each, by `renew --force` | **Every node was cut off until its agent was restarted** (below); after a restart all three converged on the new certificate |
  | Upgrade the nodes | `main` | 0.1.1 and 0.2.0 to `main`, same `state/` | All three reconnected and converged |

  Not run: the API across the upgrade, Linux, a relay, an estate of more than
  three nodes, and a rollback with these binaries.
- **A backup** of `pki/` and `state/` ([chapter 35](35-backup-and-recovery.md))
  from before you start. A rollback is a binary swap; a backup is for when the
  new version has altered the data.
- A **maintenance window** for the hub's restart: the fleet keeps converging by
  its own schedule meanwhile, but dispatch, enrolment and reactions pause for
  the seconds it takes.
- The **new archive**, verified.

## Procedure

### 1. Verify the release

```sh
v=0.2.0; p=linux-amd64
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify halostat-$v-$p.tar.gz --repo halostat/halostat \
    --signer-workflow halostat/halostat/.github/workflows/release.yml \
    --source-ref refs/tags/v$v
openssl dgst -sha384 -verify halostat-release.pub -signature SHA256SUMS.sig SHA256SUMS
openssl pkeyutl -verify -pubin -inkey halostat-release-mldsa87.pub -rawin \
    -in SHA256SUMS -sigfile SHA256SUMS.mldsa87.sig
```

The first checks the digest, the second the build provenance, the third the
maintainers' signature over the whole manifest (`halostat-release.pub`, whose
fingerprint is in `docs/releasing.md`), and the fourth its ML-DSA-87 half
(`halostat-release-mldsa87.pub`, OpenSSL 3.5 or later; from the first release
signed after DIVERGENCE 5.807). An SBOM
(`halostat-$v-$p.cdx.json`, CycloneDX) lists exactly what was linked. A release
is built twice on different runners and the digests must agree before it is
attested, so a mismatch anywhere means do not install.

### 2. Rehearse on something you can lose

Install the new binaries on a spare node and a spare hub (the lab), run the
tree against it with `--test`, and read `EVIDENCE.md` for any module you use
that changed level. Compile the tree with the new `halostat-node`
([chapter 16](16-fleet-operations.md) `check-tree.sh`): a state function whose
arguments changed fails at compile, not at 3 a.m.

### 3. Upgrade the hub

```sh
# on the hub
sudo install -m 0755 halostat-$v-$p/bin/halostat-hub /usr/local/bin/halostat-hub.new
sudo mv /usr/local/bin/halostat-hub /usr/local/bin/halostat-hub.$(date +%F)    # keep the old one
sudo mv /usr/local/bin/halostat-hub.new /usr/local/bin/halostat-hub
halostat-hub version
sudo systemctl restart halostat-hub          # FreeBSD: sudo service halostat_hub restart
```

`install` to a temporary name and `mv` is atomic and keeps the old binary
beside the new, which is your rollback. Also install the **service files** if
the release changed them (`make install-service`, or copy from `service/`), and
`systemctl daemon-reload`. Nodes reconnect on their own, typically within
seconds.

Check at once:

```sh
halostat-hub doctor
halostat-hub runner manage.status
halostat-hub runner manage.versions
```

```
hub: 0.1.0-7-g8ad761ce275b-dirty+8ad761ce275b
nodes:
    0.0.9+abc123abc123:
        - web2.lab
    0.1.0-7-g8ad761ce275b-dirty+8ad761ce275b:
        - db1.lab
        - web1.lab
mismatched:
    - web2.lab
```

That is real output from a lab with one node deliberately left on an older
build (version `0.0.9`): the hub's own version, then each version nodes last
reported with the nodes on it, then `mismatched`, the nodes that differ from
the hub. It is your progress report for the rest of the procedure.

### 4. Upgrade the API

```sh
sudo install -m 0755 halostat-$v-$p/bin/halostat-api /usr/local/bin/halostat-api.new
sudo mv /usr/local/bin/halostat-api.new /usr/local/bin/halostat-api
sudo systemctl restart halostat-api
halostat-api doctor
```

The API reads the policy again whenever it changes, so this restart is not
needed for a policy change. The hub still is.

### 5. Upgrade nodes: canary, then batches

A node's binary is just a file. How you replace it depends on how you ship it:

- **A package or your own deployment tool**: use it.
- **halostat itself**: publish the new binary in the tree and let a state place
  it, then restart the agent *after* the job ends so the restart does not kill
  the job doing it. The example tree (`contrib/examples/tree`, `halostat.node`)
  does exactly this with a deferred restart (`daemon(8)` on FreeBSD,
  `systemd-run --on-active` where systemd runs, and `setsid` with
  `/etc/init.d/halostat-node restart` on OpenRC and sysvinit, chosen by the
  `init` grain). Its README says what has been compiled
  and what has been run. The restart command was run inside a real job on
  Ubuntu 26.04 and FreeBSD 15.1: the job finished and returned `True` first,
  and the node restarted afterwards and came back `up`. On Linux the restart
  came 52 seconds after the job, not 30, because a transient timer has
  systemd's default accuracy of one minute, so read `30` as "between 30 and 90
  seconds". The same restart written directly in the state (`systemctl
  restart` or `service restart`) was run as a control: the hub's `run` never
  returned, and on FreeBSD the node stayed **down**, the rc script saying `could
  not enrol (exit 141); not starting`. **Replacing the binary with the state
  was run on FreeBSD** (jails, a 15.1 node and a 14.5 hub; DIVERGENCE 5.626).
  The state placed a new `halostat-node` (17,088,682 bytes) with `file.managed`
  and restarted the agent with the deferred `daemon(8)` command. The first
  time, it went wrong. The node ran the job and restarted on the new binary.
  The hub refused the return: `/v1/return: the request body: http: request body
  too large`. The return held a line diff of the two binaries, about 60 MB,
  and the limit is 16 MiB. The hub logged nothing for the job, and the
  operator's `halostat-hub run` was still waiting four minutes later. This is
  DIVERGENCE 5.623. It is fixed: a binary file is now reported as `Replace
  binary file`. With the fixed agent on the node, the same state returned in
  one second (`Succeeded: 2 (changed=2)`), the restart ran 30 seconds later,
  and `manage.versions` showed the node on the new build. A return of more than
  16 MiB for any other reason is still lost in the same way. **On Linux, and
  a fleet** (DIVERGENCE 5.708, `main` at `33dc8e21`, Ubuntu 26.04 hub): the
  same state moved a canary (AlmaLinux 8.10) and then five nodes to a new
  binary. The five were on AlmaLinux, Alpine, Debian 13, Debian 13 under
  sysvinit and openSUSE Leap 16.0, run with `--batch 2`. Each returned
  `changed=2` and came back `up` on the new version. Where there is no
  `systemd-run` (OpenRC, sysvinit), the restart was `setsid sh -c 'sleep 30;
  /etc/init.d/halostat-node restart' </dev/null >/dev/null 2>&1 &`. **A batch
  waits for each node's return, not for its deferred restart**, so the five
  jobs took one second and the restarts all fell in the next minute and a half.
  To space restarts in waves, give `--batch-wait` more than 90 seconds (not
  run). Replacing the binary does not replace the unit file, so a change to
  the shipped unit (such as DIVERGENCE 5.709's) needs its own state. **Not
  run:** the hub and the API by a state, and a rollback by a state.
- **By hand**, for a few nodes: the same three commands as the hub, with
  `halostat-node` and `halostat_node`.

Whatever the means, go in the order **one, a few, the rest**:

```sh
# the first node
sudo install -m 0755 halostat-$v-$p/bin/halostat-node /usr/local/bin/halostat-node.new
sudo mv /usr/local/bin/halostat-node.new /usr/local/bin/halostat-node && sudo systemctl restart halostat-node
halostat-hub run web1 test.version
halostat-hub run web1 state.apply --test       # does the new agent agree with the tree?
```

then check `manage.versions`, let it run through a full scheduled highstate
cycle, read `halostat-node doctor`, and only then go wider, in batches with a safe
limit ([chapter 14](14-remote-execution.md)):

```sh
halostat-hub run -N canary state.apply --test
```

A node restarts in seconds and reconnects; a restart does not need a window
unless your obligations make a node's own agent being down for those seconds
matter.

### 6. Confirm

```sh
halostat-hub runner manage.versions
```

```
hub: 0.2.0
nodes:
    0.2.0:
        - db1.lab
        - web1.lab
        - web2.lab
mismatched: []
```

and the metric `halostat_returns_foreign_schema_total` — returns whose schema the
hub does not know, meaning a node is *newer* than it — should be back to zero.
Finally run a fleet rehearsal ([chapter 16](16-fleet-operations.md)): the drift
report should be empty or explained. Write the old and new versions and the
date in your change record.

## Roll back

Rolling back is the same procedure in reverse, and it is cheap because the old
binary is still there:

```sh
sudo mv /usr/local/bin/halostat-hub /usr/local/bin/halostat-hub.failed
sudo mv /usr/local/bin/halostat-hub.2026-10-12 /usr/local/bin/halostat-hub    # the one you kept
sudo systemctl restart halostat-hub
```

**A binary swap is not enough across the `pki/` layout change** (DIVERGENCE
5.836): a hub or node that has started on the new build has moved its files
into `pki/hub/` or `pki/node/`, and an older hub that finds none makes a new
CA and keeps running. Move the files back first, with the command that does
it and cannot get the order wrong on a host that runs both:

```sh
halostat-hub undo-pki-layout --dry-run
halostat-hub undo-pki-layout
```

`halostat-node undo-pki-layout` is the same on a node-only host. Stop the hub
and the node first. [Rolling back](../upgrading-from-0.2.0.md#rolling-back)
has what it prints, the checks, and the by-hand sequences for a build
without it.

Order for a full rollback: nodes you already moved, then the API, then the
hub. Before 1.0, nothing below is a promise (see *Before you start*): read
the changelog of every release you are going back across, and if any of
them changed a format, restore `state/` from the backup. What carries
across when no format changed, and what to expect:

- The **job cache**, event log and key store written by the newer hub are
  **readable** by the older one; any record stamped with a schema the older hub
  does not know is refused for **writing** (so a job record is never silently
  truncated) and reported by name. Looking at history keeps working, with
  one exception: a hub with sharded returns (DIVERGENCE 5.660) files a
  job's returns in subdirectories of its `returns/`, which an older hub
  cannot read. For such a job, the older hub's `jobs show` and
  `jobs missing` fail with `the return at
  returns-are-in-shards-read-by-a-newer-halostat.json is not readable`
  rather than report no returns, and it refuses to update the job
  (schema `halite.job/3`). **A hub from ledger 5.769 on is worse to roll
  back across:** it appends a job's returns to `returns.jsonl` beside
  `job.json`, which an older hub does not read, so for those jobs the older
  hub's `jobs show` reports no returns and `jobs missing` reports every node
  as missing, and nothing says why. The returns are still there; read them
  with `jq . <state_dir>/jobs/<day>/<jid>/returns.jsonl`. `jobs list` still
  lists every job. Jobs created after the rollback are unaffected, and the
  cache expires with `job_cache_retention`.
- **Configuration** that the newer release accepted and the older does not
  read is reported as an unrecognised key at start. Restore the previous
  `hub.yaml` if you changed it for the new release.
- If the new release changed **data formats** in a way the release notes call
  out, restore `state/` from the pre-upgrade backup instead.

## Verify

You have upgraded when all of these hold:

- [ ] `halostat-hub runner manage.versions` shows one version and `mismatched: []`.
- [ ] `halostat-hub doctor`, `halostat-api doctor` pass; a sample of `halostat-node
      doctor`s pass.
- [ ] `halostat_returns_foreign_schema_total` is not rising.
- [ ] A fleet `state.apply --test` is as clean as before the upgrade.
- [ ] You have the previous binaries and a backup, labelled, for a week.

## If it goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| The hub does not start after the upgrade | A setting removed or renamed; a data directory unreadable | The log names the key; restore the previous `hub.yaml`/binary |
| Nodes do not reconnect | The transport identifier changed (a breaking release) or the hub's certificate names changed | Read the release notes; nodes must be upgraded too |
| Writes refused with a foreign-record message | You rolled back over data a newer hub wrote | Roll forward, or restore `state/` from backup |
| `mismatched` never empties | Nodes that are off or cannot restart | `manage.down`; fix or accept |
| `compile` errors that were not there before | A state function's arguments changed | The compile error names the file and line; the ledger names the change |
| A node's evidence chain breaks after an upgrade | It should not; this is a serious finding | `halostat-node verify-evidence`; keep the node, escalate ([chapter 40](40-incidents.md)) |
| A restart killed a running job | The deferred restart was not deferred | Stagger; re-run the job (it is idempotent) |
| Every highstate on a node fails with "superseded by a renewal", and it still shows as connected | 0.2.0 and earlier: a running agent goes on fetching pillar and files with its old certificate after a renewal, its own at half the certificate's life or `renew --force` | Restart that node's agent. Fixed after 0.2.0 (issue 792) |

## Key ideas

- **Verify, read, back up, rehearse.** Four steps before any production
  restart.
- No order is *forced* (tested), but the safe order is **hub, API, nodes**,
  one then few then the rest.
- Swap binaries with `install … .new` + `mv`, keeping the old file: it is
  your rollback.
- `manage.versions` is the progress report; `mismatched: []` is done.
- A rolled-back hub reads newer records but **refuses to write** them, so
  history is never silently truncated.

Next: [certificate operations](37-certificates.md).
