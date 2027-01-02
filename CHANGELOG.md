# Changelog

halite was rewritten against [SPEC.md](SPEC.md) starting 2026-08-19. The
proof of concept that preceded it — releases 0.1.0 through 0.12.0 — was
deleted rather than evolved: it had established what the shape should be,
and carrying its code forward would have meant carrying its assumptions
too. None of it remains, so its changelog has gone with it. `git log`
before `3aec717` is where that history lives if it is ever wanted.

Phases 0, 1, and 2 of the delivery plan in SPEC section 32 are
complete: a node that manages its own tree, and a fleet driven from a
hub. Phases 3 and 4 are complete too — the runners, orchestration,
reactors, beacons, the scheduler, the mine, the API, and the extension
model.

**The first release is `v0.1.0`**, tagged 2026-10-10. The numbering
starts again from the rewrite rather than resuming the proof of concept's,
which reached 0.12.0 before it was deleted (decided 2026-09-25). `v0.*`
is a pre-release in `release.yml`, so it is marked as one.
**1.0.0 still waits on SPEC section 32's phase 6 exit criteria.**

## Unreleased

- **Agentless mode says when a target is Windows.** `halostat-hub ssh` against a Windows host reached through OpenSSH for Windows used to answer only `The system cannot find the path specified.`, which is cmd.exe looking for `/bin/sh`. It now refuses the target by name: agentless mode needs a POSIX shell, so enroll the machine as a node. A `thin_dir` written as `C:\...` is refused the same way. DIVERGENCE 5.1017, issue 1321.
- **An operator command no longer fails with "do not go together" while `keys operator create` re-issues the pair on a slow disk.** The command replaced the key, then the certificate, and between the two renames it fsynced the directory and wrote and fsynced the whole certificate. On a loaded machine that took longer than the second an operator command waits for a pair to settle. Now every file is written and synced first, both pairs, and then the files are renamed one after another with nothing between the renames. `keys operator renew` works the same way. A failure to issue the ML-DSA-87 certificate now writes nothing, where before it left a new P-384 pair beside the old ML-DSA-87 one. DIVERGENCE 5.866.1.
- **A node whose hub serves no files no longer logs that the hub cannot be reached.** A hub with no `file_roots` now answers `/v1/files` with code `no_files`, and the node takes that as an answer rather than an outage, so the warn line on every job is gone and no 30 s hold-off starts. Both sides need this release for the line to go. DIVERGENCE 5.1015, issue 1297.
- **`emitatstartup: False` now works.** It was accepted and ignored, so a beacon with `onchangeonly` always reported its first reading after the node started, as a change from nothing. With it set, that first reading is the baseline and nothing is sent. Left out or `True`, the first reading is reported as before, which is Salt's default. `beacons.save` now writes the setting, and `beacons.list` shows it. DIVERGENCE 5.1014, issue 1314.
- **An agentless target's `id` grain is its roster name.** `halostat-hub ssh` compiled the target's pillar for the roster name and sent that name as the node ID, but the target kept the `id` grain of its own hostname, and a roster's `id` grain did not override it. A state that built a path, a name or a branch from `grains['id']` acted for the hostname while its pillar was the roster entry's. It is now the node ID, as on an enrolled node; the roster's other grains still merge under what the target reports about itself. DIVERGENCE 5.1009.
- **halite is now halostat, and nothing reads the old names.** The binaries, services, `rc.conf`
  variables, directories, account, `HALITE_*` variables, event tags, metrics, `X-Halite-*` headers,
  `haliteversion` grains, `halite://` sources, crontab and `at` markers, and the pf anchor all take the
  new name, with no fallback. Go code imports `github.com/halostat/halostat`. **Move each host's
  directories before starting the new binaries:** a hub that finds none makes a new CA. Follow
  [Upgrading from halite](docs/upgrading-from-halite.md). Certificates, signatures, stored jobs and
  evidence keep working, because the identifiers inside them did not change. DIVERGENCE 5.1008.
- **The shipped extensions are `halostat-ext-*`, with new major versions.** Rebuild, sign and pin them.
  An extension built before the rename does not see the limits or the denied network that halostat
  sends it.
- **The hub, the API and a node now export their CPU time and start time.** New families, each with the `component` label: `process_cpu_seconds_total` (a counter of user plus system CPU seconds, so `rate()` of it is the share of a core) and `process_start_time_seconds` (when the kernel started the process, so a restart inside one build shows as a change, which `halite_build_info` cannot). Before this a node's idle CPU over days could not be read from Prometheus at all. The example dashboard has a CPU panel and an uptime panel under both the hub and API section and the node section. The start time is read on Linux, FreeBSD (amd64, arm64), macOS and Windows and is absent elsewhere. DIVERGENCE 5.1005.
- **The hub, the API and the node close every descriptor they inherit from whatever started them.** FreeBSD's `daemon(8)`, which the rc.d scripts use, hands its child every open file of the shell that ran `service restart`, `-f` or not, and a daemon restarted from a busy shell held them until it exited (beastie's three daemons held about 250 for nine days). `serve` and `connect` now close each descriptor from 3 up that is not close-on-exec, at the first moment, and log `closed descriptors inherited from the process that started the ...` with the count. Nothing is passed to these daemons on purpose, so nothing is lost; a descriptor of their own is never touched. The one-shot commands, `halite_highstate` included, are unchanged. Windows is unaffected. (5.1006, issue 1303)
- **`halite-node connect` can serve its runtime profiles, as the hub can.** Set `debug_socket` in the node's configuration to a path and the agent serves Go's pprof profiles on a Unix socket of mode 600 for as long as it runs, and removes the socket when it stops; `debug_mutex_fraction` and `debug_block_rate` turn on the mutex and block profiles. Off by default. Read one with `curl --unix-socket <path> http://node/debug/pprof/profile?seconds=30 -o cpu.pb.gz` and `go tool pprof`. A node does not stop over these settings as the hub does: a rate without a socket, or a socket it cannot bind, is a warning in its log and the agent runs, because a node that will not start is one no highstate can reach to take the setting out. A one-shot `halite-node call` has no socket. It is for issue 1055, where about 18 ms of node CPU a job could not be accounted for without a profile (5.808.26).
- **A node opens one connection to the hub for its evidence anchors, not one per job.** Each anchor, one after every job, built a new client and so a new TCP and TLS handshake, left open and idle on the hub. On a FreeBSD host a profile of a real node put about 40% of its 15.7 ms of CPU a job in those handshakes. The node now keeps its anchor client until its certificate, CA or hub address changes, so a renewal still takes effect on the next report. With 50 real nodes on the same host, node CPU fell from about 18 to about 12 ms a job. DIVERGENCE 5.808.27.
- **A hub or relay with many enrolled nodes no longer spends CPU re-checking its CAs while idle.** Every 2 s it fingerprinted its CA certificates again for each enrolled node. A relay with 25,000 nodes used about half a core while doing nothing else; with this change it uses about 3%. DIVERGENCE 5.1004.
- **Ctrl-C right after `orch run` says the run has started now exits 3, as documented.** The command printed that stopping it was safe before it listened for the interrupt. An interrupt in between killed it by the signal, with no "still running" line. DIVERGENCE 5.1002.
- **`simfleet run`, `events`, `files` and `enroll-storm` refuse a run the host's file table cannot hold** (FreeBSD). Before connecting, they compare the descriptors the run needs, counting both ends when the hub is on loopback, with `kern.maxfiles` less what is open and a reserve for the rest of the host. A run on beastie had filled the table and starved every service there until a reboot. DIVERGENCE 5.1001, 5.1001.1.
- **A node's cached pillar is sealed under an HKDF-SHA-384 key** instead of
  HKDF-SHA-256, to match the CNSA 1.0 profile (5.984). A cache written by an
  earlier build does not open. The first pillar fetch after the upgrade
  re-seals it, so nothing is needed from you, but a node that is offline until
  then has no cached pillar, and a run that needs one fails as it would on a
  node that never had a copy. The node logs `the last known good pillar cannot
  be used` once per use until the fetch succeeds. Upgrade a node while its hub
  is reachable.

- **The webhook returner can sign with HMAC-SHA-384.** `returner_webhook_hash: sha384` (default `sha256`) puts `sha384=<hex>` in `X-Halite-Signature`; `sha256` is the bare hex it always was, byte for byte, so no receiver changes unless you opt in. Change the receiver first. Any other value stops the node or hub at startup, naming the key. The API's webhook ingress verifies SHA-256 only. The receiver example in handbook chapter 23 verifies both. 5.985.

- **A node warns about a `hash_type` it cannot use, and asks the hub with sha256.** It used to
  take any value silently, and a typo such as `sha-384` made the hub send every file in full
  on every run. The hub already refused one at start. Look for `hash_type is not usable` in a
  node's log. Also, `Remote.Hash` no longer labels the hub's digest with the node's algorithm
  on a fleet whose hub and nodes use different ones. (5.987)

- **The `memusage` beacon works.** It failed on every interval on every platform, logging
  `status.meminfo did not report a total and an available figure`, and never fired.
  `status.meminfo` now returns `mem_available`, read at the call, and the beacon compares
  total less available against `percent`, figured as psutil figures it on Linux, FreeBSD,
  macOS and Windows, so a threshold from Salt means the same thing. A beacon you had
  configured starts firing at its threshold after the upgrade. On ZFS hosts the ARC counts as
  in use. (5.988, #1267)

- **The `mem_total` grain on macOS is the machine's memory.** It read `hw.physmem`, which on a
  16 GiB Mac mini says 3578 MiB. It now reads `hw.memsize`. A template or a target that uses
  `mem_total` on a Mac gets a larger number after the upgrade. Other platforms are unchanged.
  (5.989)

- **A `kqueue` beacon on FreeBSD and macOS.** The kernel reports changes to watched files and
  directories, instead of `filechanges` polling them. The configuration is Salt's `inotify`
  beacon's, with kqueue's mask names (`write`, not `modify`). Each watched file and directory
  holds a file descriptor, and one the node cannot open is reported as `watch_limit`. The
  declared `fsevents` beacon is gone; a configuration that names it stopped the node before and
  still does, now as an unknown beacon. (5.990, #1268)

- **A `fanotify` beacon on Linux.** It watches everything under a path, on its whole
  filesystem, with one kernel mark, so a large tree costs no more than one directory. It needs
  root and Linux 5.9. Notification events only: it never asks to allow or deny an open. A full
  kernel queue is reported as an `overflow` event. `beacons.list available=True` now says, under
  `unusable`, why a beacon cannot run on the node it is asked on. (5.991, #1270)
- **An `inotify` beacon on Linux.** Salt's `inotify` beacon, with the same configuration and
  the same events (`change: IN_MODIFY`, tagged with the directory), checked against pyinotify,
  the library Salt's beacon uses. A configuration that names it no longer stops the node.
  Overflow of the kernel's queue between polls is reported as one `overflow` event with
  `gap: True`, and a watch refused at `fs.inotify.max_user_watches` as `watch_limit`. Salt's
  top-level `coalesce` is refused; use `coalesce_window`. The same refusal now applies to any
  setting beside `files` in `kqueue`. (5.992, #1269)

- **A node with beacons no longer wakes 24 times a second between polls.** The beacon engine
  ticked every 250 ms and its queue woke every 50 ms whatever the beacons' intervals. That was
  most of what a node with one beacon spent: about 0.19% of a core for one `diskusage` beacon at
  60 s, now 0.017%. The loop now sleeps until the next beacon is due, and `beacons.add`,
  `beacons.modify` and `beacons.enable` wake it. `beacon_tick` now only sets how soon a beacon
  whose poll is still running is looked at again. A node with all nine built beacons still uses
  about 0.58% on FreeBSD, above SPEC 30's 0.5%. (5.993, #1280)
- **`filechanges` no longer reports what a state run changed.** With `onchangeonly` and
  `disable_during_state_run` it was silent during the run and reported the run's own edit at the
  next poll, so a reactor that answers it with a state run was triggered twice for one edit. The
  node now reads the files as a run starts, which reports what anybody else changed, and again
  after it in silence. A state run waits for that first reading, for ten seconds at most. An edit
  made by somebody else during the run is not reported. Runs typed on the machine
  (`halite-node call state.apply`) are not covered. (5.998, #1276)

- **`watchdirs`, a beacon for Windows that the kernel notifies.** It reports files and
  directories created, modified, deleted and moved, with the settings of Salt's `watchdog`
  beacon and a `recurse` option. When changes may have been missed it fires a `gap` event
  that says why. `onchangeonly` and `coalesce_window` do nothing for it and `delay` is
  refused, because it reports changes and not a condition. (5.999)

- **The `memusage` beacon no longer forks `sysctl` on FreeBSD.** It read four counters
  through five `sysctl` processes a poll, and forking a running node is expensive on FreeBSD.
  A node with all nine built beacons now uses 0.35 to 0.40% of a core there, down from 0.61 to
  0.63%, under SPEC 30's 0.5%. Linux (0.057%) and macOS (0.093%) were already well under, and
  are unchanged. (5.994, #1284)

- **A beacon's `rate_limit` below 1 works.** It let nothing through at all, so `rate_limit: 0.5`
  silenced the beacon. It now means one event every two seconds. A beacon you had configured
  that way starts firing after the upgrade. (5.995)

- **A beacon event for a name holding `..`, such as `v1..2.txt`, reaches the bus.** The hub
  refused its tag and the event was lost. Each `..` in the tag is now `__`, and the event's
  data keeps the name as it is. (5.996)

- **`beacons.save` keeps an `interval` or `delay` that is not whole seconds.** `500ms` was
  written as 0, and the beacon polled once a minute after a restart. A `beacons.d/99-runtime.yaml`
  already saved with `interval: 0` stays wrong until you correct the interval in that file and
  restart the node. (5.997)

- **`kqueue`, `inotify` and `fanotify` no longer report a state run's own edits after the run.**
  With `disable_during_state_run`, a change that arrives while a run is in progress is now
  forgotten as it arrives, as `watchdirs` does. Before, the kernel kept it and the first poll after
  the run reported it, so a reactor that answered these beacons with a state run set itself off.
  `onchangeonly` no longer folds three writes to a file into one, and `delay` is now refused: a
  configuration that sets it on these beacons stops the node starting, where before it was
  accepted and the beacon never fired. Changes over `rate_limit` wait for the next poll instead of
  being dropped. Past `queue_depth` the oldest are dropped, and an `overflow` event with
  `gap: True` says how many. Each watch holds two more descriptors. (5.1000, #1278)

## 0.3.0 — 2026-12-24

### Before you upgrade: what breaks

Each item is an entry below, with what to change. The crypto changes, and the
order an estate takes them in, are in [Upgrading from 0.2.0](docs/upgrading-from-0.2.0.md);
so are the items here that have an order, marked *(guide)*.

- **Startup refusals.** `halite-api` reading LDAP `memberOf` (the default)
  without `ldap_group_base_dn` does not start: set it to the subtree that holds
  your mapped groups (5.870). `halite-api` does not start on an `accounts.yaml`
  that is empty, only comments, or `accounts:` with nothing under it: write
  `accounts: {}` or remove the file (5.858). One that does not parse refuses
  every local login and token, break-glass accounts included (5.842). The
  FreeBSD rc.d scripts do not start a service whose log is a symbolic link
  (5.886). A middle relay of this build behind an older upstream refuses every
  relay behind it: upgrade relays and their upstream together (5.780, 5.808.3)
  *(guide)*.
- **Policy and grants.**
  - The hub's event stream requires `event.listen`. **The API service's role
    (`cert:CN=api` by default) must hold `event.listen` against `*` before the
    new hub starts**, or the API's event stream is refused (5.910) *(guide)*.
  - A wildcard no longer grants these, now `arbitrary_code`; a role must name
    them: `environ.setval`, `environ.setenv` and the `environ.setenv` state
    (5.881); `logrotate.set` (5.878); `win_registry.set_value` (5.879); the x509
    writers, `x509.create_certificate`, `create_csr`, `create_private_key`,
    `openssl_cert.pkcs12_create`, `x509.certificate_managed` and
    `x509.private_key_managed` (5.967); `mine.send` (5.847). A `mine.update`
    whose `mine_functions` argument adds or redefines a function is refused
    (5.847).
  - Targeting on pillar (`-I`, `-J`, or a nodegroup with a pillar term) needs a
    rule with target `'*'` naming a pillar reader such as `pillar.get`;
    otherwise target by ID, grain or list (5.839).
  - A role with `allow_env` or `deny_env` that passes a `pillarenv` outside the
    list is refused (5.914).
  - A runner call reaches only the targets of the rules whose argument limits
    accept it (5.913). A caller whose scope is not everything cannot
    `event.send` a tag about a node outside its scope, nor a `halite/job/`,
    `halite/run/` or `halite/hook/` tag (5.912).
  - An LDAP principal is the directory's spelling of the name: a binding written
    for another spelling no longer matches (5.907). `halite-api token revoke
    --principal` refuses a name without its method: `local:alice`, not `alice`
    (5.908).
  - A policy copied from an example: the `readonly` role's `grains.*` granted
    `grains.set` (5.915), and chapter 20's reactor role held `cmd.run` on `'*'`
    (5.840). Make the same change.
- **Signed jobs.** `grains.set` needs a signature on a node that requires one
  for any class (5.875). A signed job targeted by pillar is refused on a node
  whose pillar the hub compiles: target it by name, glob or grain (5.874).
- **Pillar, mine and reactions.**
  - A hub pillar template gets only SPEC 25.5's hub-safe functions. A tree that
    calls anything else stops compiling on the hub, and the log names the
    function (5.813).
  - The `gpg` renderer decrypts only messages written in the file. One built by
    a template or brought in by `import_yaml` fails the render (5.922).
  - A node's mine target with a pillar term is refused with 403 (5.824). An
    `allow_tgt` on an untrusted grain withholds the entry from every node:
    restrict by node ID or trust the grain (5.923).
  - A list built one `append` at a time is charged for every copy: about 4,400
    items in one render under the default limit (5.895).
  - For a node's event, a reaction's `data['id']` is the node that posted it,
    whatever the body says (5.821).
- **States and modules: arguments now refused.**
  - Writers held to their own file: `iptables.save`, `mdadm.save_config` and
    `mdadm.destroy` (5.889); `nftables.save` (5.932); mount's `config` must name
    the mount table (5.928); logrotate's `conf_file` (5.920); sysrc's `file`
    must be an rc.conf or loader.conf (5.851); `dnsutil`'s hosts functions take
    only the system hosts file, so use `file.*` for a second one (5.845); a
    macOS `mac_defaults` domain must be a domain, `-g`, or a path directly in a
    `Library/Preferences` directory (5.921).
  - A package name or version beginning with `/` is refused (5.880). The
    `status` beacon calls status functions only (5.882).
  - A recursive `acl` state refuses a socket, a device or a named pipe in the
    tree and a user or group that only NSS knows (LDAP and the like), and on
    Linux needs `/proc` (5.888.1, 5.888.2, 5.888.3).
  - The file states and the file execution functions fail, naming the link,
    where the path's directory is reached through a link another account made,
    such as a `~/.config` a dotfiles manager linked: name the real directory
    (5.854, 5.857, 5.861, 5.861.1). On Windows a link is followed only when
    SYSTEM, Administrators, TrustedInstaller or the node's account made it
    (5.969), and nowhere through a directory whose access list lets another
    account write it (5.970).
  - `ssh_auth.present` fails where `enc` contradicts the key, or where there is
    no `enc` and the type cannot be read from the key (5.855). `user.present`
    refuses a `gid` it cannot read, and on macOS one naming no group (5.744).
  - `cloud_grains` no longer publishes `pkcs7`, `signature` or `rsa2048`
    (5.925).
- **Files and paths.**
  - The configuration root and `pki_dir` are root's, and only `pki/hub` the
    hub's. Re-run `make install` as root on every host; **on a hub, start the
    new hub once first**, so that it moves its 0.2.0 flat `pki_dir` into
    `pki/hub` (5.836); afterwards it cannot. The node skips a `grains.d` program
    unless it and the directory are root's or the node's, and writable by
    neither group nor others (5.852) *(guide)*. `make install` also replaces
    `halite-node`, `halite-api` and every service script in place, keeping no
    copy, so copy the old binaries first; a node on the hub's host runs the new
    build from its next restart (the guide's lab run, 2026-12-24).
  - The node's `state_dir` and `cache_dir` default to `/var/lib/halite-node`
    (`/var/db/halite-node` on the BSDs) and `/var/cache/halite-node`. Its first
    start moves its state out of the old directory unless `node.yaml` sets
    `state_dir`; file backups taken before stay in the old cache, where
    `file.list_backups` no longer looks. The guide says what that means for a
    rollback (5.853) *(guide)*.
  - The node and highstate logs, which root writes, are
    `/var/log/halite-node.log` and `/var/log/halite-highstate.log`. Repoint log
    shippers and rotation; an existing `node.log` stays where it is (5.933)
    *(guide)*.
  - The systemd units set `PrivateTmp=no`: reinstall the unit, since replacing
    the binary keeps the old one (5.709) *(guide)*.
  - On Windows, a `%PROGRAMDATA%\Halite` directory owned by another account than
    SYSTEM, Administrators or the service's own is taken over, or refused
    (5.968).
- **TLS peers and certificates.**
  - `halite-hub` and `halite-api` refuse P-256 and Ed25519 certificates on every
    TLS connection, outbound too: an LDAP, OIDC, webhook or OTLP server with
    such a certificate fails its handshake. 5.804.10 measured github.com,
    api.github.com and raw.githubusercontent.com failing. Start that process
    with `GODEBUG=tlsauth=all` (`GODEBUG=fips140=on,tlsauth=all` on a `-fips`
    build) until the peer's certificate is neither P-256 nor Ed25519 (5.804.10)
    *(guide)*.
  - `halite-api`'s `/v1/readyz` answers 503 once the hub refuses the API's
    operator certificate, where it used to answer `ready`: check the probe
    after upgrading both (5.804.18) *(guide)*.
  - A 0.2.0 operator's key is P-256: give each operator a new pair with
    `halite-hub keys operator create <name>` once, not `renew`, which keeps
    the key. After that, nothing renews an operator's ML-DSA-87 half but
    `halite-hub keys operator renew`; an estate that renews operator
    certificates with Salt's `x509` states renews only the P-384 half, so move
    to the command (5.804.15) *(guide)*.
  - With EKS Pod Identity, a plain-HTTP `AWS_CONTAINER_CREDENTIALS_FULL_URI` is
    refused unless it names loopback, `localhost` or one of the container
    credential addresses the entry lists: use HTTPS (5.738).
- **OIDC, agentless runs, queues and gitfs.**
  - The OIDC callback must carry the `login_secret` that `POST /v1/login/oidc`
    returns (5.871). One address may have at most 16 OIDC logins in flight, and
    behind a reverse proxy every login shares one share (5.894).
  - The `cache` roster reaches a node at its node ID: a node whose ID does not
    resolve belongs in a `flat` roster (5.877).
  - A queued job asking to wait longer than `queue_max_ttl` (new, default one
    week) is refused when it is submitted (5.977).
  - Only `gitfs_base` is served as `base`, and two refs of one remote that come
    out as one environment are neither served (5.873). The trees of one update
    are bounded together at 8 GiB, in name order, so many large branches can
    crowd out `base` (5.904).
- **Behaviour that changes without a refusal.**
  - `quiesce: true` in `node.yaml`, and `quiesce` or Salt's `minion_blackout` in
    a node's pillar, now take the node out of automation. With an empty
    allowlist it refuses `test.ping` too. Check before upgrading (5.694, 5.703)
    *(guide)*.
  - `parallel_jobs: true`, accepted and ignored before, now runs jobs side by
    side (5.698).
  - A state job's `pillar=` override and `pillarenv` now take effect, and a node
    refuses a `pillarenv` its `env_allowlist` or `env_denylist` excludes (5.712,
    5.716).
  - `halite-api` reads `policy.yaml` again when it changes. While the file does
    not load, every request and local login is answered 503: replace the file
    whole (5.979).
  - A node whose certificate lapsed and that enrolls with its old key waits for
    `halite-hub keys accept`, and exits 2 until then (5.865).
  - Add `auto-expand-secmem` to `gpg-agent.conf` in `gpg_home`, and restart the
    agent, on a hub with encrypted pillar (5.856).

### Everything else

- **A node rolled back and upgraded again now moves its ML-DSA-87 pair into `pki/node/`** with the rest of its files. It was left at the top of `pki_dir`, and doctor reported no ML-DSA-87 certificate. (5.836)
- **A P-256 certificate written over `halite-api`'s working one is refused while it runs,** and the working one is kept, with one warning. It used to be taken up, and the API then served nobody. A relay's upstream pair is checked the same way. (5.804.14)
- **New: `halite-hub keys operator renew <name>` renews an operator's certificate when it is due, both halves, keeping the keys.** It does nothing when neither half has less than `--within` (default 720h) left, so a timer or a state can run it daily. Nothing renewed an operator's ML-DSA-87 certificate before, and Salt's `x509` states cannot. It refuses a P-256 key, which every operator a 0.2.0 hub made has: use `keys operator create <name>` for those, once. (5.804.15)
- **`halite-api`'s `/v1/readyz` now means the hub accepts the API's certificate.** It used to mean only that the hub answered, and said `ready` while the hub refused every request. It asks the hub's new `/v1/whoami` route. Against an older hub it checks reachability as before, and says so in its log. (5.804.18)
- **`halite-node doctor` reports the node's ML-DSA-87 certificate** beside its P-384 one, in `certificate validity and expiry`. (5.804.12)
- **Breaking: `halite-hub` and `halite-api` refuse P-256 and Ed25519 certificates by default** (step 7 of issue 1209). This applies to every TLS connection they make or take (Go's `tlsauth=no256ecc`). A hub whose enrollment CA is still P-256 now stops at start and says so. A node still on a P-256 certificate is named at start and can no longer connect. `halite-api` whose own `tls_cert` is P-256 stops at start, because it could serve no client; issue it again on P-384. An LDAP, OIDC, webhook or OTLP server with only a P-256 certificate fails its handshake. Start that process with `GODEBUG=tlsauth=all` until the CA is rotated and the nodes renewed; on a `-fips` build, write `GODEBUG=fips140=on,tlsauth=all`. `halite-node` is unchanged. (5.804.10, 5.804.11)
- **A relay presents its ML-DSA-87 certificate to its upstream** (step 6 of issue 1209). The relay's renewal has written `node-mldsa87.crt` and `.key` to `relay_pki_dir` since nodes got theirs, and the relay never used them, so an upstream run under `GODEBUG=tlsauth=pq` refused it: the relay logged `the request carries no client certificate`. It now presents the pair where the upstream shows its ML-DSA-87 chain. It picks up a pair a renewal writes without a restart, and stops presenting one as soon as it is removed, rather than going on with the certificate the upstream just revoked. A relay enrolled before the upstream had its ML-DSA-87 CA has no pair until its next renewal: run `halite-node renew --force` for it before the upstream turns the setting on. DIVERGENCE 5.804.9.
- **`halite-api` presents its ML-DSA-87 operator certificate to the hub** (step 5 of issue 1209). When `operator-api-mldsa87.crt` and `.key` (written by `keys operator create api` since step 4) and `ca-mldsa87.crt` are in the API's `pki_dir`, its connection to the hub asks for the hub's ML-DSA-87 chain and presents that pair on it. Before, it presented P-384 only, so against a hub run under `GODEBUG=tlsauth=pq` `/v1/readyz` answered `503 {"error":"not ready"}`. Without the pair nothing changes. A pair that is there and unusable is logged, and P-384 is used. A pair re-issued in place is used from the next request. A pair that first appears while the API runs needs a restart. `halite-api doctor` checks its expiry. DIVERGENCE 5.804.8.
- **`halite-api` and a node's `metrics_listen` can serve an ML-DSA-87 certificate beside the P-384 one** (step 5 of issue 1209). Set `tls_cert_mldsa87` and `tls_key_mldsa87` for the API, or `metrics_tls_cert_mldsa87` and `metrics_tls_key_mldsa87` for a node. That pair is shown to a client that asks for the ML-DSA-87 chain, or that can verify no other, which is one under `GODEBUG=tlsauth=pq`. Every other client, a stock Prometheus or browser included, is shown the P-384 certificate as before. Set both settings or neither: one alone, or a pair whose key is not ML-DSA-87, stops the service at startup. A key written by OpenSSL 3.5 must be converted to its seed-only form first (`openssl pkey -provparam ml-dsa.output_formats=seed-only`), or Go cannot load it. `halite-api doctor` checks the new certificate's expiry. The hub's port now follows the same rule, so it also shows its ML-DSA-87 chain to a client that can verify no other. The API still presents a P-384 certificate to the hub. DIVERGENCE 5.804.7.
- **`halite-hub keys operator create` also writes an ML-DSA-87 pair, and operator commands present it where the hub shows its ML-DSA-87 chain** (step 4 of issue 1209). On a hub that has its ML-DSA-87 CA, `create` writes `operator-<name>-mldsa87.key` and `.crt` beside the P-384 pair. Both name the same operator and the same RBAC principal, and a reissue replaces both. `run` and the other operator commands load that pair beside whichever P-384 pair they use, and trust the ML-DSA-87 CA when they hold it. `doctor` checks its expiry. A hub can now run under `GODEBUG=tlsauth=pq` with its nodes and operators. An operator without the pair cannot reach such a hub: it fails with `tls: handshake failure`. **An operator name may no longer end in `-mldsa87`.** `halite-api` still presents P-384. (5.804.6)
- **Nodes get an ML-DSA-87 certificate at renewal, and use it where the hub shows its ML-DSA-87 chain** (step 3 of issue 1209). A node that trusts the hub's ML-DSA-87 CA asks for an ML-DSA-87 certificate at each renewal, beside its P-384 one. It is sent that CA when it enrolls, so it asks from its first renewal on. It keeps the pair as `node-mldsa87.key` and `node-mldsa87.crt` in its PKI directory. It presents that certificate on a connection where the hub's chain is ML-DSA-87, and P-384 everywhere else. A pair that is missing or does not go together is logged and skipped, never fatal. `enroll` removes the pair, because the hub ends it. A node can now run under `GODEBUG=tlsauth=pq`. A renewal now revokes two certificates, so the CRL grows twice as fast; only the P-384 ones count against the renewal limit. Relays are also issued the pair, and do not use it yet. The hub's per-request CA check now knows the ML-DSA-87 CA; before this, it refused every request made with an ML-DSA-87 certificate. (5.804.4, 5.804.5)
- **The hub issues and accepts ML-DSA-87 node certificates beside P-384 ones** (step 2 of issue 1209). A node that sends an ML-DSA-87 request bound to its P-384 key gets an ML-DSA-87 certificate under the hub's ML-DSA-87 CA. The hub now also verifies clients against that CA. Revocation, renewal, the CRL and delete cover both certificates. No node sends this request yet. **`halite-hub keys crl` writes one more list on a hub with the ML-DSA-87 CA.** That list is signed with ML-DSA-87, so an older CRL reader may not be able to verify it. (5.804.3)
- **Security: a recursive `acl.present`, `acl.absent`, `acl.list_present` or `acl.list_absent` sets each ACL through a file it opened inside the tree, on FreeBSD over ZFS or UFS with ACLs, and on Linux over a filesystem that keeps ACLs.** An account that can write the tree can no longer point the ACL at a file outside it by swapping a path for a link while the state runs. Such a state no longer runs `getfacl` or `setfacl`. It now refuses a socket, a device or a named pipe in the tree. It also refuses a user or group name that only NSS knows (LDAP and the like). On Linux it needs `/proc` mounted, and refuses each path without it. (5.888.1, 5.888.2, 5.888.3)
- **Stopping a Windows service that has just finished starting no longer fails.** A stop sent during a start is refused. If the start finished before halite read the state again, halite reported that the service refuses a stop. It now sends the stop once more. (5.980)
- **halite-api reads `policy.yaml` again when it changes, with no restart.** A change is used once the file has stayed the same for a second. While the file does not load, every request and local login is answered `503`, rather than judged by an old copy. The hub still reads the policy only at start. (5.979)
- **Security: an OIDC callback with no `code` is refused without spending the login it names.** It used to end the login, so its starter had to begin again. (5.976)
- **Security: the hub answers a repeated file listing from memory for two seconds.** One node asking for a listing over and over made the hub walk the whole environment each time. A file added or removed can be missing from, or still in, a listing for up to two seconds. (5.978)
- **Security: a queued job may wait at most `queue_max_ttl` (new hub setting, default one week).** A job asking for longer is refused when it is submitted. `--ttl` used to raise a queued job's lifetime without limit. (5.977)
- **Security: a relay's route to a node ends when that node enrolls or connects to the hub directly.** A relay that named a node before it enrolled could still file its returns and take its jobs. (5.916)
- **Security: the mine serves only publishers whose key is accepted now, or that a relay speaks for.** A revoked node's published data stayed in other nodes' mine reads. (5.917)
- **Security: `jobs kill` stops a batched job.** The batch loop never re-read the job's record, so a killed rollout kept sending slices to every node not yet reached. (5.918)
- **Security: a followed hub event stream ends when the caller's certificate expires,** and within a heartbeat of its CA being retired. It ran for as long as the connection did. (5.919)
- **Security: logrotate's `conf_file` is the platform's logrotate.conf or a file in the `logrotate.d` beside it.** Any other path was parsed and returned, so a caller granted logrotate's reads could read root-only secrets. A `conf_file` elsewhere is now refused. (5.920)
- **Security, macOS: a `mac_defaults` domain is a domain name, `-g`, or a path directly in a `Library/Preferences` directory.** Any plist path was read as root, including the local accounts' password hashes. Other paths and option-shaped domains are now refused. (5.921)
- **Security, needs checking against your tree: the `gpg` renderer decrypts only PGP messages written in the file itself.** A template stage could put a node's grain into the value, and the hub decrypted whatever message it held. A message built by a template or brought in by `import_yaml` now fails the render. (5.922)
- **Security, may withhold entries: mine `allow_tgt` judges the reader by its node ID, its pillar and its trusted grains only.** A node could claim a grain to read an entry kept from it. An entry restricted on an untrusted grain is now withheld from every node; restrict by node ID or trust the grain. (5.923)
- **Security: the configuration a pillar template sees as `opts` is redacted inside lists, and URL credentials are removed.** A token in an `ext_pillar` list element, or in a `gitfs_remotes` URL, reached every pillar template. (5.924)
- **Security: the node and highstate logs, which root writes, move to `/var/log/halite-node.log` and `/var/log/halite-highstate.log`.** Root opened them inside the halite-owned `/var/log/halite`, and followed any link the service account had planted. An existing `node.log` is left where it is. (5.933)
- **Security: `cloud_grains` no longer publishes the EC2 instance identity signatures** (`pkcs7`, `signature`, `rsa2048`). Anyone who could read grains could replay them to authenticate as the instance. (5.925)
- **Security: `halite-hub ssh` sends agentless targets the tree as the hub serves it,** with `file_ignore_glob`, `file_ignore_regex` and the symlink policy applied. Files hidden from every node were sent to every agentless target. (5.927)
- **Security: the mount module's `config` must name the mount table.** `mount.set_fstab` wrote a caller's line to any file named by `config`, as root. (5.928)
- **Security, macOS: removing an account's home refuses a home path that holds `..`, and resolves its links before the delete.** `/Users/../Library` passed the guard in front of `rm -rf`. (5.931)
- **Security: `nftables.save` writes only `/etc/nftables.conf` or `/etc/sysconfig/nftables.conf`.** It wrote the ruleset, comments and all, to any `path` as root. (5.932)
- **Security: beacon polls and mine updates follow the newest signed state revision.** They stayed on the first one the agent accepted, past its expiry and behind any newer revision. (5.935)
- **Security: a queued job is authorized again before it is delivered.** A submitter whose grant was withdrawn still ran what it had queued. A refused job leaves the queue and emits `halite/job/<jid>/withdrawn`. (5.934)
- **Security: the node's metrics endpoint closes idle connections after 30 seconds and holds at most 16.** Idle peers could use up the root agent's file descriptors. (5.936)
- **Security: a file listing answers its hashes from the hub's digest cache.** Every listing re-hashed the whole environment, so one node repeating it could slow file serving for the fleet. (5.937)
- **Security: `file.seek_read` reads at most 16 MiB at once, and no more than the file holds.** A huge `size` was allocated before the read, and that stopped the root agent. (5.938)
- **Security: an extension process handed to a caller that had just timed out goes back to the pool.** It was lost with its slot, and once every slot was gone every call to the extension timed out. (5.939)
- **Security: writing a call to an extension is bounded by the call's timeout and context.** An extension that stopped reading its input blocked the caller, and its pool slot, with no end. (5.940)
- **Security: killing an extension also ends the processes it started.** The kill reached only the extension, so its children outlived every timeout. (5.941)
- **Security: a node's conflicting evidence-anchor reports are recorded once each and at most 1,000 times per hub run.** A compromised node could grow its anchor file without limit, and make every report re-read it. (5.942)
- **Security: a node's mine data on the hub is held to 16 MiB.** Merging publications under new names grew the file without limit. A publication past the bound is refused with 413. (5.943)
- **Security: the YAML parser tells an indenting tab from a separating one without scanning back to the start of the line.** Each tab did that scan, so a long line of tabs in a flow collection took minutes to parse. (5.944)
- **Security: the systemd provider believes only a `JobRemoved` signal sent by systemd itself.** Any local account could send one to the agent and change how a service job was reported. (5.963)
- **Security: the systemd provider no longer decodes signals it does not read.** Any local process could send the root agent a signal with a large array body, and decoding it used about sixteen times its size in memory. (5.946)
- **Security: `hook_client_revoked` lists mtls hook sender certificates the API no longer admits.** It takes effect without a restart. Before, a withdrawn sender kept firing its hook until its certificate expired. (5.947)
- **Security: the hub's reconcile loop no longer re-admits a certificate revoked, deleted or replaced moments before.** It decided from a snapshot, and could allow a withdrawn serial for one tick. (5.948)
- **Security: the hub files a node's event correlation under the node, as `<node>:<chain>`.** A node could name a hub or webhook chain and post into it until its reactions were dropped as a loop. (5.951)
- **Security: a relay cannot claim a node whose key record exists but cannot be read.** The check failed open, and the node's jobs could be routed through the relay. (5.952)
- **Security: `debconf.set` reports a `type: password` answer as `(set)`, not as the password.** It went into job returns, events and returner exports in cleartext. (5.955)
- **Security: `mac_keychain.install` takes its passphrase out of the errors it returns.** A timeout quoted the command line, `-P` and the passphrase included. (5.956)
- **Security: on a filesystem that folds case, `file_ignore_glob` and `file_ignore_regex` match without regard to case.** A node could fetch a hidden file by asking for it in other letters. (5.958)
- **Security: an orchestration's `wait_for_event` step matches only events its caller may see.** It read the bus unfiltered and recorded what it matched, so a scoped operator could read other nodes' job returns. (5.959)
- **Security: `pkgrepo.get_repo` refuses a repository name that holds a path, as `del_repo` does.** It could be made to read a `.list` or `.repo` file anywhere on the node. (5.960)
- **Security: a URL password holding an unencoded `/`, `?`, `#` or `@` is redacted whole.** Redaction stopped at the first such character and left the password in logs and job returns. A URL with an `@` in its path now loses the part before it. (5.961)
- **Security: an agentless run's return frame is matched as whole lines.** Text inside a return could hold both markers and a forged return, which the hub then reported. (5.964)
- **Security: the CLI's `nested` and `txt` output, `halite-hub run`'s highstate output and the orchestration timeline show a node's control characters as text instead of sending them to the terminal.** A compromised node could overwrite other nodes' rows or set the clipboard. (5.962)
- **Security: a node can no longer set `halite_beacon_dropped_total` to any value or put any text in a beacon label.** One overflow event counts at most 10,000 drops, and a malformed beacon name is counted as `other`. (5.965)
- **Security: an API request path that is not in canonical form is counted under the unmatched route label.** Without a token, a caller could fill the per-route metric families with `..` paths. (5.966)
- **Security: only a root-owned `shutdown` process counts as a pending reboot.** Any account could name a process `shutdown`, which held off every reboot a kernel update needed, and on FreeBSD let `reboot.cancel` report a cancel that did not happen. (5.953)
- **Security, Windows: a private directory owned by an account other than SYSTEM, Administrators or the service's own is taken over, or refused.** A standard user who created `%PROGRAMDATA%\Halite` before the first run kept full control of it. (5.968)
- **Security, Windows: a file state follows a symbolic link only when SYSTEM, Administrators, TrustedInstaller or the node's own account made it.** Under Developer Mode, a standard user's link redirected a SYSTEM write. (5.969)
- **Security: a file state no longer follows a link through a directory whose access list lets another account write it.** Only the mode was judged, so an NFSv4 entry on ZFS, or a POSIX ACL entry, passed as safe. (5.970)
- **Security: the API's list of OIDC logins in progress is bounded.** Logins started and finished behind one live login grew it without limit, and a sweep then walked all of it while holding the lock every login needs. (5.971)
- **Security: a signed hook delivery from before the API started is refused.** The replay record was kept only in memory, so a captured delivery was accepted again after a restart. A sender whose delivery was in flight across a restart must sign and send it again. (5.972)
- **Security: the LDAP login backoff treats `ED`, `Ed` and `ed` as one name, as the directory does.** Each spelling had a backoff of its own. (5.973)
- **Security: only a runner call's own caller, or a runner scope of `*`, can stop it.** Any holder of the runner could mark another operator's call aborted. (5.974)
- **Security: `fileperm.WriteFile` restricts a file before it writes the data.** It wrote first and restricted after, so a secret was readable to others in between. (5.975)
- **Security: a grain or pillar target walks its path once per node.** A long path followed by many colons was read again for each colon, for every node: about a minute of hub CPU per hundred nodes. (5.903)
- **Security: an LDAP login takes a password-check slot, as a local login does,** and answers 503 when none is free. A burst of LDAP guesses all got past the login backoff. (5.905)
- **Docs: to take a role away, remove the binding, restart the API, then revoke the tokens.** The API reads `policy.yaml` only at start, so revoking first let a new login get the removed role. Handbook chapter 32 now gives the order. (5.909)
- **Security: the gitfs trees served in one update are bounded together, at 8 GiB.** Each ref was bounded at 2 GiB, but branches added up without limit on the hub's disk. A ref past the total is refused and logged. Refs are taken in name order, so many large branches can still crowd out `base`. (5.904)
- **Security: an OIDC token presented after its expiry is refused,** even inside the verifier's clock skew. It used to get a session of the full token lifetime. (5.906)
- **Security: an LDAP principal is the directory's spelling of the name,** not the username as typed. `ED` and ` ed` were separate principals that `token revoke --principal ldap:ed` did not reach. A policy binding written for another spelling of a directory name no longer matches. (5.907)
- **Security: `halite-api token revoke --principal` refuses a name without its method.** `--principal alice`, as the handbook gave it, revoked nothing and reported success. Use `local:alice`, `ldap:alice` or `oidc:…`. (5.908)
- **Security, needs a policy change: the hub's `GET /v1/events` requires `event.listen` and filters events by the caller's scope.** It streamed every event to any operator certificate. **The API service's role (`cert:CN=api` by default) must hold `event.listen` against `*`**, or the API's event stream is refused. (5.910)
- **Security: the hub's `GET /v1/jobs/{jid}` and kill route show a runner call only to its caller,** or to a caller whose scope for that runner is everything. A caller scoped to `web*` could read another operator's runner calls and their returns. (5.911)
- **Security: `event.send` refuses, for a caller whose scope is not everything, a tag about a node outside that scope, and the hub-owned `halite/job/`, `halite/run/` and `halite/hook/` tags.** A scoped operator could forge another node's lifecycle events and trigger reactions against it. (5.912)
- **Security: a runner call reaches only the targets of the rules whose argument limits accept it.** A rule that denied a keyword on `db*` still lent `db*` to a call another rule authorized, so the denied keyword reached db nodes. (5.913)
- **Security: `allow_env` and `deny_env` also judge a job's `pillarenv`.** A role allowed only `base` could send a job with `pillarenv=prod` and render with prod's pillar. A role with either list that passes a `pillarenv` outside it is now refused. (5.914)
- **Security, examples: the example `readonly` role names the grains functions that read instead of `grains.*`,** which granted `grains.set`. A policy copied from the example should make the same change. (5.915)
- **Security: `zip`, `zip_longest`, slices, list `+`, `append`, `extend` and `insert` are charged to a render's budgets.** One `zip_longest` expression could allocate gigabytes and kill the hub; copies made by the others were not counted. A list grown one `append` at a time now counts every copy, which under the default limit allows about 4,400 items built that way in one render. (5.895)
- **Security, breaking: `environ.setval`, `environ.setenv` and the `environ.setenv` state are `arbitrary_code`, and a wildcard no longer grants them.** They set the root agent's `PATH` and loader variables, which decide what later modules run as root. A role must name them. (5.881)
- **Security: event tag globs match in time proportional to the glob and the tag.** A glob of many `**` cost exponential time on the hub for every event a listener read. (5.902)
- **Security, breaking: `logrotate.set` is `arbitrary_code`, and a wildcard no longer grants it.** logrotate runs as root, and directives the function accepted, `compresscmd`, `uncompresscmd`, `su` and `olddir`, decide what it runs, as whom, and where it moves files. A role must name the function. (5.878)
- **Security, breaking: `win_registry.set_value` is `arbitrary_code`, and a wildcard no longer grants it.** A chosen value at a chosen key is a program Windows runs as SYSTEM, such as a service's `ImagePath` or a `Run` key. (5.879)
- **Security: a package name or version beginning with `/` is refused.** Chocolatey reads `/source:<feed>` as an option, so such a name installed from a feed the caller chose, running its script as SYSTEM. apt and dnf read a leading `/` as a local file. (5.880)
- **Security: the `status` beacon calls status module functions only.** A dotted name in its `functions` list was called as written, so whoever could add a beacon had root call `system.reboot` or any other function taking no arguments at every interval, outside their grants and any signature requirement. (5.882)
- **Security: `jail.start`, `jail.stop`, `jail.restart` and `jail.running` refuse a name jail(8) would read as an option or a parameter.** A name such as `-J<file>` or `command=/bin/sh` changed what jail did, as root. (5.883)
- **Security: `deny_sls` and `state_denylist` ignore case.** A tree on a file system that folds case loads `secret/x.sls` for `Secret.x`, so either deny list could be passed by changing a name's case. The allow lists still compare case. (5.885)
- **Security: the FreeBSD rc.d scripts refuse to start when the log file is a symbolic link.** Root used to `chown` the log through a link the service account could plant, giving that account any file on the host. (5.886)
- **Security: a recursive `acl` state checks each path again just before it changes it.** A path turned into a symbolic or hard link after the walk is refused, where root used to put the ACL on the file it led to. This narrows the window to one tool run; it does not close it. Do not recurse over a tree that accounts other than root can write. (5.888)
- **Security: a key-store command run as root no longer follows a link at the store's lock.** It handed the lock to the hub account by name, so a symbolic or hard link planted there gave that account any file on the host. (5.887)
- **Security, breaking: `iptables.save`, `mdadm.save_config` and `mdadm.destroy` write only the distribution's own ruleset file or mdadm.conf.** Their `path` was any file, written as root, so a firewall or RAID grant could replace `/etc/shadow` or make it world-readable. (5.889)
- **Security: a tar extraction that stops on a refused entry removes the escaping links it made before stopping.** The final link check ran only after the last entry, so an archive ending on a refused one left a link to any ancestor of the destination. (5.891)
- **Security: the API's login routes read at most 64 KiB.** `/v1/login` and the three OIDC login routes, which anybody can call, took 64 MiB bodies like every other route, so a few dozen anonymous requests could run the service out of memory. (5.892)
- **Security: every `lvm` function and state refuses a device, volume group or volume name that begins with `-`.** LVM read it as an option, so a grant for the read-only `lvm.vgs` could pass `--config` and have root rewrite any file. (5.890)
- **Security: one address may have at most 16 OIDC logins in flight.** The pending table was shared, so one anonymous client could fill it and refuse every operator's OIDC login with 503. A source past its share is now told 429. Behind a reverse proxy every login shares one share. (5.894)
- **Security: a TLS alert from a peer that never proved it was the hub is an outage, not a refusal.** One plaintext `bad certificate` record in answer to the node's hello made the agent exit for good and drop its cached pillar. A real hub's refusal, after it has verified, still does. (5.893)
- **Security: `combinations` no longer walks every subset of its input, and stops at the render deadline.** `range(60) | combinations(58)` held a hub CPU indefinitely; it now answers in milliseconds. (5.896)
- **Security: `unique`, `union`, `intersect`, `difference` and `symmetric_difference` stop at the render deadline.** A long list kept a hub CPU busy for hours past the 60-second limit. (5.897)
- **Security: a zero-padded grouped format with a huge width is linear.** `"{:02000000,}"`-style widths held a hub CPU for hours. (5.898)
- **Security: a value made of shared lists of empty strings is refused promptly.** Measuring it took hours, because empty strings counted as zero bytes. (5.899)
- **Security: YAML refuses a mapping used as a key through an alias** (`*m : v`), as PyYAML does. It let a small document hold gigabytes of key copies. (5.900)
- **Security: `import_yaml`, `import_json` and `import_text` charge the file's size to the render's budget.** A loop of imports kept a parsed copy per pass, without limit. (5.901)
- **Security, breaking: the x509 functions and states that write a file are `arbitrary_code`, and a wildcard no longer grants them.** `x509.create_certificate`, `create_csr`, `create_private_key`, `openssl_cert.pkcs12_create`, `x509.certificate_managed` and `x509.private_key_managed` wrote a PEM as root to any path, and a certificate in a trust directory is a trust anchor. (5.967)
- **A node no longer drops its stream while a large job is still arriving.** The silence check added in 5.869 counted whole lines, so a job line that took more than 5 s to arrive ended the stream part-way and was sent again on reconnect. Any bytes now count. (5.869.1)
- **A node no longer drops its stream while a large job is still arriving over HTTP/2.** The 5.869.1 fix counted bytes as they reached the stream, but HTTP/2 delivers a frame only once all of it has arrived, and the hub sent a job as one frame of up to 1 MiB. A job that took more than 5 s to arrive still ended the stream. Every halite client now asks for 16 KiB frames. (5.869.2)
- **Security: a node enrolling with `hub_ca_file` trusts only the CA that matches `hub_fingerprint`.** A file that held the real CA and another beside it passed the pin, and the node trusted and kept both. A stale `ca-retired.crt` no longer vouches for a node that has not pinned. (5.876)
- **Security, breaking: the `cache` roster reaches a node at its node ID, not at a host its grains name.** A compromised node could report another managed host in its `fqdn`, `host` or `nodename` grain and have an agentless run aimed at it run its states on that host with your ssh credentials. A node whose ID does not resolve belongs in a `flat` roster. (5.877)
- **Security, breaking: `grains.set` needs a signature on any node that requires one for any class.** A signed grain target is checked against the grains it writes, so under the recommended `[arbitrary_code, state]` a hub that had been taken over could set a grain unsigned and then run a grain-targeted signed job on any node. (5.875)
- **Security: an OIDC login can be finished only by the client that started it.** The callback accepted the authorization code and state alone, so anybody who saw the provider's redirect could post them first and be issued the operator's token. `POST /v1/login/oidc` now also returns a `login_secret`, and the callback must carry it. **Breaking** for a client that drove the flow without it. (5.871)
- **Security: only the `gitfs_base` branch is served as the `base` environment.** A branch named `base`, or a tag named like the base branch, was served as `base` beside it, so somebody who could push a branch but not the protected base could change what root nodes apply. Two refs of one remote that come out as one environment are now neither served, and the hub logs them. (5.873)
- **An upstream hub that restarts counts its relays' nodes absent until the relays report.** It knew a relay's nodes only from what the relay had said since it started, so a job sent in the seconds after a start left them out without listing them as absent, and `offline: queue` queued nothing for them. A graceful stop now writes the routes to `relay-routes.json` in `state_dir`, and the next start holds each node absent for its relay until the relay reports or two minutes pass. After a crash there is no file and the upstream behaves as before. (5.808.23)
- **Security, breaking: a signed job targeted by pillar is refused on a node whose pillar the hub compiles.** A hub that had been taken over could set the pillar key a signed target asked for on any node, and run the signed job there. Target signed jobs by name, glob or grain. A node that renders its own pillar still evaluates such a target. (5.874)
- **Security: an LDAP `memberOf` group outside `ldap_group_base_dn` no longer grants roles, and the setting is now required.** The role map names groups by their bare names, and `memberOf` lists every group a user is in, so a user who could create a group anywhere in the directory could name it after a mapped group and get its roles. **Breaking:** a configuration that reads `memberOf` (the default) without `ldap_group_base_dn` is refused at startup; set it to the subtree that holds your mapped groups. (5.870)
- **Security: the release gate refuses a bare binary in a release.** `relsign verify -published` skipped files the manifest lists but a release does not carry, so a tampered binary named like one could be published beside a correctly signed set and pass the gate. A release may now carry only its archives, SBOMs, the manifest and their signatures. (5.872)
- **Security: a node's metrics listener refuses a scraper from a retired CA on the connection it already holds.** It checked `metrics_client_ca` only at the TLS handshake. So after `keys rotate-ca finish`, a scraper from the old CA kept being served for as long as it kept its connection alive; Prometheus 2.55.1 does, between scrapes. Every request now verifies the scraper's certificate against `metrics_client_ca` as it is now. One that fails gets 403 `this certificate is not trusted by metrics_client_ca`, and the node logs `refused a metrics scrape on an open connection`. This also refuses a scraper certificate that has expired since the connection was made. DIVERGENCE 5.863.1.
- **Security: the file execution functions no longer act through a link that another account planted in a directory above their path.** 5.861 did this for the file states. But a root job running `file.remove path=/home/deploy/app/bin/conf`, with `~/app` made a link to `/usr`, still removed `/usr/bin/conf`. In the same way, `file.rmdir` removed a root directory, `file.mkdir` and `file.makedirs` made directories there, `file.move` moved root's file out or a file over it, `file.hardlink` linked it out, `file.truncate` emptied it, `file.seek_write` wrote into it, and `file.copy` copied it out. Each now opens the directory, checking every component on the way, and acts inside it. A link only root could have made is still followed. **These functions now fail, and name the link, where the path's directory is reached through a link another account made.** Name the real directory instead. **`file.hardlink` with a `src` that is itself a link now links the file the link leads to on every platform**, as it already did on FreeBSD and macOS. `file.move` across file systems now also moves a link or a directory, to a path that does not exist yet. DIVERGENCE 5.861.1.
- **A node now reconnects when its stream goes silent without closing.** A wedged hub, or a firewall or NAT that dropped the connection silently, left the node reading a dead stream and receiving no jobs until TCP gave up, which with some failures is never. The hub now tells each node its ping interval, and a node that hears nothing for three intervals (at least 5 s) reconnects. A hub older than this sends no interval, and its nodes behave as before. **`hub_alive_interval` is now a hub setting:** the node never read it, and a hub that set it was wrongly warned that it was ignored. DIVERGENCE 5.869.
- **Security: a node whose certificate has expired is not issued a new one without an operator.** `/v1/enroll` takes no client certificate, and a request signed by an enrolled node's key was issued a new certificate at once once the node's had lapsed. This was in every mode, `manual` included, with no operator and no token, so a key taken from a decommissioned host or a backup was good for ever. Such a request now waits for `halite-hub keys accept`, or in token mode for a token that spends, as a first enrollment does. **A node that comes back after its certificate lapsed and enrolls with its old key is now told to wait, and exits 2, until an operator accepts it.** The documented recovery, `keys delete` then `enroll --force` then `keys accept`, is unchanged. DIVERGENCE 5.865.
- **A command that exits 0 no longer fails when a process it started keeps its output open.** `service X restart` whose daemon kept the caller's stderr failed its state with `exec: WaitDelay expired before I/O complete`, and so failed the highstate, though the restart had worked. `cmd.run 'sleep 6 &'` failed the same way. A non-zero exit is still a failure. DIVERGENCE 5.867.
- **`pkg.latest` on FreeBSD no longer reports an upgrade that did not happen.** When pkg's catalogue was out of date, `pkg rquery` printed "The provides database is up-to-date." before the version, and the state took that sentence for the new version. It reported the package upgraded, ran `pkg install` for nothing, and fired every `watch` on the package, so a service restarted on every nightly run. DIVERGENCE 5.868.
- **Security: `keys rotate-ca finish` now closes the connections the old CA admitted.** The hub stopped trusting the old CA for new connections. But a node or an operator that already had a connection open was still served on it, for as long as it kept the connection busy. This included a node's job stream, and a holder of a certificate minted with the old CA's key. Within one reconcile interval of `finish`, the hub now closes those connections and logs how many. A request on such a connection is refused with `this certificate is from a CA the hub no longer trusts`. Nothing changes before `finish`. DIVERGENCE 5.863.
- **A hub whose `ca.crt` holds the ML-DSA-87 CA ignores it there and can start a CA rotation.** The CA counted as trusted, so `keys rotate-ca begin` refused with "holds 2 CAs … no one CA to rotate from", and `status` listed it under `trusts`. The hub now leaves it out of what it trusts. It logs a warning at startup naming `ca.crt`, and `status` lists the CA on an `ignored in ca.crt` line (`ignored` in its JSON). The CA is still sent to nodes once, from `ca-mldsa87.crt`. Remove it from `ca.crt`, or run `rotate-ca begin`, which rewrites the file without it. DIVERGENCE 5.864, issue 1037.
- **An operator command started while `keys operator create` re-issues that operator's certificate no longer fails.** The command wrote the key and then the certificate in place, so a command loading the pair at that moment could find a file half written, or a new key beside the old certificate, and exit with "do not go together". Each file is now replaced by rename, and an operator command reads a pair that does not match again for up to a second before it reports it. A pair that is wrong for good is reported a second later than before, and a destination that is a symbolic link is now replaced rather than written through. Run on macOS and FreeBSD 15.1 (in a jail); not on Linux or Windows. DIVERGENCE 5.866.
- **Security: the other file states no longer act through a link that another account planted in a directory above their path.** 5.857 did this for every write. But `file.absent name=/home/deploy/app/bin/conf` with `~/app` made a link to `/usr` still removed `/usr/bin/conf` as root. `file.symlink` with `force` replaced it, `file.touch` set its times, `file.copy` copied it out from a `source` reached that way, `file.rename` moved it out or moved a file over it, and `makedirs` made directories there. Each now opens the directory, checking every component on the way, and acts inside it. A link only root could have made is still followed. **These states now fail, and name the link, where the path's directory is reached through a link another account made.** Name the real directory instead. `file.copy` also holds a `source` that is itself a link to the rule `file.managed` uses for its `name`. The execution functions `file.remove`, `file.move`, `file.hardlink`, `file.mkdir`, `file.rmdir`, `file.truncate` and `file.seek_write` still act by path. DIVERGENCE 5.861.
- **Security: an event bus offset with a segment below 1 is refused.** `Last-Event-ID: -9223372036854775808:0`, or the same as `from`, from anyone allowed to follow the bus held a hub CPU core for about 9.2e18 loop steps, and closing the request did not stop it. `-1:0` and `0:0` were wrongly told that events had been pruned. They are now refused as malformed, with a 400 on the hub route. DIVERGENCE 5.859.
- **A token for a removed or disabled local account is now revoked ten seconds after the change to `accounts.yaml`, not at once.** It is still refused at once, and the person still cannot log in. A file read while it was being saved, cut after one complete account, looked like a removal of everyone after that account, and revoked their tokens for good. A revocation now waits until the file has held the change for ten seconds, and happens then even if the token is not used again. **Putting an account back within ten seconds of removing it no longer revokes its tokens.** A save that pauses part-way for longer than ten seconds can still revoke them, so save the file whole: write a copy and `mv` it into place. DIVERGENCE 5.858.1.
- **Extensions can run as `extension_user`.** With it set, every extension failed to start with `fork/exec <executable>: permission denied`. The bundle was readable by root alone, its working directory was made for root, and both were inside a state directory that account cannot enter. Extensions now live beside the state directory, in `<state dir>-ext` (`/var/db/halite-node-ext` on a BSD). The bundles there are readable and runnable by the account's group but not changeable by it. Each extension has a working directory the account owns. The state directory stays root's alone. Run `saltutil.sync_all` once after setting it: bundles fetched before are not moved. A program not running as root (the hub, as shipped) cannot drop to another account: it now starts no extension and logs that `extension_user` is why. An extension the account cannot reach is refused before it starts, and the error names the directory. DIVERGENCE 5.862, issue 926.
- **Security: a file is no longer written through a link that another account planted in a directory above it.** 5.854 refused the chown and chmod. But `file.managed name=/home/deploy/app/bin/tool` with `~/app` made a link to `/usr` still wrote `/usr/bin/tool` as root, before failing. `file.recurse` wrote its tree, and made its directories, through a link the account made under its destination. Every writer now opens the file's directory, checking each component on the way, and writes inside it, as 5.854 already did for a chmod and chown. A link only root could have made is still followed. **A write reached through a link another account made, such as a `~/.config` that a dotfiles manager made a link, now fails and names the link.** Name the real directory instead. `file.recurse`'s `clean` now removes inside the destination it opened. DIVERGENCE 5.857.
- **An API that reads `accounts.yaml` while it is being saved no longer revokes local tokens.** Saving the file in place -- an editor, `cat >` -- leaves it empty for a moment, and the API took that as a file with no accounts: a token used in that moment was refused and revoked for good, so it stayed refused once the file was saved. An empty file, one of only comments, and one with `accounts:` and nothing under it are now refused instead, which refuses local logins and tokens while it lasts and revokes nothing. **A service whose `accounts.yaml` is one of those now refuses to start; write `accounts: {}` or remove the file.** A file caught after its first complete account can still look like a removal of the accounts after it, so **save the file whole: write a copy and `mv` it into place.** DIVERGENCE 5.858.
- **Encrypted pillar no longer fails when many nodes ask for it at once.** Each encrypted value is one `gpg` run, and with enough running at once gpg-agent ran out of secure memory and refused some with `Cannot allocate memory`, failing those nodes' whole pillar. With an RSA-2048 key that began at 9 at once, so a hub with 9 or more nodes refreshing pillar together, for example after a restart, could hit it. **A halite program now runs at most 4 decryptions at once**; measured, that costs no throughput, because the agent decrypts no faster beyond 2 to 4. A decryption still fails after `gpg_timeout`, including time spent waiting for its turn. **Also add `auto-expand-secmem` to `gpg-agent.conf` in your `gpg_home` and restart the agent:** the hub, `halite-hub ssh` and a lint each run their own 4. DIVERGENCE 5.856.
- **`ssh_auth.present` with a bare key and no `enc` now writes a usable line.** It wrote the key with no type (`" AAAA…"`), which sshd skips, and reported the key present. The type is now read from the key itself. A state now fails if `enc` contradicts the key, or if there is no `enc` and the type cannot be read from `name`. Before, both of these wrote a line that sshd would not use. DIVERGENCE 5.855.
- **`file.directory` with `makedirs: true` and no `dir_mode` works.** It failed every time with "The dir_mode for … is invalid: empty mode". The parents it makes are now 0755, as the parameter has always said. DIVERGENCE 5.854.1.
- **`keys rotate-ca begin` now names the new CA by the UTC time to the second, not only the date**, for example `halite enrollment CA 2026-12-15 20:31:07 UTC`. Before, a rotation begun on the same day as an earlier one made a CA with the same name as the one it replaced, and `begin`, `status` and the trust lists showed that name twice. CAs already made keep their names. DIVERGENCE 5.834.2.
- **`halite-node doctor` and `halite-api doctor` now check every CA in `ca.crt`, even two with the same name.** Two CAs made by `keys rotate-ca begin` on the same day have the same name. The check kept only one of them, so a CA about to expire could be reported as passing, depending on the order of the file. Each CA is now listed by name and fingerprint, as `halite-hub doctor` already did. DIVERGENCE 5.835.1.
- **Security: a file state no longer follows a link that another account planted in a directory above its `name`.** `file.directory name=/home/deploy/app/bin user=deploy` with `~/app` made a link to `/usr` gave `/usr/bin` to deploy, as root. Every chmod and chown that a file state makes went the same way, including those for `file.managed` and `file.recurse`. A link that is above the path and could have been made by an account other than root is now refused, by name, as 5.558 already refused one at the path's end. Links that only root could have made, such as `/var/run`, are still followed. DIVERGENCE 5.854.
- **Security: the node keeps its state and cache in directories of its own.** It shared `/var/lib/halite` (`/var/db/halite` on the BSDs) and `/var/cache/halite` with the hub, and `make install` gives those to the hub's account. So on a host running both, that account could replace the record that stops a signed job being run twice, or the node's cached pillar, which the root node then read. **The node's defaults are now `/var/lib/halite-node` (`/var/db/halite-node` on the BSDs) and `/var/cache/halite-node`, root's.** The hub and the API keep theirs. **On its first start after the upgrade, a node whose `state_dir` is unset moves its own entries out of the old directory.** It moves only what root left there, and only into a node directory that is missing or empty. It copies `ext` and `ext-work`, which the hub used too. If a move fails, the node stops and says to move the files by hand or set `state_dir` to the old directory. Nothing moves into the new cache; it is fetched again. That includes the file backups `file.list_backups` and `file.restore_backup` read: those taken before the upgrade stay under the old cache directory, where those functions no longer look, so copy any you still need. Run `make install` again to create the two directories. Afterwards the node's leftovers in the old cache, and on a host with no hub the old state directory, can be deleted. A node whose `node.yaml` sets `state_dir` or `cache_dir` is not changed. `halite-node doctor` has a new check, **state directories**, and the node warns at startup when its directories are not root's or another account can write them. DIVERGENCE 5.853.
- **Security: the configuration root and `pki_dir` are now root's, and a grain provider someone else could have written is not run.** `make install` made `/etc/halite` (`/usr/local/etc/halite` on the BSDs) and its `pki` directory the hub account's. A node runs as root and trusts what is in them, so on a host running both, the hub's account could put a program in `grains.d` that the node ran as root, or replace the node's keys. **`make install` run as root now makes both root's, and makes only `pki/hub` the hub's. Run it again on an existing host to correct the owners.** If the hub's `pki_dir` still has the flat layout from before 5.836, start the hub once first, so that it moves its files into `pki/hub`; afterwards it cannot. **The node now skips a `grains.d` program, with a warning, unless it and the directory are owned by root or the node's account and are writable by neither group nor others.** DIVERGENCE 5.852.
- **Security: sysrc's `file` must now be an rc.conf or loader.conf.** sysrc reads a file by running it as root, so `sysrc.get` and `sysrc.show`, both read-only, ran any file a caller named, including one another account had written in `/tmp`. **Every sysrc function now refuses a `file` that is not** `/etc/rc.conf`, `/etc/rc.conf.local`, `/boot/loader.conf`, `/boot/loader.conf.local`, or a file in `/etc/rc.conf.d`, `/usr/local/etc/rc.conf.d` or `/boot/loader.conf.d`. A state that used another path now fails, with a message naming these. DIVERGENCE 5.851.
- **Security: `sysrc.get` and `sysrc.absent` can no longer write rc.conf.** They passed `name` to sysrc unchecked. sysrc treats `name=value` as an assignment, even in a read, and writes it unescaped. So a role granted only `sysrc.get`, or a test-mode `sysrc.absent`, could put shell into rc.conf, which runs as root at the next sysrc read or at boot. A name that is not a shell variable name is now refused by every sysrc function, as `sysrc.set` already did. DIVERGENCE 5.850.
- **Security: `sysctl.get` can no longer set a kernel parameter.** It passed its `name` to `sysctl -n` unchecked, and sysctl treats `name=value` as an assignment even beside `-n`, so a role granted only the read could set any parameter as root, such as `kernel.core_pattern`. A name that is not a sysctl key, or that begins with `-`, is now refused by `sysctl.get`, `sysctl.assign` and `sysctl.present` before sysctl runs. DIVERGENCE 5.849.
- **Security: `nftables.check` and `nftables.list` now check every name they pass to nft.** `check` took any `family` and put it in an `nft -f` script, so a caller could make nft include a root-only file and get its lines back in the error. `list` passed `family`, `table` and `chain` to nft, which reads its arguments as one command line, so a `;` ran a second command, such as `flush ruleset`, from a read-only grant. `check`'s `family` is now one of nft's six families, like every other nftables function, and a name holding whitespace, a quote, `;`, a brace, `#` or a control character is refused. DIVERGENCE 5.848.
- **Security: `mine.send` is now `arbitrary_code`, and `mine.update` refreshes only what the node is configured to publish.** Both called whatever function the caller named, and a wildcard grant of `mine.*` or `*` covered them, so a role holding only the mine could run `cmd.run` as root on its nodes. **A role must now name `mine.send`**, and a node requiring signatures for `arbitrary_code` requires one for it. **A `mine.update` whose `mine_functions` argument adds or redefines a function is refused**; the argument now selects from the node's own `mine_functions`, and a listed alias now refreshes its configured definition, which it did not. A refusal for arbitrary code now says so under a pattern such as `mine.*`, not only under `*`. DIVERGENCE 5.847.
- **A hub with reactor rules reads its event bus far more cheaply.** A reactor decoded every event on the bus and then threw away the ones its rules do not name. It now reads each event's tag first and decodes only those it watches. Reading 20,000 events that match nothing took 6.4 ms instead of 46.9 ms. On a FreeBSD relay that was filing a million returns, the reactor had been 11% of its CPU. What a reactor reacts to is unchanged. (DIVERGENCE 5.808.21)
- **A busy hub or relay writes its event bus and its log in batches.** Each event and each log line was written with a system call of its own, under a lock, and every request that published or logged waited its turn. On a FreeBSD host, a relay filing a million returns from 25,000 nodes spent 660 hours, summed across its requests, waiting on those locks, and reached 16 GB. Events and lines that queue while one is being written are now written together by the next caller: the same run waited 42 hours and peaked at 6.5 GB. Whether it filed the returns faster was not measured (DIVERGENCE 5.808.20). Order, offsets, segment rotation and the immediate sync of `halite/auth` and `halite/key` events are unchanged, and a caller still returns only once its record is written. The periodic sync of the event bus no longer holds the bus's lock. (DIVERGENCE 5.808.19)
- **A relay holds far less memory while its upstream is away and its nodes keep returning.** Every return it spooled kept a goroutine waiting on the spool's one lock. On a FreeBSD host, a million returns arriving with the upstream down left 743,311 of them waiting, and the relay reached 22 GB. Returns to be spooled now wait in a queue, as their bytes, for one writer, and the relay peaked at 16 GB in the same run. The queue never holds more than the spool would accept: a return that would not fit in `relay_spool_max_size` is refused when it arrives and counted in `halite_relay_spool_dropped_total`, as before. Most of the remaining 16 GB is node requests waiting to be logged and published, which this does not change. (DIVERGENCE 5.808.18)
- **A relay drains its spool about ten times faster after an upstream outage.** It sent one spooled return at a time and waited for each, and the upstream makes each return durable before it answers, so every return paid a sync of its own. On a FreeBSD host with ZFS, a million spooled returns took 41.5 minutes to drain. A drain now has up to 32 returns on their way at once, and the same million took under 4 minutes. Returns are still handed out oldest first, but the upstream may record the returns of one batch of 32 in a different order. When the upstream goes away during a drain, the "a spooled return could not be sent" warning is now written once per 10 seconds, with the others counted. (DIVERGENCE 5.808.17)
- **A hub holds far less memory after a start when its job store is large.** Four scans of the job store -- filling the offline queue's index, warning of batches left batching, closing orphaned runner calls, and settling expired jobs every minute -- decoded every record whole, with the names of every node each job reached. On FreeBSD, an upstream with 200 records of a 25,000-node estate (238 MB) peaked at 750–850 MB on a start; it now peaks under 100 MB, and knows its fleet as fast. The scans read only the fields they need. DIVERGENCE 5.808.16.
- **A relay now says when it is still telling its upstream who it has.** It logged a fleet sync only when the sync finished, so a slow reset — a part every 8.3 s in RL9 — left it silent for minutes while returns waited behind it, and it looked dead. Every 10 seconds until the sync finishes it now logs `still telling the upstream the fleet changed`, with the parts and nodes acknowledged so far, the part it is waiting for, and how long it has taken; the line at the end says how long the whole sync took. A sync that finishes inside 10 seconds logs nothing more than before. DIVERGENCE 5.808.13.
- **A relay's fleet reaches a restarted upstream in seconds again once the upstream's records of its nodes are stale.** The upstream wrote each relayed node's cache file before the next and answered the relay's part only after the last, so whenever its records were older than half of `grain_stale_after` (30 minutes by default) a 1,000-node part took 1.7 s on FreeBSD ZFS and 8.3 s on AWS, and the relay looked stuck meanwhile. It now records them as it does a direct node's: in memory at once, written afterwards. On FreeBSD, 25,000 nodes behind a relay were known again in 6 s where they took 46–48 s. DIVERGENCE 5.808.12.
- **Security: `dnsutil.hosts_append`, `hosts_remove` and `parse_hosts` now work on the system hosts file only.** They took any path as `hostsfile` and used it as root, so a `dnsutil.*` grant could write a sudoers rule or a root SSH key, rewrite any file, or read the `key value` lines of any file. A `hostsfile` other than the hosts file is now refused. **A tree that names a second hosts file must use `file.*` for it.** DIVERGENCE 5.845.
- **`halite-hub undo-pki-layout` and `halite-node undo-pki-layout` move a `pki_dir` back to the flat layout for a rollback to an older binary.** Rolling back across the per-role `pki_dir` layout meant moving `hub/*` and `node/*` up by hand, and on a host that runs both the order decided which `ca.crt` the older hub got: the wrong order left the node's, and nothing failed loudly. The command keeps the hub's, never overwrites (a differing top-level file stops it with nothing moved, naming every such file), finishes an interrupted run when rerun, and has `--dry-run`. It does not check that the hub and node are stopped; stop them first. Run with the older binaries on hub-only, node-only and shared hosts (DIVERGENCE 5.846).
- **Security: LDAP over StartTLS no longer trusts bytes sent before the TLS handshake.** Bytes that followed the directory's StartTLS answer in plaintext were kept and read after the upgrade as if TLS had carried them. An on-path attacker could add a bind success there and log anybody in with any password. Such a connection is now refused. LDAPS was not affected. DIVERGENCE 5.844.
- **Security: removing or disabling a local account now ends its API access without a restart.** `halite-api` read `accounts.yaml` only at start and never checked a token's account, so a removed or disabled person could keep using their tokens and log in again for new ones, even after `token revoke --principal`, until the service restarted. It now reads the file again when it changes. A removed or disabled account's tokens are refused and revoked at their next use, its logins are refused, and its open event streams end. **An `accounts.yaml` that will not parse now refuses every local login and token until it is fixed**, which includes break-glass accounts. DIVERGENCE 5.842.
- **`halite-hub keys reset-renewals <node>` gives a node at the renewal limit its 8 renewals back without enrolling it again.** The node's certificate and key are untouched; the replaced serials move to the deleted certificates, so they stay denied and on the CRL until they expire, also after a restart. Each reset is recorded (time, node, OS account, `--reason`, the serials) and `halite-hub keys resets [<node>]` lists them. `--dry-run` shows what would move. It refuses an unknown node, a revoked one, and one with nothing counting against the limit. The refusal at the limit now names it. Anyone who can run `halite-hub keys` on the hub host can run it, as with `keys delete`; the account recorded is the OS account, and SUDO_USER when set, which the hub cannot verify. DIVERGENCE 5.843, issue 1036.
- **Security: the handbook's reactor example no longer gives a node's events `cmd.run` on every node.** Chapter 20's policy bound `reactor:watch` to `cmd.run` on `'*'` with any argument. Its reaction put the event's `path`, which the node writes, into a shell line, and into the YAML as bare text. The example now announces the change with `event.send` and runs nothing on a node, quotes the path with `yaml_dquote`, and its role holds only `event.send`. **If you copied the old example**, take `cmd.run` out of the reactor's role and the path out of the command line. DIVERGENCE 5.840.
- **A node refused at the renewal limit is now told when renewal is allowed again.** The refusal names the time (UTC) the oldest replaced certificate expires, and says when that is not before the certificate the node holds expires, so waiting alone would leave it without one: delete the key with `halite-hub keys delete` and enroll again. The limit and what counts against it are unchanged (DIVERGENCE 5.841).
- **`keys rotate-ca status` and `finish` now say what they do not count.** A certificate the enrollment CA signed and that is kept outside `pki_dir` (a metrics scraper's client certificate, say) is invisible to the hub, and `finish` stops trusting the old CA. `status` prints a `not counted:` line while the old CA is trusted (and `not_counted` in `--out json`), `finish` prints it before it acts without asking, and the runbook has the step. Reissue those certificates before `finish`.
- **A renewal the hub asks for during a CA rotation no longer counts against a node's limit of eight.** The hub decides it asked from its own record (the node was last sent an older bundle than the hub's CAs now are, or holds a certificate from a CA it no longer issues from), never from the request. The renewal that brings the node level is not counted; the next one is, so a node renewing in a loop against an unchanged bundle is still refused at eight. A node already refused must still wait or be deleted and enrolled again (issue 997, DIVERGENCE 5.838).
- **Security: targeting on pillar now needs permission to read pillar.** Which nodes a `-I`/`-J` target matches says what their pillar holds, so a role with only `test.ping` on `'*'` could recover any node's secrets one prefix at a time from a job's node list, or from what the `mine.get` runner returned. A target with a pillar term, directly or inside a nodegroup, is now refused unless a rule with target `'*'` names a pillar reader (`pillar.items`, `pillar.raw`, `pillar.get`, `config.get`, or the runner `pillar.show_pillar`). **A role that targets on pillar without one is refused now**: name `pillar.get` in it, or target by ID, grain or list. DIVERGENCE 5.839.
- **UPGRADE NOTE: `pki_dir` is now a root, and the hub and a node on one host no longer share `ca.crt`.** The hub and the API keep their key material in `<pki_dir>/hub/` and a node in `<pki_dir>/node/`. A node's renewal used to write the bundle it was sent over the hub's own `ca.crt` when they shared a directory, which in a CA rotation made the hub see its CAs change, ask for another renewal, and use up the node's limit of eight. **Files move on first start**: the first time a hub, node or API (or `doctor`, `keys`, `enroll`) starts on a flat directory, it renames its own files into its subdirectory, keeping owner and mode, and logs each (`pki_dir layout: moved ca.key into ...`). It refuses to start, naming the files, if the same name exists in both places with different contents. On a shared host `ca.crt`, `ca-retired.crt` and `template-random.key` are copied for the other program and then moved by it, in either start order. **Going back to an older binary needs the files moved up again**; a hub would make a new CA. **Anything outside halite that reads `<pki_dir>/ca.crt`, `operator-*` or the other files by path must be repointed**: a metrics scraper's client certificate, `metrics_client_ca` (`<pki_dir>/node/ca.crt` on a node, `<pki_dir>/hub/ca.crt` on a hub), backup jobs. `--pki-dir` is the root; `relay_pki_dir` is read as a root too and an identity enrolled before this is moved into its `node/`. Not fixed: the bundle the hub sends carries the ML-DSA-87 CA twice (issue 997 item 3, DIVERGENCE 5.836).
- **`keys rotate-ca` run as root now leaves its files owned by the hub account.** `begin` wrote `ca-next.key`, `ca-next.crt`, `ca-rotation.json` and `ca.crt` as root, so the hub could not read them and `keys list` and `keys rotate-ca status` failed with `permission denied`. Every phase now gives what it writes the owner of `pki_dir`. A rotation begun by an earlier build needs those files `chown`ed by hand (issue 997 item 1, DIVERGENCE 5.834).
- **`halite-hub doctor` no longer fails during a CA rotation.** Between `keys rotate-ca begin` and `finish`, `ca.crt` holds two CAs, and the certificate check failed with "more than one PEM block where one certificate was expected", then said the CA has no rotation. It now checks each CA in the file and names the one that is expiring or expired, and its advice for the enrollment CA points at `keys rotate-ca`. The handbook no longer says there is no CA rotation (issue 997, DIVERGENCE 5.835).
- **On Windows, a refused replace says when it was the fallback that refused.** On a filesystem without POSIX rename semantics the error now ends `(MoveFileEx, because ...)`, naming why the fallback ran. It read the same as a refusal from the POSIX rename. DIVERGENCE 5.833, issue 799.
- **The enrollment limiter's `Retry-After` is now rounded up to the second, not to the nearest.** An address refused for going over its budget could be told to wait 9 seconds when 9.4 were needed, and come back early and be refused again. `Retry-After` can now say up to a second more than before. DIVERGENCE 5.832.
- **An extension that refuses to start now says why even when it exits first.** A refusal could be reported as only `write |1: broken pipe` when the extension had gone before the host's greeting was written, dropping the reason it printed (for example, that a signing key is P-256). The reason is now appended. DIVERGENCE 5.825.
- **A hub that starts with a batch still `batching` now warns, naming each job.** A batch does not resume by itself after a restart, deliberately, but the hub said nothing and the job showed `batching` with nodes never reached. The warning names the job and `halite-hub jobs resume <jid>`; a batch past its expiry is left out. It resumes nothing (issue 1017, DIVERGENCE 5.826).
- **A node or relay whose certificate has expired says so, instead of promising another try.** Renewal presents the certificate it renews, so an expired one cannot be renewed; the hourly warning said "trying again at the next check" regardless. It now says the certificate has expired and that it is replaced by `halite-hub keys delete` then `enroll --force`. Renewal across a hub outage is otherwise unchanged: a try at every check from half the certificate's life, each bounded to 30 seconds, never given up (issue 1017, DIVERGENCE 5.827).
- **A beacon event the hub could not take is kept and sent when it can, where it used to be dropped.** The node logged one line and forgot the event, and an `on_change_only` beacon had already recorded it, so it did not say it again. Events are now written to `beacon-spool` under `state_dir` and sent in order, when the next event arrives and every 30 seconds. An event can arrive twice if the hub recorded it and the answer was lost, and arrives stamped with the time it is received (issue 1017). DIVERGENCE 5.828.
- **Security: a node can no longer test another node's pillar through a mine read.** A node's `mine.get` target could contain `I@` or `J@` terms, and whether a publisher's entry came back told the node whether that publisher's pillar matched, so a node allowed to read a mine function across the estate could recover other nodes' secrets one guess at a time. **A node's mine target with a pillar term is now refused (403)**, as the target kind, inside a compound, or through a nodegroup. Salt allows it; target by ID or grain instead. The operator's `mine.get` runner is unchanged. DIVERGENCE 5.824.
- **Security: a node can no longer choose which node its event's reaction targets.** A reaction's `data['id']` came from the event's body when the body had one, so a node that sent `{"id": "db1"}` made the usual `tgt: {{ data['id'] }}` reaction run at db1, or at `*`. For a node's event, `data['id']` is now always the node whose certificate posted it. Events sent through the API still take `id` from the body. DIVERGENCE 5.821.
- **A state that fetches a file this node has never held waits for a hub that is restarting.** It tries every 2 seconds for up to 30, where it failed at once. A file already cached is still served from the cache without waiting, and after one wait that fails in vain the other uncached files fail at once for 30 seconds (issue 999).
- **The API's event stream gives a client an id before its first event, and says when the hub ended it.** `GET /v1/events` (SSE) had no id until an event came, so a client that reconnected after a hub restart with none resumed at `latest` and skipped what was recorded meanwhile. It now sends the hub's start offset as the id, and a comment when the hub ends the stream. The WebSocket stream is unchanged (issue 999).
- **`jobs resume` of a batch the hub is still delivering is refused, not started a second time.** A second delivery loop read the same remaining nodes and sent each the job again. The refusal says the hub still has it and names `jobs kill`. A batch the hub restarted away from resumes as before (issue 999).

- **Security: a node can no longer be sent another node's jobs, or read a mine entry restricted to another node, by reporting that node's `id` grain.** The hub matched job targets and mine `allow_tgt` against grains as each node reported them, so a node claiming `id: db1` was also sent every `G@id:db1` job, and read entries published with `allow_tgt: id:db1`. Targets now see `id` as the node's certificate ID. `cache.grains` still shows what the node reported. A `G@id:x` target now also matches node `x` when it has not reported an `id` grain, or has not connected yet, as `x` does. DIVERGENCE 5.817.
- **Security: a node can no longer be sent another node's pillar by reporting that node's `id` grain.** The hub compiled pillar with the `id` the node sent, so a compromised node claiming `id: db1` matched a top entry on `G@id:db1`, and a tree choosing files by `grains['id']` gave it db1's file. The hub now compiles with `id` set to the certificate's node ID (the roster's for `ssh`), for targeting, templates and `salt['grains.get']` alike. Nothing changes for a node that reports its own ID, which `halite-node` does; a `G@id` top entry now also matches a node that sends no `id` grain. DIVERGENCE 5.816.
- **An orchestration no longer sends new steps while the hub is stopping.** A step cut short by the stop failed, and the steps after it that did not require it were sent anyway. They now fail unsent, saying the hub was stopping, and a step that was waiting says its job may have finished and names `jobs show` (issue 999).
- **An orchestration whose hub stopped no longer says `running` for ever.** The next hub to start marks it `interrupted`, with the steps it had, and logs a warning naming it. It resumes as before (issue 999).

- **`halite-hub event listen` resumes after a hub restart** instead of exiting 0 with no message, which a script read as the end of the stream. It says on stderr that the stream was cut, waits for the hub, and carries on from the last offset it saw. Against a hub that predates this release, a listener that had seen no event yet still misses what happened while the hub was away (issue 999).
- **Security: a pillar template can no longer run commands on the hub.** The hub compiled pillar with every execution module available to `salt[...]`, so anyone who could write the pillar tree could run `cmd.run`, write files, or read the hub's files on the hub, where the CA keys are. Pillar compiled by `serve`, by `ssh` for roster targets, and by `halite-hub doctor` now gets SPEC 25.5's hub-safe set only: the read-only `grains` and `pillar` functions, `config`, the `hashutil` digests, base64 and HMAC, `random`, and `defaults`. **A pillar tree that calls anything else in a template stops compiling on the hub**, and the hub's log names the function. `data.*` and `network.*` are not in the set although SPEC lists them: on the hub they read and write the hub host. A node compiling its own pillar with `--local` is unchanged. DIVERGENCE 5.813.
- **`halite-node enroll --wait` no longer exits when the hub restarts.** Once the hub has answered, it waits through the silence for `keys accept`. A hub that never answers still fails on the first request (issue 999).

- **`halite-hub run` and `POST /v1/run` wait out a hub restart.** A highstate that changes the hub's configuration restarts it, and `run` then exited with `connection refused` although the job completed. Both now keep asking for up to a minute without an answer. If the hub stays away, `run` names the job and `jobs show`, and exits 3; the API answers 502 with the jid, and its 504 now carries the jid too (issue 999).
- **A node no longer throws away a return the hub cannot take.** After about 15 seconds of failed posts, at a stop, or with its return queue full, it writes the return to `state_dir/return-spool` and sends it when the hub is back. Before, the job had run and the hub showed the node as missing. A job already settled as `partial` stays partial, with the late return filed in it (issue 999).
- **[Upgrading from 0.2.0](docs/upgrading-from-0.2.0.md) puts this release's crypto changes in the order an estate must take them**, run end to end from a 0.2.0 hub and nodes. Read it before upgrading. What it found that the entries below do not say (DIVERGENCE 5.810):
  - **Keep the 0.2.0 `halite-hub` binary until every node is upgraded.** The new `halite-hub run` refuses a P-256 `--sign-key` and signs a P-384 key over SHA-384, which a 0.2.0 node cannot check. The old binary still signs through the new hub, so jobs for 0.2.0 nodes are signed with it.
  - **Give every node a P-384 signer key before upgrading it**, beside its P-256 one. The new node skips the P-256 key, and with no other it refuses every signed job, including the one that would fix its configuration. A 0.2.0 node accepts the P-384 line, but does not start with the ML-DSA-87 line or a P-384 `extension_trust_keys` line, so those wait until it is upgraded.
  - The operations guide said to upgrade nodes before the hub. The hub can go first; the deadline is each node's next renewal.
- **`simfleet run -return-after D` and `simfleet submit -offline queue`**, for lab runs: the first holds each simulated node's return D after its job arrives, so a hub or relay can be stopped while returns are still to come; the second sends a job that waits for matched nodes that are not connected. Both are recorded in the run's files. DIVERGENCE 5.808.1.
- **A relay's spool drains while the relay stays connected, and fast.** A spooled return the upstream refused stopped the drain until the relay next reconnected; with the relay up, 2,000 returns sat in its spool for over eight minutes. A connected relay now drains again every 30 seconds. A drain also listed the spool directory twice per return, which made 25,000 returns drain at about 23 a second on FreeBSD; it now lists once, about 15,000 a second for the spool's own part. A session that failed could leave a second drain running, sending every return twice; that is fixed too. The upstream now accepts a return for a node its relay holds absent, which it refused after the change below. DIVERGENCE 5.808.5, 5.808.6.
- **An upstream no longer runs out of memory when a relay reconnects.** Each part of a relay's fleet update started a delivery of queued jobs, and every delivery that arrived before the first had finished read the hub's whole job store again. On AWS, with 100,000 relayed nodes, one reconnection had 54 reads running at once, and the upstream went from 0.5 GB to 27.9 GB in eight seconds and was killed. The store is now read once per hub start. DIVERGENCE 5.808.8.
- **A relay sent more returns than its upstream can take keeps working.** Each return waited in memory for one of 63 request slots with nothing bounding how many waited, logged a warning of its own when it gave up, and the logger encoded every line while holding its one lock. On FreeBSD, 3.75 million returns through a relay of 25,000 nodes left 644,553 goroutines, and the relay's own session waiting behind the logger, so it never told its restarted upstream which nodes it had. At most 25,000 returns now wait; the rest go to the spool. Each of the two per-return warnings is written once per 10 s with a count of the ones held back (`not_logged_since_last`). The logger encodes before taking its lock. With every core, the same burst held the relay at 6.55 GB, where it had passed 32 GB, and the restarted upstream knew every node in 7 s. DIVERGENCE 5.808.10.
- **A queued job reaches the nodes a relay brings back together**, one message per relay and one write to the job's record, instead of a read and rewrite of the whole record per node: 50,000 queued nodes of a 100,000-node job took 4.6 s on FreeBSD where at 8.5 a second they took over an hour and a half. DIVERGENCE 5.808.4.
- **A node behind a relay is absent while it is gone, not just while its relay is.** The fix below held only while the relay whose nodes they were had no connection upstream. On AWS a middle relay that restarted named none of its nodes until its leaf relays were back, and a stopped leaf relay's middle relay said its 25,000 nodes had left: each time the ping matched without counting the missing nodes absent. A relay now tells its upstream which nodes it still counts and cannot reach (a node disconnected with its key still accepted there, and the nodes of a relay of its own that has gone), and the upstream keeps a node a relay's reset no longer names as absent. A node is forgotten upstream only when its relay says it has gone, its key no longer accepted there. **Upgrade relays with their hub**: an older relay still says a disconnected node has left. DIVERGENCE 5.808.3.
- **A job sent while a relay is down reports that relay's nodes absent.** The hub used to forget a relay's nodes when its connection ended, so a job sent before it came back did not match them and said nothing about them: on AWS, a ping during a leaf relay's restart reported "75,000 matched, 0 absent" with 25,000 nodes missing. They now match and are counted absent, as a directly connected node that has gone is. So `--offline require` refuses such a job, and `--offline queue` spools it and delivers it when the relay returns. A relay that never returns leaves its nodes absent until the hub restarts. DIVERGENCE 5.808.
- **`GODEBUG=fips140=on` is the supported FIPS setting, and `doctor` says so when a process runs `fips140=only`.** `only` panics on SHA-1, which the API's WebSocket event stream and the `uuid` template filter need by their RFCs, so both fail under it. `FIPS mode consistency` now warns on `only` and names the fix. The shipped service units and rc.d scripts already set `on`; nothing to change unless you set `only` yourself (DIVERGENCE 5.809).
- **Releases are signed with ML-DSA-87 as well as P-384**, from the next release on: beside each `<name>.sig`, a `<name>.mldsa87.sig` by a second KMS key, whose public half is `contrib/keys/halite-release-mldsa87.pub` (DIVERGENCE 5.807).
  - Check it with OpenSSL 3.5 or later: `openssl pkeyutl -verify -pubin -inkey halite-release-mldsa87.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.mldsa87.sig`.
  - `make release-publish` and `verify-release.yml` require both halves of every signature. A release signed before this has no ML-DSA-87 half and does not pass them.
  - For maintainers: `make release-sign` signs with both keys, the upload needs the `*.mldsa87.sig` files too, and `make release-pubkey-pq` prints the new key's public half. `docs/releasing.md` has the commands.
- **`simfleet submit -target-kind` sends a target kind with the job**, as `halite-hub run -G` and its siblings do (`grain`, `list`, `compound`...), and the submit file records it. A grain target can now be timed per node with `merge`; through two relay tiers at 100,000 nodes, `G@os:Simulated` reached and was returned by every node. DIVERGENCE 5.779.2.
- **`simfleet submit -admitted N` waits until the hub has admitted N nodes before sending the job**, reading the hub's own `halite_hub_nodes_connected`, and records what it saw in the submit's file and `merge`'s result; a wait that runs out still submits and says `NOT ALL ADMITTED`. `simfleet wait -n N` is the same wait alone, exiting 1 when the count is not reached. A first job sent when the hub host's sockets were `ESTABLISHED` was timed against admission still under way: at 20 nodes on one machine, 16 were absent. DIVERGENCE 5.770.2.
- **`--sign-extension` signs with ML-DSA-87 as well as P-384**, when the signer extension holds both keys. Jobs, `orch plan` steps and `tree sign` get both signatures, and nodes that trust an ML-DSA-87 signer key accept them. The hub checks the ML-DSA signature before anything is submitted. (DIVERGENCE 5.806)
  - `halite-ext-signer-local` 2.1.0 uses the ML-DSA-87 key that `keys signer create` already puts in its key file.
  - `halite-ext-signer-kms` 2.2.0 takes a second KMS key, `ML_DSA_87` with usage `SIGN_VERIFY`, in `HALITE_EXT_SIGNER_KMS_PQ_KEY`. Add its public key to `job_signer_keys` under the **same name** as the P-384 key. KMS is sent a 64-byte value (`EXTERNAL_MU`), not the job.
  - Re-sign and re-pin both extensions' bundles.
  - A signer extension with a P-384 key alone still works. The hub prints a note that nodes trusting an ML-DSA-87 key will refuse what it signs.
- **Evidence anchor receipts are signed with ML-DSA-87 as well as P-384**, by a hub that has its ML-DSA-87 CA, for a node of this release or later. **A node whose `ca.crt` holds that CA requires both signatures**, on a fresh receipt and, in `verify-evidence`, on every receipt in its chain after the first that had both. Receipts filed with P-384 alone before that still verify. (DIVERGENCE 5.805)
  - Nothing to configure, and no order to upgrade in. An older node is answered with P-384 alone, as before. It would refuse a receipt with two signatures.
  - A receipt is 6,173 bytes larger, in the node's chain and in the hub's `evidence-anchors/` file, which is one more of each per job per node.
  - `verify-evidence --ca-file` checks the ML-DSA-87 signatures only when the file holds the ML-DSA-87 CA. The node's own `ca.crt` does, once the node has renewed.
- **The hub has an ML-DSA-87 CA beside its P-384 one, and shows a node that trusts it an ML-DSA-87 chain.** At its first start the hub makes the CA (`pki/ca-mldsa87.{key,crt}`) and a serving certificate under it (`pki/hub-mldsa87.{key,crt}`), logs that it did, and asks every node to renew, as it does in a CA rotation. Each renewal sends the node the ML-DSA CA after the P-384 one. From then on the node offers the extra ALPN identifier `halite/1+ml-dsa-87`, and the hub answers it with the ML-DSA-87 chain. A client that does not offer it, or does not list ML-DSA-87 among its signature algorithms, gets the P-384 chain as before. (SPEC 7.6, DIVERGENCE 5.804)
  - Nothing to configure. Node and operator certificates, `keys fingerprint` and `keys rotate-ca` stay on the P-384 CA; a node still pins and enrolls on it.
  - Back up the four new files with the rest of `pki/`. `doctor` on the hub reports their expiry, and a node's `doctor` reports each CA in its `ca.crt`.
  - **`keys rotate-ca status` counts a node not yet sent the ML-DSA CA as unsent** until its renewal, so a rotation begun right after the upgrade waits for that too.
  - A node's `ca.crt` now holds one CA more. Anything that reads it as exactly one certificate, or counts its CAs, needs to expect that.
  - Not yet: ML-DSA certificates for nodes and operators (the client side of the handshake is still P-384), the ML-DSA chain on `halite-api` and `metrics_listen`, and a rotation of the ML-DSA CA.
- **The hub's port again refuses a client that does not offer `halite/1`.** Since the release with `keys rotate-ca`, curl, a browser, a load balancer's HTTPS check or Prometheus pointed at port 4510 completed the handshake, contrary to SPEC 6.1 and `docs/metrics.md`; they get `tlsv1 alert internal error` again. Scrape the hub's metrics through `halite-api`, as documented. (DIVERGENCE 5.803)
- **A grain target sent while the hub is still writing node data no longer reads every node's file.** After many nodes connect at once, a hub writes each node's grains to `cache_dir/nodes` in the background. A job to a target that reads grains, sent during those writes, used to `stat` every node file and read each one that had changed. On a FreeBSD UFS hub with 20,000 nodes that took 7 to 13 s, and it now takes about half a second. The hub keeps each written report in memory until the writes are done. A node file edited by hand during those writes is seen once they finish, not at once. (DIVERGENCE 5.797.5)
- **Extension bundles are signed with ML-DSA-87 as well as P-384.** `extensions key create` (and `tools/extbundle`) now make both keys in one file and print two `extension_trust_keys` lines. `manifest.sig` holds the P-384 signature followed by the ML-DSA-87 one. A hub or node checks the P-384 signature as before, and **once it trusts any ML-DSA-87 extension key it requires both, from the same publisher, on every bundle**. (DIVERGENCE 5.802)
  - Roll out in this order: upgrade the hub and nodes, which an older build needs because it refuses a `manifest.sig` with an ML-DSA half; make a new key with `extensions key create` and sign every bundle again; then add the ML-DSA-87 lines to `extension_trust_keys`. Pins stay as they are: the root covers the files and the manifest, not the signature.
  - A key file from before this release still signs, with the P-384 half only. `--key-algorithm ecdsa-p384` makes a P-384 key alone.
- **Jobs and state trees are signed with ML-DSA-87 as well as P-384.** `keys signer create` now makes both keys, writes them into one `.key` file, and prints two lines for `job_signer_keys` or `state_signer_keys`. A signature from that key has two halves. A node checks the P-384 half as before, and **once it trusts any ML-DSA-87 key it requires both halves, from the same signer, for every job and every tree**. (DIVERGENCE 5.801)
  - Roll out in this order: upgrade the nodes; make every signer's key again with `keys signer create` and sign with it; then add the ML-DSA-87 lines to the nodes. A node older than this release refuses a two-half job signature.
  - `--key-algorithm ecdsa-p384` still makes a P-384 key alone, for signing while nodes are being upgraded.
  - The `.pub` file `keys signer create` writes now has two lines. Anything that copies it into `job_signer_keys` or `state_signer_keys` as one entry must make one entry per line; as a single entry, the node skips it as unusable.
  - `--sign-extension` (`halite-ext-signer-local`, `halite-ext-signer-kms`) makes the P-384 half only. A node that trusts an ML-DSA-87 key refuses jobs and trees signed that way.
  - `halite-ext-signer-local` is 2.0.1: it reads the new two-key file, and refuses a file holding two P-384 keys. Re-sign and re-pin its bundle.
  - Building halite needs Go 1.27 or later; `go.mod` says `go 1.27.0`.
- **The `-fips` binaries are built on Go Cryptographic Module v1.26.0, not v1.0.0.** v1.26.0 (CMVP #5581) is the first certified module with ML-DSA, which halite's move to ML-DSA-87 signatures needs in the FIPS build as well. The build uses the certified snapshot `v1.26.0-cd900eea` and checks its SHA-256 against the security policy. `halite-*-fips version` now reports `module v1.26.0`. The toolchain moves from go1.27.4 to go1.27.5, the first release that carries that snapshot; go1.27.5 also has security fixes to `encoding/json`, `mime/multipart` and `net/http`. (DIVERGENCE 5.800)
  - If anything checks for `module v1.0.0` in a FIPS binary's `version` output, change it to `v1.26.0`.
- **Template randomness is keyed by a secret the node holds.** `random`, `shuffle`, `random_hash`, `rand_str` and `gen_mac` drew from `math/rand` seeded with the node ID and the template's path, so anyone who knew those two names could compute what a template drew, including a password made with `random_hash`. They now draw from AES-256-CTR keyed by `pki_dir/template-random.key`, which a node or hub makes on its first render. Values still repeat run after run, so `--test` still agrees with the real run. (DIVERGENCE 5.799)
  - **Every drawn value changes once, on the first run after upgrading.** A state that wrote one reports a change and writes the new value. Where that value is a password or a key that something else holds, update the other side or pin the value in pillar before upgrading.
  - Back up `template-random.key` with the rest of `pki_dir` if those values matter: a lost key is a new key, and the values change again.
  - A process that cannot read or make the key (a `call` run as a user who cannot read `pki_dir`, for one) logs a warning and draws from `crypto/rand`, so its values differ every run.

- **The `x509` and `tls` modules make keys to CNSA 1.0, not to Salt's defaults (breaking).** (DIVERGENCE 5.798)
  - An EC key is P-384 when no curve is named. `keysize: 256` and `curve: p256` are refused, with an error naming P-384. Before upgrading, change any tree that names 256 to 384, including copies of `contrib/examples/tree/states/halite/certs.sls` and the metrics recipes in `docs/metrics.md`, which said 256.
  - An RSA key under 3072 bits is refused. `keysize: 2048` and `bits: 2048`, which are Salt's defaults, no longer make a key. The default stays 4096.
  - **A key already on disk can be replaced on the first run after upgrading.** `x509.private_key_managed` with `algo: ec` and no `keysize` replaces a P-256 key with a P-384 one, and every certificate for that key is re-issued. Where that key is a CA's, everything that trusts the CA must be given the new certificate. Name the size to see this coming: a state that names 384 does the same thing, and the dry run (`test=True`) says so.
  - A P-256 or 2048-bit key that already exists is still read, and still signs, when a tree names it as `private_key` or `signing_private_key`.
  - Certificates and requests signed by an RSA key are signed over SHA-384, not SHA-256. EC keys already signed over the hash their curve takes. Existing certificates are not re-issued for this.
  - `subjectKeyIdentifier: hash` writes the truncated SHA-256 identifier (RFC 7093), as Go does, instead of the SHA-1 one Salt writes. A certificate halite issues now names its key differently from one Salt issued for the same key. Chains are unaffected, because an authority key identifier is copied from the issuer's certificate.
- **The hub example and the handbook no longer offer P-256.** `contrib/examples/hub.yaml` said `ecdsa-p256` was available "for a shorter key", and four handbook and operations passages said P-256 still worked for the CA, renewals or job signatures. Since 5.789 the hub refuses to start with it, and nodes refuse P-256 signing keys. (DIVERGENCE 5.789.2)
- **FIPS mode now covers what halite connects to and the digests an operator picks (breaking for FIPS estates).** In FIPS mode (DIVERGENCE 5.796):
  - MD5 and SHA-1 are refused as a `source_hash`, by `hashutil.md5` and `hashutil.sha1`, and by the `md5` and `sha1` template filters. Before upgrading a FIPS node, move any such `source_hash` to SHA-256 or stronger.
  - Connections to LDAP, OIDC, SMTP, syslog, webhooks, remote sources, OTLP and AWS offer only SecP384r1MLKEM1024, ML-KEM-1024 and P-384, as halite's own ports already did. A server that offers none of them is refused.
  - AWS is reached at `kms-fips`, `sts-fips`, `secretsmanager-fips` and `s3-fips`. Where a region has no FIPS host for a service, the request fails and says so; set `AWS_USE_FIPS_ENDPOINT=false` to use the standard host. `AWS_USE_FIPS_ENDPOINT=true` asks for the FIPS hosts from an ordinary build.
  - `halite-ext-aws-secrets` is now 1.4.0 and `halite-ext-signer-kms` 2.1.0, because both reach AWS: **re-sign their bundles with the new version and move their pins**.
- **A connecting node is admitted before its grains are written to disk.** The hub wrote a node's reported grains to `cache_dir/nodes` before it attached the node, so on a slow disk the node was out of the fleet until the write was done, and a job submitted meanwhile missed it: on UFS with 20,000 nodes connecting for the first time, over 200 of them. The grains are now held in memory and matched at once, and written afterwards. The first `*` job after such a start took 76 to 112 s on UFS, waiting first on reads of every node's file and then for a write slot behind some 13,000 node writes. A target that reads only node IDs (`*`, a list, an ID glob or regex) no longer reads any node's cached grains, and node writes now use at most half of the hub's 256 write slots, so a job's record and returns are not queued behind them; the same first job took 0.6 to 3.7 s in three runs. A target that reads grains still reads the node files, and was not measured. An ID-only target now also matches a node whose cached grains will not decode, which it used to skip. A hub that stops in order writes them first; a hub that crashes loses the ones not yet written, and a node's grains come back when it reconnects. DIVERGENCE 5.797.
- **`halite-hub ssh --roster cache` lists the nodes the hub has heard of.** It read them from `state_dir/nodes`, but the hub records them in `cache_dir/nodes`, so on every install whose two directories differ, which includes every default one, the roster was empty and every target matched nothing. It also created an empty `state_dir/nodes`, which can be removed. Broken since the backend was added, in v0.1.0. DIVERGENCE 5.794.
- **A bad `job_signer_keys` or `state_signer_keys` line no longer stops the node.** It is skipped with a warning, as an `extension_trust_keys` line has been since 5.792, and a job or tree that only it could verify is refused. A node left with no usable key says so, and no longer says the list is empty. New gauges `halite_node_trust_keys_skipped{setting}` and `halite_hub_trust_keys_skipped{setting}` count the skipped lines of each list, with the alert `HaliteTrustKeySkipped` and a panel on the example dashboard. Before upgrading, alert on the gauge: a typo that used to stop the node is now visible only there and in the log (DIVERGENCE 5.793).
- **A malformed `extension_trust_keys` line no longer stops the node or the hub.** It is skipped with the warning `an extension trust key was skipped`, which names the reason, as a retired key already was. Nothing that key signed loads, so it fails closed. Before, a typo in one line took a node off the estate, where the highstate that corrects the line could not reach it. `extensions sync` on the hub now warns and carries on too (DIVERGENCE 5.792).
- **Extensions are signed with ECDSA P-384 over SHA-384, and bundles are hashed with SHA-384 (breaking).** Ed25519 and SHA-256 are gone from extension signing (DIVERGENCE 5.791). Before upgrading the hub and nodes:
  - Make a P-384 signing key with `halite-hub extensions key create <name>`. An Ed25519 key file is refused by name.
  - Sign every bundle again with it (`extensions sign`), and move each `extension_pins` root to the one that prints: roots are now 96 hexadecimal characters, and a 64-character pin is refused as a SHA-256 root.
  - Replace each `extension_trust_keys` line with the one `key create` printed. An Ed25519 line is skipped with a warning, so the hub and nodes still start, but nothing it signed loads. A bundle signed before this is refused, saying it lists SHA-256 digests.
  - Trust keys are DER SubjectPublicKeyInfo in base64, so `openssl pkey -pubout -outform DER` makes one from a key held elsewhere.
- **The release signing key is now P-384** (`contrib/keys/halite-release.pub`, fingerprint `SHA256:cc909f72744db6db8d86b82912b1f6d8de565be67a31969b626b894407152150`). Releases signed from now on verify with `openssl dgst -sha384` and that key. Releases signed before verify with `openssl dgst -sha256` and `contrib/keys/halite-release-p256.pub` (DIVERGENCE 5.789.1).
- **P-256 is no longer made, certified, or signed with (breaking).** Every new key is P-384, and the hub refuses a P-256 key in a node's request. A node moves to P-384 at its next renewal. Before upgrading, or with it, see "Moving an estate off P-256" in the operations guide (DIVERGENCE 5.789):
  - Upgrade nodes before their next renewal. An older node renews on its P-256 key and is refused; its certificate works until it expires.
  - Remove `key_algorithm: ecdsa-p256` from the hub's configuration: the hub refuses to start with it. `--key-algorithm` takes only `ecdsa-p384`.
  - A P-256 enrollment CA keeps working and the hub warns at start; move off it with `halite-hub keys rotate-ca begin --key-algorithm ecdsa-p384`. The hub replaces its own serving key, if P-256, at its first start.
  - Job- and tree-signing keys must be P-384: nodes refuse a P-256 trusted key. Make new ones with `keys signer create` and replace `job_signer_keys` and `state_signer_keys`. `halite-ext-signer-local` and `halite-ext-signer-kms` are 2.0.0 and refuse a P-256 key; re-sign and re-pin their bundles.
  - KMS keys must be `ECC_NIST_P384`. Releases are signed over SHA-384: verify with `openssl dgst -sha384`. Releases signed before this verify with `openssl dgst -sha256` and the old key. No release can be signed until the P-384 release key is made and committed.
- **`halite-hub keys rotate-ca` replaces the enrollment CA without any node enrolling again.** It is how an estate on a P-256 CA moves to P-384. Run the phases beside the serving hub; the operations guide has the runbook ("Rotating the enrollment CA"):
  - `begin` makes the new CA and trusts it beside the old one.
  - `status` counts the nodes that have not yet been sent the new CA, and what still holds the old CA's certificates.
  - `switch` issues from the new CA. It is refused while any node has not been sent the new CA.
  - `finish` stops trusting the old CA. It is refused while anything still holds a live certificate from the old CA.
  - `abort` abandons a rotation before `switch`.
  - The running hub takes up each phase within seconds. It renews its own certificate and asks each connected node to renew, with a new `renew` message on the subscribe stream, at up to 50 nodes every two seconds. At `switch` the node's new key is on the new CA's algorithm.
  - Through a rotation, `keys export-crl` writes one revocation list for each CA.
  - **Upgrade nodes before rotating**: a node of an older build ignores `renew` and moves only at its own renewal, up to 45 days later.
  - DIVERGENCE 5.788.
- **A node no longer trusts whatever CA its hub sends with a renewal.** A renewal wrote the hub's CA over `ca.crt` unchecked. A node now adopts a CA bundle only if it shares a CA with what the node trusts; otherwise it keeps its CA, logs an error, and still installs the new certificate. This is the first half of CA rotation (`keys rotate-ca` comes next):
  - `ca.crt` may hold several CAs.
  - CAs a rotation drops go to `ca-retired.crt`, and evidence receipts are checked against both files.
  - `hub_fingerprint` matches a CA in either file.
  - `hub_ca_file` is no longer read once a CA is pinned, as documented. It used to be read ahead of `ca.crt` on every connection.
  - A relay's upstream CA, the API's CA and `metrics_client_ca` are read again when they change.
  - DIVERGENCE 5.787.
- **The hub no longer reads and hashes a whole file for every node that fetches it.** It keeps each served file's digest while the file's inode, size, modification time and change time are unchanged, and hashes again when any of them moves. A file changed in the last two seconds is hashed every time. On a FreeBSD hub serving 16 MiB files across a 10 Gb link, the hub's CPU fell from about 14 threads to under 6 for the same rate. Windows hubs hash every fetch, as before. DIVERGENCE 5.785.
- **`simfleet setup-files` and `simfleet files` measure SPEC 30's file server row.** `setup-files` writes a tree for a set-up hub to serve (`-profile tree`, 400 files of 512 B to 512 KiB, or `-profile large`, 32 of 16 MiB, or `-from DIR` for a real tree's sizes) and adds it to `file_roots`. `files` has simulated nodes fetch from it, cold, for a fixed time, checks every body against the manifest, and reports the payload rate, the hub's own byte count, and with `-link-gbps` a verdict against the link's measured rate. DIVERGENCE 5.784.
- **The hub refuses to certify a key it would not generate itself.** It certified whatever public key a node's request carried: RSA, ECDSA on P-224 or P-521, or Ed25519, as well as P-256 and P-384. A request for anything but ECDSA P-256 or P-384 is now refused at enrolment, token enrolment, acceptance and renewal; a refused token enrolment does not spend the token, and a refused manual request leaves no pending record. **A node already holding a certificate for another key type cannot renew it** and has to enrol again; `halite-node` itself has only ever made P-256 or P-384 keys. DIVERGENCE 5.782.
- **TLS key exchange is now post-quantum hybrids with a P-384 fallback, on every listener halite serves and every connection a node makes to its hub.** This follows the NSA advisory PP-26-4956. A default build offers X25519MLKEM768, SecP384r1MLKEM1024, ML-KEM-1024 and P-384, and still negotiates X25519MLKEM768 between hub and node. A FIPS build offers SecP384r1MLKEM1024, ML-KEM-1024 and P-384, and a FIPS hub and node now negotiate SecP384r1MLKEM1024 where they used P-256. **Clients offering only X25519 or P-256 are refused by both builds**: on the hub port, the API listener and `metrics_listen`. Every default client measured offers P-384 too: OpenSSL 3.0 to 4.1, curl, Python and Go. In a FIPS build, OpenSSL and Python clients with default settings get P-384, not a post-quantum group. Enrolment's CA fetch and `metrics_listen` now use the list too. `metrics_listen` negotiated X25519MLKEM768 in FIPS builds, against SPEC 27.4. **Upgrade order in a FIPS estate**: a new hub with old nodes costs a second round trip on every node connection, and the two settle on P-384 until the nodes are upgraded. Upgrading nodes first costs nothing. A FIPS hub uses more CPU per handshake, about +39% in a reconnect storm measured for issue 937. `GODEBUG=tlsmlkem` and `tlssecpmlkem` no longer change halite's groups. DIVERGENCE 5.783.
- **P-384 signatures on jobs, tree manifests and evidence anchor receipts are now over SHA-384.** Every signature halite made was over SHA-256 whatever the key, though `keys signer create` and the enrolment CA have defaulted to P-384 since 5.724. A P-256 key still signs over SHA-256. **This is a flag day for signed jobs and trees**: a node refuses a P-384 signature over SHA-256 with a message telling the operator to re-sign with a current hub, and an older node cannot check a new one, so upgrade the hub and the nodes together. Receipts already filed in a node's evidence chain still verify; a fresh receipt from a hub not yet upgraded is refused. `--sign-extension` now asks the extension for its public key first and hands it the digest that key takes, 48 bytes for P-384, and `halite-ext-signer-local` 1.0.4 accepts it. A third-party signer extension with a P-384 key must accept a 48-byte digest. DIVERGENCE 5.786.
- **`simfleet setup-relays -tiers 2` lays out two relay tiers**, the shape of SPEC 30's relay row: each of `-relays` middle relays takes `-fanout` leaf relays of `-n` nodes, `-mid-upstreams` names where each leaf finds its middle relay, and `-target 'r*'` still names every simulated node. 400 nodes behind four leaf relays behind two middle relays, on one machine, received and returned every ping. `-tiers 1`, the default, is unchanged. DIVERGENCE 5.779.
- **`relay_max_depth` now limits relays behind relays.** Nothing told a relay how deep it was, so every relay connected at depth 0, and a relay behind a relay was counted at depth 1 by the hub it connected to. Two tiers passed at any limit of 1 or more, and a third tier would have passed the default of 2. A hub now tells a relay how deep it is when it connects, the relay's own hub counts itself one deeper, and it refuses relays until it has been told. With the default limit, two tiers are now reported at depths 1 and 2; with `relay_max_depth: 1` on the middle relays, their leaf relays are refused, where before they were accepted. **Upgrade relays and their upstream together**: a middle relay of this build behind an older upstream is never told its depth and refuses every relay behind it. The `relay_max_depth` description no longer says the setting is capped at 2, which it never was. DIVERGENCE 5.780.
- **The FIPS build now refuses a `-fips` binary that was not built from the certified snapshot of the Go Cryptographic Module.** It checked only that each binary reported the module's version and passing self-tests, and a module version can have more than one snapshot: go1.27.4's `GOFIPS140=v1.26.0` reports "module v1.26.0, self-tests passed" and is not the snapshot CMVP #5581 certifies. `make fips` and `make fips-cross` now make the two checks the module's security policy prescribes: the toolchain's module source has the policy's SHA-256, and every binary records `GOFIPS140=v1.0.0-c2097c7c`. The cross-compiled set that releases publish was not checked by anything before. The shipped module is unchanged, v1.0.0. Moving it to v1.26.0 (issue 937) waits for a Go release that carries the certified snapshot. DIVERGENCE 5.781.
- **A relay no longer reads a job's whole record for every return.** To check that a return was for a job it had forwarded, a relay read and decoded the job's record, which names every node the job went to, once per return. Through two relays of 25,000 simulated nodes on AWS, that was 77% of each relay's CPU, about 150 s a ping, and returns came back at p95 10.5 to 11.7 s, over SPEC 30's 10 s. The relay now remembers which jobs it forwarded until they expire. On a Mac, through one relay of 6,000, returns to a warm ping came back at p95 0.62 to 0.73 s instead of 2.1 to 2.3 s. On AWS, through two relays of 25,000, all 50,000 returned every ping at p95 1.0 to 2.1 s, and each relay used about 12 s of CPU a ping. DIVERGENCE 5.778, 5.778.1.
- **A relay of more than about 6,000 nodes now tells its upstream about all of them.** A relay sent its whole node list, grains included, in one update that the upstream read under 1 MiB, and marked the nodes reported before the send, so a refused update was never sent again. On AWS, with two relays of 25,000 simulated nodes each, every node connected and every `test.ping` to them matched 0 nodes. A relay now sends the list in parts of at most 1 MiB and 1,000 nodes, a full list once per session and then only the nodes that joined or left, and marks a node reported only when its part was taken. **Upgrade relays and their upstream together**: an older upstream keeps only the last part, and an older relay fails as before. On AWS with 5.778, the upstream knew all 50,000 behind two relays 3 min 14 s after they first connected, and every ping reached all of them. DIVERGENCE 5.777, 5.777.1, 5.778.1.
- **The Salt differential runs against Salt 3008 only.** `make saltdiff` defaults to 3008.3, CI runs that one release, and the gate refuses any other; 3006 and 3007 are no longer run. DIVERGENCE 5.774.
- **A hub no longer risks running out of threads when many nodes connect at once.** The check added by 5.770, which reads a node's cached data to decide whether it needs writing, ran outside the bound on concurrent disk operations, and a test of 400 nodes connecting while 400 returns arrived ran out of threads in 5 of 24 runs. The read is now bounded with the writes. DIVERGENCE 5.775.
- **A job reaches every node behind a relay.** A hub sent a relay one message per node down the relay's single stream, whose queue holds 64, so a job reached at most 65 of a relay's nodes and the rest were reported absent: through one relay with 100 simulated nodes, 65 received every ping. A relay is now sent one message naming all of its nodes for a job, split only to fit the 1 MiB line limit, and fans it out itself; `jobs kill` does the same. 150 nodes behind one relay received and returned every ping. **Upgrade relays with their hub**: an older relay ignores the new form, and an upstream newer than its relay sends it jobs that never arrive. DIVERGENCE 5.771.
- **A relay no longer refuses returns from nodes it delivered a job to.** It recorded a forwarded job for only the node of the message in hand, so each node's message replaced the last, and returns from the others were refused as "a return arrived from a node the job was not sent to": 9 or 10 of 65 per ping through one relay. The relay now records a job once for all its nodes and adds to the record as further parts arrive. DIVERGENCE 5.772.
- **A node that reconnects with the grains it already reported no longer has its cached data rewritten.** The hub wrote every node's grains to `cache_dir/nodes` on every connect, before counting the node as connected, so a hub restart rewrote every node's file first. On FreeBSD with UFS, at 20,000 nodes, the first job after a restart waited about 83 s for its job ID, and over 200 nodes not yet admitted never received it; now it is dispatched in under half a second to all 20,000 and returns in 0.55 to 0.57 s at p95. The write is still made when the grains or version change, and when the held time is half of `grain_stale_after` old, so grains are never annotated as stale because of a skip. **Not covered:** a node's first connection, a hub whose `cache_dir` is empty, and a hub that was down for more than half of `grain_stale_after` (30 minutes by default) all still write, as before. DIVERGENCE 5.770.
- **A job's returns are appended to one log file, and a batch of them costs one sync.** Each return used to be a file of its own: created, synced, renamed into the job's `returns/` and synced again, so a job to 20,000 nodes cost 40,000 syncs and 20,000 renames. Now a job's returns are lines of `returns.jsonl` beside its `job.json`, and every return that arrives while the previous sync is in progress is made durable by the next one sync. A return is still acknowledged only once it is on disk. An idle hub pays one sync a return, as before. With 20,000 simulated nodes on a default 3,000-IOPS gp3 volume, `test.ping` came back at p95 0.29 to 0.89 s instead of 6.4 to 6.8 s on Linux with ext4, and 0.29 to 0.75 s instead of 33.7 to 39.2 s on FreeBSD with UFS, except the first job after a start on UFS, which still waits more than a minute while the hub admits nodes. FreeBSD with ZFS stays within the row, at 0.46 to 0.92 s. Jobs filed by an earlier build are still read. **A hub rolled back past this change reports a job it filed as having no returns, and every node as missing, without saying why**; `jq` reads the log directly. DIVERGENCE 5.769.
- **A node posts its returns on its stream's own connection.** It used a second connection for them, so the hub held two connections per node and made a second TLS handshake per node on the first job after a start. Now it holds one while the stream is healthy: with 20,000 simulated nodes the first job after a hub start returned in 2.2 s at p95 instead of 3.6 s, using 13 s of hub CPU instead of 34 s, and the hub then held 20,000 connections and 2,084 MiB resident instead of 40,000 and 3,352 MiB. If a post on the stream fails without the hub answering, that return and the rest of the stream's go on a separate connection, as before, so a silently dead stream delays returns by at most one request timeout. `simfleet -separate-returns` measures a fleet that has not upgraded. DIVERGENCE 5.768.
- **A hub accepts many more returns at once on a fast disk.** Up to 256 durable writes may now be in the kernel at once, up from 64. On a 20,000-node test fleet with a 16,000-IOPS volume, and with the shard change above, the warm `test.ping` p95 fell from 5.22 s to 1.81 s; the hub peaked at 280 threads. **On a volume at its IOPS limit it helps little**: on a default 3,000-IOPS gp3 volume, 7.47 s became 6.26 s. DIVERGENCE 5.767.
- **A job to thousands of nodes no longer queues its returns behind its own shard directories.** Its first return now makes all 256 return shards and syncs once, rather than one sync for each shard under a lock every return takes. On a 20,000-node test fleet the warm `test.ping` p95 fell from 6.21 s to 5.22 s. A job of 256 nodes or fewer is unchanged. DIVERGENCE 5.766.
- **The hub can serve its runtime profiles for an investigation.** Set `debug_socket` to a path and the hub serves Go's pprof profiles (CPU, heap, goroutines, mutex, block, traces) on a Unix socket of mode 600, readable only by its own account and root: `curl --unix-socket <path> http://hub/debug/pprof/profile?seconds=30 -o cpu.pb.gz`, then `go tool pprof`. `debug_mutex_fraction` and `debug_block_rate` turn on the mutex and block profiles; either without `debug_socket` stops the hub at startup. Off by default. Hub only, and not on Windows. DIVERGENCE 5.765.
- **A job to 256 nodes or fewer no longer pays for the layout built for thousands of returns.** Its returns are filed directly in the job's `returns/` directory, as they were before 5.660, instead of being sharded first, which cost a one-node job five of its eleven synced writes. A job to more nodes is sharded as before, so the 20,000-node case is unchanged. On a Linux hub with 8,000 nodes the reaction that pings the node that fired the event reacted to about 40% more events in a minute; on FreeBSD it reacted to 60 to 62% of the events accepted, from 45 to 47%. A job that was never sharded also stays readable and updatable by an older build. DIVERGENCE 5.763.
- **A job sent to one named node no longer lists and sorts every accepted node to find it.** The key store answers for the names alone. On a FreeBSD hub with 8,000 nodes that was 11.6% of its CPU under a reaction that pings the node that fired the event, and the reaction now reacts to 43 to 48% of the events it is offered in a minute, from 29 to 30% (at 5,000 a second; those runs were offered fewer events than the ones they are compared with, DIVERGENCE 5.762.1). On a Linux hub the same change used about 22% less CPU and completed the same number of events. Other targets are resolved as before. DIVERGENCE 5.762.
- **A job to one node, and a node joining or leaving, no longer copy every connected node under the fleet's lock.** The hub built a map of the whole fleet to find which of a job's nodes were offline, and again to count the connected nodes for each presence event, so a reaction that pings the node that fired the event queued on the lock. With this and the change above, that reaction reacts to about 90,000 of 300,000 events a minute at 5,000 a second on a 16-vCPU Linux hub and a 12-core FreeBSD one, from about 21,000 and 11,000, and the queue still overflows. Presence events and the `halite_hub_nodes_connected` gauge report the same numbers. DIVERGENCE 5.761.
- **A job sent to one named node no longer costs time in proportion to the size of the fleet.** The hub built a record for every accepted node to find the one a list (`-L a,b`, `L@a`) or a plain name (`web1`) named, for every job. On a hub with 8,000 nodes that was 44% of its CPU under a reaction that pings the node that fired the event, and removing it halves the hub's CPU on FreeBSD and Linux. On FreeBSD that reaction went from 11,382 to 35,736 of 300,000 events in a minute (one run); on Linux the count did not reliably rise (three runs, 7,360 to 56,969, against 20,500 to 22,200 before), because the reactor then waits on the fleet's lock and the disk. Globs, regular expressions, grains, `not` and anything combined with another term are matched against every node as before. DIVERGENCE 5.760.
- **A batched orchestration step now waits for each wave as long as it says, where it handed on after five minutes whatever it said.** A `batch: 1` step whose function ran longer than five minutes per node started the next node while the first was still working, so a rolling deploy written to take one node out at a time could take out two. A wave now waits for the step's `timeout` when that is longer than five minutes. A step can also set `batch_timeout` for the wave wait and `batch_wait` for the pause between waves, as `halite-hub run` has `--batch-timeout` and `--batch-wait`. A step with no `timeout` and neither key behaves as before. Not run against a real fleet: see DIVERGENCE 5.758. Issue 872.
- **`halite-hub run` and the API's `/v1/run` no longer wait for a return from a node the job was not sent to.** The hub reported which nodes were absent from a second look at the connected set, taken after it had sent the job. A node that connected in between, or one connected but too far behind to take the job, was counted as reached, and the command waited the whole gather window (five minutes by default) for its return. The hub now reports the nodes the sends refused. Seen once in CI as an orchestration test that timed out; not reproduced as a race, and shown with a node whose queue is full. DIVERGENCE 5.756, issue 904.
- **Security: the event stream no longer shows a job's arguments to a caller whose scope does not cover the job.** `halite/job/<jid>/new` carries the function, its arguments and the nodes it reached, and has no node of its own, so `/v1/events`, `/v1/ws/events` and the hub's `event.replay` and `event.listen` showed it to every caller granted anything: a caller scoped to `web*` was shown `cmd.run` and its arguments for a job sent to `db1`. A job is now shown only when every node it reached is in the caller's scope (or the caller's target is `*`). A runner call, an orchestration run, their ends, and a kill are filtered the same way, a runner call to the operator who made it. **A monitoring token scoped to some nodes that watched `halite/job/*/new` now sees only the jobs that stayed inside its scope.** Events about no node that are not a job or a run, such as hooks and user events, are unchanged. `run/ret` and `orch/ret` now carry `principal` and `on_behalf_of`; events written before this are shown only to a target of `*`. DIVERGENCE 5.754, issue 886.
- **Two reference passages said the API checks a hook delivery's nonce; it records the signature.** `docs/command-reference.md` said a delivery "whose nonce has already been accepted" is refused, and the key text for `returner_webhook_attempts` said the nonce is recorded after delivery. The API's replay record is keyed on the hook and the signature, and `X-Halite-Nonce` is neither signed nor checked. A retry within the same second repeats both. Wording only; no behaviour changed. A search of `SPEC.md` and `docs/` found no other place that gives `mine_interval` in seconds or calls the returner nonce random. DIVERGENCE 5.748.1, issue 885.
- **Three help and reference texts now match the program.** `halite-hub --help` said `--hub` defaults to `localhost`; since the operator commands were changed to dial the host of `listen` it is that host, and `localhost` only for a wildcard. The configuration reference described `node_id_source` as a choice of source; the key has no effect and the node always uses one fixed order, now listed. Two lines of `halite-node`'s command list were a column out. No behaviour changed. DIVERGENCE 5.752, issue 884.
- **The example `hub.yaml` sets `key_algorithm: ecdsa-p384`, the default.** It set `ecdsa-p256` and called that the default, so a hub started from the example made a P-256 CA, serving certificate and operator certificates. The `state_signer_keys` and `job_signer_keys` samples in chapter 28 and the command reference showed a P-256 public key prefix; a new key is P-384. P-256 is still accepted. A test now holds the example to the key table. DIVERGENCE 5.724.1, issue 883.
- **`-h` after a subcommand prints help on `halite-node`, `halite-hub` and `halite-api`.** Only `--help` did. `halite-node enroll -h` ran a real enrol: it fetched the hub CA and, with a writable pki directory, could have posted a request. `renew -h`, `connect -h` and `halite-hub serve -h` were the same. All three now print the usage text, exit 0, and do nothing else. DIVERGENCE 5.750, issue 882.
- **`halite-hub policy test --kwarg` reads a value as `run` does.** `--kwarg test=true` was sent as the string `"true"`, so a rule with `require_kwargs: {test: true}`, which compares by type, denied it with `requires test=true ... and the call has test=true`, while the call `run` sends carries the boolean and is allowed. A policy tested in CI could disagree with the hub. Now `true` and `false` are booleans, `null` is null, a value written as JSON is structured, and anything else, a number too, is a string, as in `run`. **A `policy test` that relied on `--kwarg x=true` being denied by a rule requiring `x: true` now passes, as the hub does.** `--test` works as before. A value that looks like JSON and is not is refused (exit 64), naming the key. Two things stay as they were: `--kwarg` still refuses a value with a comma, and the denial message prints a string `"true"` and a boolean `true` the same way. Run on the shipped `drift-reporter-policy.yaml`, before and after, on FreeBSD; `run` was not run against a hub for this change. DIVERGENCE 5.607.1, issue 881.
- **On Windows, the hub no longer answers "no such job" for a job it is in the middle of updating.** On a loaded machine, Windows can hide a file from other readers for up to 50 ms while it is being replaced. A status read that met that gap told the operator the job did not exist. The hub now waits out the gap when it is the one replacing the file. Any other missing file, such as an unknown job ID, is still reported at once. **Not covered:** `halite-hub jobs show`, `jobs list` and `jobs export` read the job files from a separate process and can still meet the gap. If one of them says "no such job" for a job you know exists, run it again. Measured on Windows 11 build 26320 only. DIVERGENCE 5.751.
- **On Windows, a command that hit its timeout before it started running is reported as timed out.** On a loaded machine the timeout could kill a command in the moment between creating it and letting it run. The error then said "the command was started suspended and could not be resumed", and a grain provider that timed out was logged as one that exited non-zero. It now says "timed out after … and was killed". DIVERGENCE 5.753, issue 876.
- **A node whose certificate the hub refuses now hears why on the first attempt.** Some of the time the alert was lost: to a reset when the hub closed with the node's first bytes unread (an expired certificate lost it about one attempt in five on Windows), or because Go's HTTP/2 client threw it away. The node then read the refusal as an outage, retried, and ran from its cached pillar until an attempt got through. The hub now ends its connections with a FIN, and the node recovers the alert net/http dropped. A refused connection now leaves the socket in TIME_WAIT for a while. DIVERGENCE 5.755, issue 875.
- **`halite-node enroll --force` now works on a node whose certificate was revoked or has expired, once the hub has deleted its record.** `enroll --force` sent its request over the node's old certificate, and the hub ended that handshake with `tls: bad certificate` (revoked) or `tls: expired certificate`, so the command a revoked node's log told you to run could not run. It now asks without presenting a certificate. **You still have to delete the node's record on the hub first**: the hub refuses a request for a name it holds under another key, and the node prints only `enrollment refused; the hub's log says why`. The order is `halite-hub keys delete <node>`, then `halite-node enroll --force`, then `halite-hub keys accept <node>`. A node's log line for a refused certificate now says so, and the handbook no longer says to move `node.crt` aside. Run with a real hub and node on FreeBSD, for a revoked node and for one whose certificate had expired; not run on Linux or with `--wait` or a token. DIVERGENCE 5.730.1, issue 880.
- **The `win_task.present` reference now says what each field does when a state leaves it out.** Nothing in the code changed. On a task that already exists, a left-out `run_as`, trigger, `working_directory` or `description` is not compared, so a task moved by hand to another account stays there. A left-out `run_level` is compared as `limited`, so a task running at `highest` is set back. The page said only "Empty is SYSTEM", which is true only when the task is created. DIVERGENCE 5.631.1.
- **The handbook is corrected in fourteen places where it did not match the code.** Nothing in the code changed. **`mine_interval` is in minutes** (default 60), not seconds: a node set to `30` published every half hour. **`y` and `n` are not YAML booleans**, in chapters 5 and 41. **The webhook returner's `X-Halite-Nonce` is not random**: it is a digest of the timestamp and body, so a retry within the same second repeats it. `halite-hub keys` run at a terminal **does** publish an event. The render sandbox is off by default and limits no file reads. A node can check the state tree itself (`require_state_signature`). `halite-hub runner fileserver.clear_cache` is not built. Chapter 40's playbook D now says to listen on `halite/reactor/**`, which halite emits, and not `halite/audit/**`, which it does not. The rest are in DIVERGENCE 5.748 and 1.1.1. Mostly read from the code; not run on a live hub or fleet.
- **On Windows, `service.running`, `service.dead` and a `watch` restart now wait out a service that is starting or stopping, and a restart no longer fails on a service others depend on.** Starting a service that was still starting reported it running at once, and starting one that was still stopping reported it started before it stopped. Stopping a service that was starting or stopping failed with `The requested control is not valid for this service` or `cannot accept control messages at this time`. Each now waits, up to 90 seconds, and then acts. A restart now stops the running services that depend on it, restarts it, and starts them again, as the services console does. **A stop of a service with running dependents still fails**, and its message now names them. Run on Windows 11 build 26320; not run on Windows Server. DIVERGENCE 5.747.
- **On Windows, an account granted rights on one service can now use them through `service.running`, `service.dead`, `service.enabled` and `win_service.set_start_type`.** Every start, stop and start-type change asked the service control manager for full access, which only an administrator has, so a grant made with `sc.exe sdset` on the service itself was never reached and the call failed with `Access is denied`. It now asks the manager only to connect, and the service's own access list decides. The access-denied message now names a grant on the service as the other way past it. Run on Windows 11 build 26320, elevated, with a standard local account; not run on Windows Server or a domain. DIVERGENCE 5.746.
- **`halite-hub keys operator create --out` no longer writes over a key that is not that operator's.** `--out <pki_dir>/ca` replaced the enrollment CA's key and certificate with an operator's and reported success. The hub then would not start, and the CA could not be recovered, so every node would have had to enroll again. `--out <pki_dir>/hub` did the same to the hub's own pair. Now the command replaces a pair only when the certificate there is an operator certificate for the same name. A CA's, hub's or node's certificate, another operator's, a file that is not a certificate, or a key with no certificate beside it is refused, and nothing is written. Re-issuing in place, at the default path or at an `--out` of its own, works as before. Run on FreeBSD 15.1 and 14.3 (in jails) and on Linux; not run on Windows. DIVERGENCE 5.745 and 5.745.1.
- **`user.present` refuses a `gid` it cannot read.** A `gid` that was a fraction (`1000.7`), a list, a mapping, a boolean, `.nan` or `.inf` was truncated or ignored, and the state succeeded without applying it; it is now refused, naming what it found. A whole number written as a float (`1000.0`) is still that gid. **On macOS, a `gid` naming no group is now refused too**: it was ignored, so a new account went into staff (20) and the state succeeded. DIVERGENCE 5.744.
- **An integer argument written as an out-of-range float is refused the same way everywhere.** A parameter that takes an integer accepted `9.223372036854775808e+18` as 9223372036854775807 on arm64 and refused it on amd64; it is now refused on both. A whole float such as `1000.0` is still accepted. DIVERGENCE 5.743.
- **The incident playbook no longer says re-issuing contains a leaked API operator certificate.** Chapter 40 told you to re-issue the API's operator certificate (`keys operator create api`) after a leak. A re-issue revokes nothing, and the leaked certificate still authenticated as `cert:CN=api` until it expired. The row now says to issue the certificate under a new name, move the `api-service` binding to it in `policy.yaml`, set `api_operator` to the new name, and restart the hub and the API. Nothing changed in the code. DIVERGENCE 5.742.
- **`halite-hub keys rotate-ca` now says it is not built.** It failed with `unknown subcommand`, while the hub's refusal to make a second enrollment CA told operators to use it. Both now say that CA rotation (SPEC 7.5) is not built. The refusal says a second CA would mean every node enrolling again, and `keys rotate-ca` says the one CA lasts ten years and that `halite-hub doctor` warns 30 days before it expires. Nothing else changed. DIVERGENCE 5.739.1.
- **EKS Pod Identity credentials can be used, and have been run on EKS 1.37.** With `AWS_CONTAINER_CREDENTIALS_FULL_URI` set, credentials were fetched without the pod's token, so EKS Pod Identity's agent could not answer. The request now carries the token from `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`, read again at every refresh, or from `AWS_CONTAINER_AUTHORIZATION_TOKEN`. **A plain-HTTP full URI is now refused** unless it names loopback, `localhost`, `169.254.170.2`, `169.254.170.23` or `fd00:ec2::23`; use HTTPS for any other host. `aws_secrets_manager` is not given the pod's environment, so it takes the two values as `container_credentials_full_uri` and `container_authorization_token_file`, and the account it runs as must be able to read the token file, which EKS makes readable to all. **With `extension_user` set, no extension starts on a hub running as `halite`**: only root can start a process as another account, and the hub now says so at startup rather than failing `fork/exec ...: permission denied` (DIVERGENCE 5.862). `halite-ext-aws-secrets` is now 1.3.0 and `halite-ext-signer-kms` 1.0.3: **re-sign their bundles with the new version and move their pins**. DIVERGENCE 5.738 and 5.738.1.
- **A hub killed during its first start now starts again.** Killed (by the OOM killer, a power loss or a supervisor) between writing `ca.key` and `ca.crt`, the hub refused every later start with `already holds an enrollment CA`. Killed while writing `hub.key`, it refused with `hub.key already holds a private key` about an empty file. Each needed an operator to move a file aside. Now a `ca.key` with no `ca.crt` gets its certificate made from that key, the key is never replaced, and an empty key file is replaced. Keys are now written to a temporary file and linked into place, so a key file is never partly written, and that also covers a node's `node.key`. A key directory must now be on a filesystem with hard links, which FAT and exFAT do not have. Not run outside macOS except in CI's unit tests. DIVERGENCE 5.739.
- **Instance metadata reads recover from a metadata service that forgot its token.** On EC2, a read answered `401` (the metadata service restarted, or no longer knew the session token) failed, and every read for up to five minutes failed with it: instance-profile credentials and the cloud grains alike. Such a read now takes a new token and is made once more. `halite-ext-aws-secrets` is now 1.2.1 and `halite-ext-signer-kms` 1.0.2, because both read their credentials this way: **re-sign their bundles with the new version and move their pins**, or a node refuses them as signed for a version the executable does not report. DIVERGENCE 5.737.
- **An orchestration step's job now lives as long as the step waits for it.** An unsigned `salt.function`, `salt.state`, `salt.sls` or `salt.highstate` step with a `timeout` longer than 15 minutes sends a job that expires when the step stops waiting, not after 15 minutes. Before, such a step whose node answered late still succeeded while its job read `partial` and counted in `halite_jobs_expired_total`. A batched one stopped sending waves at 15 minutes, because a node refuses a job past its expiry, so the rest of the targets were never changed. A step with no `timeout`, or a shorter one, keeps 15 minutes. Signed steps keep their plan's expiry. DIVERGENCE 5.735, issue 810.
- **A batched orchestration step no longer waits out its `timeout` after its batch stops.** When a step's batch was aborted by `batch_safe_limit`, or stopped at the job's expiry, the nodes it never reached could not answer, and the step waited until its own `timeout` (an hour for `timeout: 3600`) before failing. It now fails as soon as the batch stops. Its comment says which nodes were never sent the job, and why: `... were never sent the job, because the batch was aborted by its safe limit (web9)`. A step whose missing nodes were all sent the job reads as before. DIVERGENCE 5.734.
- **A revoked node now exits 1 when it is started again.** `keys revoke` stopped a running node with exit 1, but when it was started again, by its supervisor, a reboot or by hand, the hub refused its certificate at the TLS handshake and `halite-node connect` retried that as an outage, for ever with the default `hub_tries: 0`. So the systemd unit's `RestartPreventExitStatus=1` and OpenRC's respawn cap never stopped it. Now the node logs `the hub refused this node's certificate, so this node will not retry`, names `halite-node enroll --force`, removes its last known good pillar, and exits 1 on the first refusal. Only the `bad certificate` and `revoked certificate` alerts do this. An expired certificate, a hub that does not hold this node's CA, a hub whose CA this node does not trust, and a hub that is down or restarting are still retried. The supervisors' handling of the new exit was not run. DIVERGENCE 5.730, issue 839.
- **On Windows, more halite files are read so that a replace can proceed.** The hub's mine data, API tokens, keystore records, CRL number and enrollment tokens, stored pillar, node certificates and keys, accepted tree manifests, the fileserver's cache and saved manifests, the node's runtime configuration, and files that states read and then replace (`data.*`, `tls.*`, `pam`, `sudo`, `ssh_auth`, `file.managed` and others) were read without sharing delete. A read that met a replace of the same file could fail with a sharing violation, or delay the replace. They are now read as job records already were. Nothing changes on other platforms. A test now fails when a new read of such a file does not share delete. Not run by hand on Windows. DIVERGENCE 5.721, issue 838.
- **A traced job for another environment now applies the hub's tree for it.** On a node with `tracing: otlp`, a job the tracer sampled that named an environment other than the node's own (`halite-hub run <target> state.apply --env <env>`, or an orchestration step's `saltenv:`) compiled that environment from the node's own `file_roots`, or from the packaged defaults such as `/srv/salt` where it has none, and reported success. The same job, not sampled, used the hub's tree. At a sample rate below 1 this affected only some jobs. A sampled `saltutil.sync_all` (or another `saltutil.sync_*`) was also refused with "this node is working from its own tree" on a node attached to its hub; it now syncs from the hub. Not run on a native FreeBSD or Linux host. DIVERGENCE 5.727 and 5.727.1, issue 803.
- **New keys are ECDSA P-384 by default.** A new hub makes its enrollment CA, its serving certificate and operator certificates on P-384. `halite-node enroll` makes a P-384 key, and `halite-hub keys signer create` a P-384 job-signing key, unless `key_algorithm: ecdsa-p256` or `--key-algorithm ecdsa-p256` says otherwise. **Existing keys do not change.** A CA that exists keeps its key, and a node renews on the algorithm it already has, so an estate stays on P-256 until nodes are re-enrolled. The hub accepts both curves, mixed. `x509.create_private_key` with `algo: ec` and no `keysize` still makes P-256, as Salt does. DIVERGENCE 5.724.
- **`x509.create_private_key` makes Ed25519 keys in FIPS mode.** It refused `algo: ed25519` under `fips140=on` with `ed25519 is not approved under FIPS 140-3`. That stopped being true with FIPS 186-5 in February 2023, and the Go Cryptographic Module v1.0.0 (CMVP #5247) certifies EdDSA. A FIPS peer built on an older OpenSSL FIPS provider, such as RHEL 9 or Ubuntu 22.04 FIPS OpenSSL 3.0.5, may still refuse an Ed25519 key, so use `algo: ec` where such a peer must accept it. TLS key exchange in FIPS mode is still P-256 or P-384 only. DIVERGENCE 5.723.
- **The documentation no longer offers RSA or Ed25519 keys for the hub.** SPEC 7.1 and the configuration reference said `key_algorithm` took `rsa-3072`, `rsa-4096` or `ed25519` as well as the two ECDSA curves. The hub has only ever accepted `ecdsa-p256` and `ecdsa-p384`, and stops at start on anything else. Nothing changed in the code: a hub that started before starts now. DIVERGENCE 5.722.
- **Operator commands on a hub reach it at its `listen` address.** Without `--hub` or `hub:`, `halite-hub run`, `runner`, `jobs`, `orch`, `metrics` and `event` dialled `localhost`, so on a hub with `listen: 10.0.0.5:4510` they failed with `connection refused` unless `--hub` was given. They now dial the host that `listen` names, and still dial `localhost` when `listen` is a wildcard such as `:4510`. `--hub` and `hub:` still take precedence. DIVERGENCE 5.725, issue 840.
- **On Windows, replacing a file no longer waits for halite's own readers.** A hub or node file (a job record, a return, a state file) was replaced with `MoveFileEx`, which is refused while anything has the file open, so a replace that met a read retried and could fail with `Access is denied.`. It now uses POSIX rename semantics, so a reader that shares delete keeps the old contents and the replace lands at once. On a filesystem without them, such as FAT32, the old replace and its retries are used. A program that opens the file without sharing delete still delays the replace, as before. DIVERGENCE 5.718, issue 799.
- **Orchestration records use sharing-aware reads on Windows.** The hub can read the record while it writes a checkpoint. DIVERGENCE 5.714, issue 827.
- **`halite-hub runner state.orchestrate` and the API now wait for a run of any length.** `halite-hub runner state.orchestrate`, `state.orch` and `state.orch_resume`, `POST /v1/orch`, and those runners through `/v1/run`'s `runner` or `runner_async` client, waited on one request to the hub, which has 30 seconds. A longer run failed with `context deadline exceeded` (exit 1) in the terminal, or `502` from the API, while it went on running on the hub. They now wait as `orch run` does: the command prints `orchestration <jid> is running on the hub` on stderr, waits for the outcome, prints the runner's answer, and exits 0, 1, or `3` if it stops waiting. The API answers with the outcome when the run ends, in the same shape as before, for as long as the caller's request stays open; a run that failed is `422` naming it, and a wait that does not see the outcome is `502` naming the run. Name `async=true` (or `"async": true` in `kwarg`) to get the started run at once instead. **Upgrade the hub first**: a hub older than 5.713 refuses `async`, so a new API or `runner` command against it fails every orchestration before anything runs. DIVERGENCE 5.717, issue 822.
- **A state job's `pillarenv` now chooses that run's pillar.** An orchestration state step's `pillarenv:`, and `halite-hub run <target> state.apply pillarenv=<env>`, sent the environment to the node, which ignored it, rendered the state with its own pillar environment, and reported success. The node now compiles that run's pillar from the named environment alone, as Salt does, and merges any `pillar=` override over it; the next run has the node's own pillar again. The node still reads quiesce from its own pillar, compiled first, so the named environment can neither quiesce the node nor lift a quiesce. **A node refuses a `pillarenv` that its `env_allowlist` or `env_denylist` excludes**, as it does for its configured one, so check those lists on nodes that orchestration steps name a `pillarenv` for. A value that is not a string is refused, and so is any `pillarenv` in agentless mode, which has only the pillar the hub sent. A node that learns only after connecting that its hub compiles no pillar, and so falls back to its own roots, now compiles the environment a job asks for, its `saltenv` included, where it compiled its own; not yet run. DIVERGENCE 5.716, issue 826.
- **A job that expired with a node still running it stays `partial`.** When the node answered after the hub had settled the job as `partial`, the job changed to `complete`, so `jobs list` and `GET /v1/jobs/<jid>` gave two answers about one run, and `halite_jobs_expired_total` had counted a job that then read as finished. The late return is still kept: `jobs show` lists it, the `halite/job/<jid>/ret/<node>` event is sent, and the node is no longer listed as missing. The hub logs `a return arrived after its job was settled; the job stays partial`. A return that arrives while the hub is settling the job still completes it. DIVERGENCE 5.715, issue 810.
- **`orch run` and `orch resume` now wait for a run of any length.** They waited on one request, and an operator request has 30 seconds, so a longer run, such as a database initialisation or a data migration, failed in the terminal with `context deadline exceeded` and exit 1 while it went on running on the hub, and its result was never shown. Both commands now print `orchestration <jid> is running on the hub` on stderr as soon as the run starts, then read the outcome from the hub once a second until the run ends, and exit 0 or 1 as before. A run refused before its first step is reported at once, as before. **Stopping the command does not stop the run**: Ctrl-C exits `3` and names `orch show <jid>`. A hub restart, which stops the run, also exits `3` and names `orch resume`, and so does a hub that does not answer for a minute. The runners take a new `async` argument, which this uses. A role that may run only `state.orchestrate` still sees the outcome. **Upgrade the hub first**: a hub older than this refuses `async`, so a new `orch run` against it fails before anything runs. `halite-hub runner state.orchestrate` and the API still wait on one request (issue 822). DIVERGENCE 5.713, issue 815.
- **A node can run under OpenRC (Alpine) and under sysvinit (Debian).** `contrib/openrc/halite-node` runs the agent under `supervise-daemon`, which restarts it five seconds after it dies and gives up after six deaths in a minute; `contrib/sysvinit/halite-node` is an LSB script for `update-rc.d` that starts it with `start-stop-daemon` and does not restart it. Both run `halite-node connect --config /etc/halite/node.yaml` as root, log to `/var/log/halite/node.log`, and stop with SIGTERM and then SIGKILL after 90 seconds, as the systemd unit does. Neither enrols for you, and neither offers `reload`. Release archives carry them under `service/openrc` and `service/sysvinit`. `make install` on Linux now asks the host which init it runs and installs that one's files: the units if systemd is running, the OpenRC script if `/sbin/openrc-run` is there, and the sysvinit script on a Debian whose `/sbin/init` is not systemd. Anything else gets the units, as before, and `INSTALL_INIT=` overrides the choice. No script ships for the hub, the API or a periodic highstate on either: the highstate is a cron line. The example tree's `halite/node.sls` now restarts the node with `setsid` and `/etc/init.d/halite-node restart` where the `init` grain is not `systemd`, instead of a `systemd-run` those hosts do not have. Both were run on Alpine 3.24 with OpenRC 0.63 and on a sysvinit Debian 13. A node whose enrollment is revoked now exits 1 at every start, so the cap stops it (see the entry above). DIVERGENCE 5.719 and 5.719.3, issue 812.
- **`doctor` names the right way to renew each certificate.** An expiring or expired certificate was given one remedy whatever it was: `halite-node renew` on a node, `halite-hub keys operator create <name>` for an operator. So `halite-api doctor` told an operator to renew the API's serving certificate (`tls_cert`) with commands that do not touch it. Each certificate now gets its own: renew `tls_cert` from the CA that issued it and replace it and `tls_key` in place, with no restart; reissue an operator certificate with `keys operator create`; a node renews with `halite-node renew`, and one already expired is enrolled again; the hub renews its own while it runs, and its log says why when that fails; the enrollment CA has no rotation. DIVERGENCE 5.711, issue 813.
- **A state job's pillar override now reaches the state.** An orchestration state step's `pillar:`, and `halite-hub run <target> state.apply pillar='{...}'`, sent the override to the node, which ignored it, rendered the state with its ordinary pillar, and reported success. The node now merges the override over its own pillar for that run only, as Salt does: a nested mapping is merged key by key under the node's `pillar_source_merging_strategy` and `pillar_merge_lists`, and the next run has the ordinary pillar again. An override cannot quiesce the node or lift a quiesce, since the node reads quiesce from its compiled pillar only. A pillar override that is not a mapping, or that comes with `pillar_enc`, is refused, where Salt drops it and runs the state anyway. The hub still compiles the pillar without the override, so a pillar file cannot read it. A step's `pillarenv:` is still ignored by nodes. DIVERGENCE 5.712, issue 820.
- **An orchestration can run on nodes that require signed jobs.** `halite-hub orch plan <sls> --tree <checkout> --sign-key <key> --out <file>` compiles the orchestration on the operator's machine, without the hub, and signs every step that sends a job as an ordinary signed job; `--sign-extension` signs through a KMS signer, as for `run`. `orch plan show <file>` prints every signed job. `orch run --plan <file>` and `orch resume --plan <file>` hand the plan to the hub, which compiles the orchestration again and refuses the whole run before any step if anything differs: a step's target, function or arguments, a step added or removed, the pillar override, test mode, an expired plan, or a job it has already sent. The refusal names the step and the field. Nodes are unchanged, and refuse anything a hub sends that the plan did not sign. **A plan authorises a set of jobs, not their order**, and not batch, subset or `run_parallel`: make actions whose order matters one step. **The whole run must finish before the plan expires**: `--ttl` defaults to an hour, and a `--ttl` over the nodes' `job_signature_max_ttl` (`--max-ttl`, an hour by default) is refused. Split a long orchestration into plans signed one after another, or raise the setting on those nodes, which lengthens the life of every signed job they accept. A resume always needs a new plan, made with `--resume-of <jid> --from <step>`. A planned orchestration may not read the hub's configuration (`opts`), may not target a nodegroup, and may not `retry` a step. A plan records the issue 764 revision of the checkout it was compiled from, and a hub serving another revision refuses it. Refusals count in `halite_orch_runs_total{result="plan_refused"}`. DIVERGENCE 5.710, issue 765.
- **A node can refuse a state tree that its hub altered.** `halite-hub tree manifest` lists an environment's tree into `_halite/manifest.json`, and `halite-hub tree sign` signs it with a key the hub does not hold: `--sign-key`, or `--sign-extension` for a KMS signer, as for jobs. `halite-hub tree verify` checks a tree as a node will. A node with `require_state_signature: true` and the signer's key in `state_signer_keys` then applies only the files that the manifest names, with the content it names, for the environment it names. It refuses a manifest older than the newest it has accepted, so a hub cannot roll it back. Each run reads one revision. `warn` checks everything, logs and counts each refusal in `halite_node_tree_refusals_total`, and refuses nothing. `state_signature_local`, on by default, applies the same rule to the node's own `file_roots`. `state_manifest_max_age` refuses a manifest issued more than 30 days ago. **A hub outage longer than that stops state runs** on every node that requires signatures, and `halite-node doctor` reports it in its new `state signatures` check. **Pillar is not covered**: the hub compiles it. The hub now refuses to serve an environment whose `_halite/` holds anything but the manifest and its signature, and names the file. **Check before upgrading:** a tree that already has other files in `_halite/` is no longer served. DIVERGENCE 5.705, issue 764.
- **On Windows, a command or an extension is now in its job object before it runs.** It was put in the job just after it started, so a process that it started at once could be outside the job: a timeout did not kill that process, and the extension's process limit did not count it. The process is now started suspended, put in the job, and then resumed. If it cannot be resumed, the command fails at once with "the command was started suspended and could not be resumed", and the process is killed. Not yet run on Windows. DIVERGENCE 5.620.1.
- **A state that manages a file under `/tmp` or `/var/tmp` now changes the host's.** `halite-node.service` and `halite-highstate.service` set `PrivateTmp=yes`, so the node had its own pair of directories that systemd discarded with the unit. A `file.managed` there said it created the file, the file could not be seen from a shell on the host, and it was gone after the agent's next restart. The next rehearsal then reported it missing again, so the drift report showed the same false drift after every reboot or upgrade. Both units now set `PrivateTmp=no`. **Reinstall the unit to pick this up:** a node upgraded by replacing its binary keeps the old unit. DIVERGENCE 5.709.
- **Resuming an orchestration after a hub crash no longer runs finished steps again.** A run's record was written when the run started and when it ended, and never in between. So a hub that was killed, ran out of memory or lost power mid-run left a record with no steps, and `orch resume <jid> --from <step>` sent every step before `<step>` to the nodes a second time. A repeated `salt.function` step such as `cmd.run` ran its command twice. The record is now written after each step that runs, and when a fleet step sends its job. `orch show` of a run whose hub stopped lists the finished steps, and shows the step that was out as `wait`, with its job. A resume past that step reads the job's record. If every node has answered, the step is carried forward with those results. If a node has not, the resume is refused and names the job. Resuming at that step runs it again, as before. A `salt.runner` or `salt.wheel` step that was running when the hub stopped is still run again. DIVERGENCE 5.707, issue 802.
- **A node no longer stops converging after its certificate is renewed.** After a renewal -- the agent's own, at half the certificate's life, or `halite-node renew --force` -- the running agent went on fetching pillar and files with the old certificate, which the renewal had revoked, so every highstate failed with "this node's enrollment is revoked: superseded by a renewal" until the agent was restarted, and it deleted the node's last known good pillar on the way. The node looked connected throughout. Restart any agent that has renewed since it started. Found running the 0.1.1 and 0.2.0 releases through a rolling upgrade. DIVERGENCE 5.702, issue 792.
- **`render_sandbox_require` makes the render sandbox's isolation a condition of rendering.** List `identity`, `network` or both, and a node renders only in a child seen to be under them: the child reports its own uid and the network interfaces it can see, and that is what is checked, not the settings. When a requirement does not hold, every render is refused with the reason, and the node says so at startup and in `halite-node doctor`'s new **render isolation** check; it still starts and takes jobs. Set with `render_sandbox` off, it refuses every render rather than rendering in the node's own process. The handbook's hardening chapter no longer says the sandbox runs unprivileged with no network by default: it is off by default, network denial is Linux only, and nothing narrows the filesystem. DIVERGENCE 5.701, issue 762.
- **Webhooks can authenticate senders by certificate.** `auth: mtls` was refused at load, because the API asked nobody for a certificate. Now a hook names its sender in `client`, `hook_client_ca` names the CA bundle senders are issued from, and a delivery is accepted only from a certificate that chains to it and carries that name. The API asks every client for a certificate and requires none, so token logins are unchanged. The API will not start with an mtls hook and no `hook_client_ca`. DIVERGENCE 5.327.1, issue 767.
- **A node's pillar can now quiesce it, and can never lift a quiesce its configuration sets.** A node reads `quiesce` and `quiesce_allowlist` at the top of its pillar, and Salt's `minion_blackout` and `minion_blackout_whitelist` too, so a Salt pillar tree that blacks machines out keeps doing so after migration. The node is quiesced if its configuration or its pillar says so; when both do, only a function on both allowlists runs. The node reads its pillar again with every job and before refusing a job for the pillar's quiesce, so removing the key lifts it at the next job. A pillar that cannot be read leaves the last answer standing, across a restart too: the node keeps it in `pillar-quiesce.json` under `state_dir`. Each change is logged at warn, and `halite-node doctor` has a new `quiesce` check that says what quiesces the node and what it still runs. Grains do not quiesce a node. `halite-hub migrate` now reports a pillar's blackout key as a note, since it carries over. **Check before upgrading:** a node whose pillar already sets `quiesce` or Salt's key starts refusing jobs. DIVERGENCE 5.703, issue 780.
- **A node now warns when it is sent `quiesce` or `drain`, which it does not act on.** It logged one line at info naming the message type, so an operator who expected a node to stop taking jobs had nothing to find. The warning names the message, the sender's reason, and the way that does work: `quiesce` in the node's own configuration, and a restart. Neither message is part of the protocol any more: SPEC listed both, no hub ever sent either, and the hub cannot quiesce a node. Doing that from the hub is planned through pillar (issue 780). A relay still passes both down, so the node meant is the one that warns. DIVERGENCE 5.699 and 5.699.1, issue 782.
- **A node, the API or a relay no longer loses a request when it sends the hub more than 64 at once.** On a new connection a client has not yet heard that the hub allows 64 streams, and Go assumes 100; the hub reset the extra streams, and now and then one came back as an error that was not retried, so the request failed. Each client now keeps at most 63 short requests in flight and the rest wait their turn, within their own timeout; one that runs out while waiting says it waited in the client, not at the hub. The subscribe stream and a followed event stream are not counted, so a burst can never hold up a node's subscribe and many people watching events through the API cannot stop its other requests. The cost is that a client at the limit queues rather than opening a second connection. DIVERGENCE 5.665.3, issue 748.
- **Orchestration steps and reactions take `run_parallel`.** `run_parallel: true` on a `salt.function` step, or on a `local` or `caller` reaction, asks for what `halite-hub run --parallel` does: the job may run beside others on a node. Without it, the job waits its turn, as before. The name is not `parallel`, because orchestration already uses `parallel` for running steps at once. A value that is not a boolean is refused, and so is a misspelt key. `true` is refused on a state step, or on any step or reaction that sends a `state.*` function, because a state run always runs alone. It is also refused on a `runner` or `wheel` reaction, which sends no job. A resumed orchestration keeps it. DIVERGENCE 5.698.1, issue 785.
- **The API takes `parallel`.** `"parallel": true` on a `/v1/run` or `POST /v1/jobs` body asks for what `halite-hub run --parallel` does: the job may run beside others on a node. Orchestration steps and reactions still cannot ask for it. Issue 785.
- **A boolean setting the loader cannot read is now warned about.** A value such as `maybe`, or the integer `1`, used to be ignored without a word, and the setting took its default. Each program now logs a warning at start that names the key, the value, and the value that applies instead. `quiesce` still counts an unreadable value as quiesced, and its warning says `true applies`. The node no longer logs a second, separate warning for that case. DIVERGENCE 5.695.
- **`halite-hub migrate` reports a blackout set where Salt reads it.** Salt reads its blackout keys from pillar and grains only, and halite reads `quiesce` from the node's configuration only, so a node blacked out through pillar or a grain went back into automation after migration without a word. The audit now reports each pillar or state file line that names the key, and a `grains:` entry in a configuration file given with `--salt-config`, at review severity. A top-level key in a Salt configuration file, which Salt ignored and halite converts to `quiesce`, is now review rather than note, and says the node will start refusing jobs. Nothing is converted. DIVERGENCE 5.696.
- **`parallel_jobs` and `halite-hub run --parallel` let jobs run side by side.** Both were documented and neither existed: `parallel_jobs` warned at startup that it did nothing. With `parallel_jobs: true` on a node, or `--parallel` on one job, a job runs beside others, while still taking turns with jobs of its own module family. So two `pkg` jobs never overlap, but a `pkg` job and a `service` job can. A state run always runs alone, and nothing that arrives after it starts before it. On a signed job, `--parallel` is ignored, because the signature does not cover it. The default is unchanged: one job at a time. DIVERGENCE 5.698.
- **A node's own schedule now waits its turn.** Scheduled jobs used to run outside the job queue, so a scheduled highstate could run at the same time as a `state.apply` or `pkg.install` from the hub, on a node that runs one job at a time. They now queue behind the hub's jobs and the hub's jobs queue behind them. A full queue refuses a scheduled job, logs it, and counts it in `halite_node_jobs_refused_total`, as it does for a job from the hub. A schedule may now fire later than before, by as long as the job ahead of it takes. DIVERGENCE 5.697.
- **`quiesce` now takes a node out of automation.** It was accepted, warned about at startup as doing nothing, and ignored. A node with `quiesce: true` now refuses every job whose function is not on `quiesce_allowlist`, matched by exact name as Salt's `minion_blackout_whitelist` is. This covers jobs sent live, jobs queued while the node was away, and the node's own schedule. Each refusal goes back to the operator as a failed return with the reason `quiesced`, is recorded in the evidence chain, and counts in `halite_node_jobs_refused_total{reason="quiesced"}`, which the `HaliteNodeJobsRefused` example alert matches. A value that is neither true nor false, such as `maybe` or `1`, used to leave the node running everything without a warning; it now counts as quiesced, and the node says so at startup. **Check before upgrading:** a node that already sets `quiesce` starts refusing jobs, and with an empty allowlist it refuses `test.ping` too. DIVERGENCE 5.694.
- **`simfleet events` reports the hub's own time answering each post.** From the hub's `halite_hub_request_duration_seconds` for `POST /v1/event`, it prints and writes to its JSON how many requests the hub timed, their total seconds, and how many took over 100 ms and over 500 ms. Slow posts with a fast hub mean the hub or its machine was not running; slow posts with a slow hub mean its handler was. DIVERGENCE 5.692.
- **`simfleet events` says when an event was not offered because the harness itself was late.** It printed "every poster was busy" for every event it could not offer, including ones that came due while the harness process was not running and the hub was idle. The run now splits the two, reports the longest gap between its ticks, and writes both to its JSON as `not_offered_harness_late` and `schedule_longest_gap_seconds`. `not_offered` is still the total. DIVERGENCE 5.691.
- **A template slice with a step near the integer limit now gives Python's answer instead of failing the render.** `{{ [1,2,3][1::9223372036854775807] }}` stopped with "internal error rendering the template"; it now gives `[2]`, as Python does. DIVERGENCE 5.689.

## 0.2.0 — 2026-11-20

A pre-release, like every `v0.*`. **Until 1.0 halite promises no backwards
compatibility** (handbook chapter 36): this release changes the policy
language and the signed-job and extension formats. Read the
breaking changes below and take a backup you can restore before upgrading.

### Security advisories fixed in this release

All four affect 0.1.1 and earlier, were reported privately, and are published
with this release. Each has its own entry below.

- [GHSA-cg5g-h9vh-8h3x](https://github.com/edlitmus/halite/security/advisories/GHSA-cg5g-h9vh-8h3x)
  (medium): an API event stream, over SSE or WebSocket, kept delivering
  events after its token was revoked or expired. DIVERGENCE 5.685.
- [GHSA-3h7q-c9jf-rw88](https://github.com/edlitmus/halite/security/advisories/GHSA-3h7q-c9jf-rw88)
  (medium): the webhook returner followed a receiver's redirect, sending
  signed returns to another origin or over plain http, or losing them.
  DIVERGENCE 5.686.
- [GHSA-5g95-mq9j-vphm](https://github.com/edlitmus/halite/security/advisories/GHSA-5g95-mq9j-vphm)
  (medium): a signed `/v1/hook` delivery could be accepted twice while
  its signature was still valid. DIVERGENCE 5.684.
- [GHSA-cgg8-h9pj-fq34](https://github.com/edlitmus/halite/security/advisories/GHSA-cgg8-h9pj-fq34)
  (medium): a failed `pro.attach` put the Ubuntu Pro contract token in
  its error, and so in the job's return. Rotate a token that may have been
  exposed. DIVERGENCE 5.687.

### Before you upgrade: what breaks

Each item is an entry below, with what to change.

- **Policy.** A misspelt key in a rule refuses to load (5.602). A wildcard no
  longer grants twelve more functions, and a node that requires a signature
  for `arbitrary_code` refuses eleven of them unsigned (5.600). An argument
  rule holds every function that takes the same names (5.586).
  `state.orch_resume` is held to `allow_mods` and `deny_sls` (5.599). A runner
  reaches only the nodes its rule's target covers (5.391).
- **Signed jobs and extensions.** Signed jobs use a new format and old
  signatures are refused (5.330). An extension's signature now covers its
  manifest: re-sign every bundle (5.333).
- **States and pillar.** Requisite forms behave as Salt's captured runs do
  (5.478). A state that is its own requisite fails to compile (5.461).
  `__replace__`, `__overwrite__` and `__aggregate__` are ordinary pillar keys
  (5.468). A foreign-architecture Debian package is listed as `name:arch`
  (5.464). `cmd.run` has an output limit, and LDAP role mapping is
  case-exact (5.450).
- **Windows.** A mode with no bits for other accounts, such as 0640, makes a
  file or directory private (5.622).
- **Operations.** A batch with `--batch-safe-limit` stops when nodes go quiet
  (5.496). The hub limits enrollment requests from one address (5.398).
  `halite-hub ssh` refuses a host, user or jump host that is not a name
  (5.396). The webhook returner no longer follows a redirect: if a receiver
  redirects, set `url` to where it is, or returns collect in the spool
  (5.686).

### Everything else

- **Security: a signed hook delivery can no longer be replayed while its signature still verifies** (GHSA-5g95-mq9j-vphm). `/v1/hook`'s replay cache was pruned with the window of whichever hook was being called, so a hook with a short `replay_window` made the API forget another hook's deliveries, and a delivery stamped ahead of the API's clock was forgotten before its signature expired. Either let the same delivery in twice, and a reactor act on it twice. Each record now lasts until its own signature can no longer verify. A restart still forgets them, as chapter 27 now says. DIVERGENCE 5.684.

- **Security: an event stream now ends when its token is revoked or expires** (GHSA-cg5g-h9vh-8h3x). `GET /v1/events` and `GET /v1/ws/events` checked the token once, when the stream opened, so a stream kept delivering the fleet's events after a logout, a `halite-api token revoke` or the token's expiry. A stream now rechecks every five seconds and ends with the reason: a last SSE comment, or WebSocket close code 1008. The idle limit does not end an open stream. DIVERGENCE 5.685.

- **Security: the webhook returner no longer follows a redirect** (GHSA-3h7q-c9jf-rw88). A 307 or 308 from the receiver sent the signed return or event, body and signature included, to wherever the redirect pointed, plain http included; a 301, 302 or 303 sent a bodiless GET there and counted the return as delivered when it was lost. A redirect is now a failed delivery: the return is spooled, and the warning says the receiver redirected. **If your receiver redirects, set `url` to where it actually is,** or returns will accumulate in the spool. DIVERGENCE 5.686.

- **Security: a failed `pro.attach` no longer puts the Ubuntu Pro contract token in its error** (GHSA-cgg8-h9pj-fq34). When the client could not be started, printed nothing, printed something that was not JSON, or reported failure, the error named the whole command line, token included, and the error is the job's return: it reached the job cache, the event bus and any returner. The command is now shown as `pro attach --format json <token>` on every path, and the token is scrubbed from what the client itself printed. Check old job returns and returner destinations for a token, and rotate it if one is there. DIVERGENCE 5.687.

- **An idle connection between a node and the hub now ends with a FIN instead of a reset.** When an idle connection was closed, the closing end shut its socket before the other end's TLS `close_notify` arrived, so the kernel answered that reply with an RST. On a FreeBSD hub with `net.inet.tcp.log_debug=1`, that put a `Spurious RST` line in `/var/log/messages` for every connection reaped. The node, the API and a relay now keep the socket open until the hub has answered, for at most 10 s. Making the node's idle timeout shorter than the hub's would not have fixed it, because the hub's reply follows the node's close. Nothing was ever lost. DIVERGENCE 5.681.

- **The example Grafana dashboard shows process memory, descriptors and threads.** A new "Process: hub and API" row, and the same four panels in the node row, draw the families 5.675 added: resident memory beside what the Go runtime holds, descriptors as a share of the limit, goroutines and threads, and the Go heap. `docs/metrics.md` gains a `HaliteDescriptorsNearLimit` rule, which fires above 80% for 10 minutes. Import the dashboard again (version 9) to get the panels. DIVERGENCE 5.676.

- **The hub, the API and a node's metrics now include the process's memory, descriptors and threads.** New families: `process_resident_memory_bytes`, `process_open_fds`, `process_max_fds`, `go_goroutines`, `go_threads`, and three `go_memstats_*` memory gauges. They use the standard Prometheus names, with a `component` label. The resident set is exported on Linux and FreeBSD, and descriptors on Linux, FreeBSD and macOS. A platform that cannot read a family does not export it. Windows has only the `go_` families. DIVERGENCE 5.675.

- **A bootstrap token no longer begins with a hyphen.** `halite-hub keys token create` printed bare base64, and about one token in 64 began with `-`, which `halite-node enroll --token SECRET` reads as a flag and refuses. Tokens now begin with `hbt_`, followed by the same 256 random bits, so they work after a space as well as after `=` or in a file. Tokens minted before this change still enrol. DIVERGENCE 5.674.

- **A burst of enrolment requests on a nearly spent bootstrap token can no longer leave more pending records than `enroll_source_burst` allows.** A request let in uncharged because its token would spend, which then lost the token's last use to another request, was charged only after it had written its pending record, so one address could leave one more record per such request than its burst. It is now charged before the record is written, and a source over its budget is answered 429 and leaves nothing. A token-mode bootstrap is still not metered. DIVERGENCE 5.672.

- **A hub no longer copies every node's key record to dispatch a job.** Finding the nodes a job could match copied each enrolled node's record to read whether it was accepted. With 8,000 nodes that was 2.1 MB and 8,000 allocations for every job. The key store now gives the hub the accepted node IDs directly, at about a tenth of the cost. Which nodes a job can match is unchanged. DIVERGENCE 5.671.

- **`simfleet events` connects every simulated node before it starts posting.** Each node's first post used to open its connection inside the schedule, so a slow TLS handshake looked like the hub falling behind, and events went unoffered. The run now prints how long connecting took and how many handshakes happened during the schedule, which should be none. DIVERGENCE 5.673.

- **`simfleet events` no longer prints NOT MET for a run that met the reactor row at a higher rate.** Above 5,000 events a second, the verdict failed any run in which the harness could not offer every event, so runs at 10,000 and 20,000 a second that met the row were reported as not meeting it. It now judges the slowest second against 5,000, and a NOT MET names each condition that failed. DIVERGENCE 5.668.2.

- **A hub no longer reads every node's cached grains to dispatch a job.** Resolving a target read and decoded every enrolled node's cache file for every job, even for a target that names one node by its ID. With 8,000 nodes, a reaction that dispatched a job took 0.1 to 0.5 seconds after 5.669, and the reactor managed about 90 a second. The hub now keeps what it read: it uses the cache without touching the files while the cache directory is unchanged, and otherwise re-reads only the files that changed. A node whose cached data won't decode is still skipped and reported, as before. DIVERGENCE 5.670.

- **A hub dispatches a job without reading every node's key record first.** Each dispatch resolved its target against the key store, which read and parsed every enrolled node's record from disk, holding the store's lock. So a job cost one file read per node, and only one job at a time could pay it. With 8,000 nodes, a reaction that dispatched a job took one to five seconds, and the reactor managed about eight a second. The store now keeps what it read until its directory changes, which includes `halite-hub keys` changes made from another process. DIVERGENCE 5.669.

- **`simfleet events` drives the reactor, for SPEC 30's reactor row.** Simulated nodes post events at a fixed total rate through `POST /v1/event`, and the run reports what the hub accepted and, from the hub's own counters, how many events it reacted to, dropped from a full queue, failed to dispatch, or refused under `node_event_rate`. `simfleet setup` now writes two reactions and the policy binding they run under: `noop`, which renders and dispatches nothing, and `ping`, which sends `test.ping` to the posting node. It also takes `-reactor-workers` and `-reactor-queue-depth`. Run only at test rates so far. DIVERGENCE 5.668.

- **A FreeBSD node configured with `halite_node_token` now enrols when the token begins with a hyphen.** The rc script passed the token after a space, and `halite-node enroll` read one token in 64 as a flag, refused it with exit 64, and the node did not start. The script now writes `--token=`, as the handbook already told operators to. A token that was replaced for this reason needs no further action. DIVERGENCE 5.666.

- **A `watch`, `service.restart`, `service.reload` or `service.force_reload` on the agent's own service is now refused, instead of stopping the agent in the middle of the job.** `service.running` with a `watch` on `node.yaml` is the obvious way to automate the handbook's own "edit, check, restart" step, and it cannot work: the stop kills the process running the job, so **the job never returns and nothing reports whether the change took**. On FreeBSD the node also stays down until somebody starts it by hand, because the restart runs as a child of the agent and is killed with it; under systemd the service comes back, since the restart is a job for pid 1 rather than work done by the caller, and the refusal says which of the two applies. The message names the form that works -- a detached, delayed `cmd.run` with `onchanges`, and the `service.running` left without a `watch` -- and it is reported by `--test` too, so a dry run finds it. The service running this process is identified from `/proc/self/cgroup` on systemd and from the pids `service <name> status` reports, against this process and its ancestors, on FreeBSD; an init system that cannot answer leaves the guard silent. `service.dead` and `service.stop` are not affected: they do what they say. Measured end to end on FreeBSD 15.1 and on Ubuntu 24.04 with systemd 255, each with a guard-free build as the control. Handbook chapter 33 section 6 has the recipe. DIVERGENCE 5.663.1 and 5.663.2.

- **The handbook now says UFS is not recommended for a large FreeBSD hub.** Put `/var/db/halite` on ZFS. At 20,000 nodes a `test.ping` came back with p95 about 37 s on UFS, even after both return-path fixes, against about 2 s on ZFS; memory was within the row on both. The size at which UFS starts to miss has not been measured. Chapters 30 and 38; DIVERGENCE 5.660.1.

- **A hub uses about 900 MiB less memory holding 20,000 nodes, and a hub on Linux or FreeBSD now stays under SPEC 30's 4 GiB at that size.** Each connected node's outbound queue reserved room for 64 full messages when the node connected, about 19 KiB per node and 381 MiB at 20,000, whether anything was ever sent to it. It now reserves 512 bytes. Measured at 20,000 simulated nodes, idle and at peak across jobs sent to all of them: on Linux 1.97 GiB instead of 2.86 GiB, and 3.71 GiB instead of 4.36 GiB; on FreeBSD 15.1 with ZFS 1.95 GiB instead of 3.08 GiB, and 3.72 GiB instead of at least 4.46 GiB; on FreeBSD 15.1 with UFS 1.97 GiB instead of 2.42 GiB, and 3.80 GiB instead of 4.80 GiB. DIVERGENCE 5.661.

- **Until version 1.0, halite promises no backwards compatibility, and the upgrade runbook now says so.** A release may change the files under `state/`, the configuration, or the protocol between hub, API and nodes in a way an earlier or later release cannot read. The changelog says what a release breaks; the release does not keep the old form working. Plan an upgrade as one you can undo only from the backup you took before it. Handbook chapter 36.

- **A hub now spreads a job's returns over 256 subdirectories, and at 20,000 nodes on FreeBSD with ZFS answers `test.ping` in about 2.3 s instead of about 10 s.** Every return of a job used to go into one `returns/` directory, and on FreeBSD each create, rename and lookup waited for that directory's lock. A return is now filed at `returns/<two hex digits>/<node>.json`. Jobs filed before the upgrade keep their returns where they are and still read. **Rolling back past this release:** an older hub cannot read a job whose returns are in subdirectories. For such a job, its `jobs show` and `jobs missing` fail with `the return at returns-are-in-shards-read-by-a-newer-halite.json is not readable` instead of reporting no returns, and it refuses to update the job, which is stamped `halite.job/3`. `jobs list` still lists it. Jobs with no return filed by the newer hub are unaffected. Measured on one FreeBSD ZFS hub swapped between builds; Linux was not re-measured. DIVERGENCE 5.660.

- **A hub files returns faster when thousands arrive at once, about 1 s sooner at 20,000 nodes on FreeBSD with ZFS.** Every write the hub made through its atomic-write helper also removed a temporary file that the rename had already taken, which cost two lookups of the destination directory. All of a job's returns go into one directory, and on FreeBSD a lookup waits for the directory's lock, so those lookups queued behind every other return. Measured on one hub swapped between builds: `test.ping` p95 at 20,000 nodes fell from 10.5 s to 9.5 s on average. That is just under SPEC 30's 10 s, not a margin, and a FreeBSD hub on UFS still misses it by far. Nothing about what is written, or when it is synced, has changed. DIVERGENCE 5.659.

- **A token-mode bootstrap is no longer refused with 429 when its nodes enrol at the same time.** The hub charged every enrolment request against its address's budget (`enroll_source_burst`, 32) on arrival and gave the charge back only once a certificate was issued, so with more than 32 requests from one address in flight most were refused: 1,910 of 2,000 in a test on 2026-11-11. The same test now issues 2,000 of 2,000. A request whose token would issue is now not charged, for as many requests at once as the token has uses left. A request with a token that does not issue is still charged, and a manual-mode enrolment is charged exactly as before. The hub now reads an enrolment request's body before deciding whether to refuse it for its address's budget. DIVERGENCE 5.658.

- **The hub no longer dies of `fatal error: thread exhaustion` when thousands of nodes return or reconnect at once.** Every disk write the hub made from a request held an operating-system thread until its fsync finished, and nothing bounded how many did so; Go stops a process at 10,000 threads. At 20,000 nodes a `test.ping` killed the hub, and so did a clean restart, since every node reconnects within a second of it. Writes now wait their turn, at most 64 at a time; each is still synced before the hub answers, so a return is on disk before it is acknowledged. Run again at 20,000 simulated nodes on a 16-core Linux hub: the hub stayed at 88 threads through a ping to all of them and through a clean restart, with every node back in 27 s. FreeBSD and Windows have not been run. DIVERGENCE 5.657 and 5.279.

- **`mac_softwareupdate.download` and `download_all` now say so when `softwareupdate` asks for a password, and keep everything the tool printed.** A download that stopped for a volume owner's password used to fail with only `Password: Software Update Tool`, the prompt run into the tool's banner, and the reason was lost. It is now a named refusal saying that halite does not pass a password and that such an update has to come through MDM or by hand, followed by the tool's full output. Any other failed download keeps every line too, not just the first. DIVERGENCE 5.656.

- **`pro.status` now says why the Ubuntu Pro client failed, instead of ending its error at a colon.** When `pro status --format json` fails, it exits 1, writes its reason to stdout as JSON and writes nothing to stderr. The module read only stderr, so the error ended with "exited 1:". The error now quotes the client's own `message_code` and message, for example `connectivity-error: Failed to connect to https://contracts.canonical.com/… Temporary failure in name resolution`. DIVERGENCE 5.654.

- **Built with Go 1.27.4, for GO-2026-6859 in `net/http`.** The advisory is an HTTP/1 server crash through a race in `http.MaxBytesReader`, which the hub and the API use to bound request bodies. `govulncheck` v1.9.0 reports it as reachable from both servers. The pin is now `toolchain go1.27.4`; CI, the fleet images and the lab move with it, and an operator building from source gets go1.27.4 through `GOTOOLCHAIN`, or needs it installed where that is `local`. DIVERGENCE 5.653.

- **`simfleet enroll-storm` makes enrolment requests over the wire, as `halite-node enroll` does.** Each request uses a new key and its own connection, and is sent once. It counts the hub's answers by the names `halite_hub_enrollments_total` uses, with the time each took. `simfleet setup -enrollment token` sets the hub to token mode and mints a token for the storm. Before, the harness issued every identity in process and never reached `/v1/enroll`, its limiter, or the bound on pending requests. DIVERGENCE 5.652.

- **On Windows, the `tpm` grain now answers from whether the TPM driver is actually running rather than from a service key that exists on every install.** A machine with no TPM reported `tpm: true`. A GitHub-hosted Windows Server 2022 runner, a Hyper-V virtual machine with no TPM, did so; it now reports `false`. DIVERGENCE 5.651.

- **`simfleet run` and `simfleet submit` can now send a batched job.** They take `-batch`, `-batch-wait` and `-batch-timeout`, spelt and checked as `halite-hub run` does. A batched result has no SPEC 30 verdict. It reports the slice size the hub chose, the most nodes that had the job at once, which is at most one slice if the hub batched as it should, and the time from one slice's last return to the next slice's first arrival. DIVERGENCE 5.650.

- **On Windows, `win_dacl.grant`, `win_dacl.revoke`, `win_dacl.present` and `win_dacl.set_inheritance` now refuse to rewrite a file's access list when it holds a conditional or an object access control entry, instead of silently dropping it.** Before, granting or revoking access for one trustee could make a conditional or an object entry belonging to an entirely different trustee vanish, with no error. DIVERGENCE 5.649.

- **On Windows, a file's warning about the mode it cannot apply now points at `win_dacl.present` instead of claiming this build does not have it.** `win_dacl` shipped; the warning text and a nearby comment did not catch up. DIVERGENCE 5.648.

- **On Windows, `win_task.present` and `win_task.create` now refuse `trigger: "once at HH:MM"` instead of silently registering a task that never runs.** A one-time trigger needs a date as well as a clock time; writing the fixed placeholder date `daily at HH:MM` uses (1970) produced a task the scheduler accepted and then never scheduled — confirmed directly with `schtasks /query /v`, which reported `Next Run Time: N/A`. A tree using this form was already relying on a task that never ran on its own; declare the schedule as the scheduler's own XML (which takes a real `StartBoundary`) instead, or trigger the task once with `win_task.run`. DIVERGENCE 5.647.

- **On Windows, `win_dacl.present` with no `applies_to` now converges on a file instead of reporting a change every run, and its comparison is no longer case-sensitive where the list it reads back never is.** The old default, `this_folder_subfolders_files`, asks NTFS to carry an entry's inheritance onto subfolders a plain file does not have; NTFS answers by clearing both inherit flags, which never matched the declaration. A file now defaults to `this_folder_only`. A declaration's `permission` or `applies_to` spelled in another case, such as `Read`, now compares equal to the `read` it already matches functionally. DIVERGENCE 5.644.

- **`simfleet` now reconnects and retries returns as a real node does.** A simulated node used to try its stream again every second, and gave up on a return at the first failure. Now it backs off from 1 s to a minute with jitter, and tries a return five times, through the same code `halite-node` uses (a new package, `internal/nodelink`). A reconnect or saturation result from an older `simfleet` may overstate the storm or understate the load, and is worth running again. `halite-node` behaves as before. DIVERGENCE 5.643.

- **A node now posts its returns on one connection to the hub, instead of a new one for each return.** Before, every return opened a new TLS connection, and nothing closed it, so the hub held it idle for 90 s. A job to 5,000 nodes left 5,000 idle connections on the hub beside the 5,000 streams, and on a test run two jobs took the hub's resident memory from about 900 MB to 1.5 GB. The connection is replaced when the node's certificate, its CA or its hub changes, so a renewed certificate is still presented on the next return. `simfleet` now does the same by default; `-client-per-return` keeps the old behaviour, to measure a fleet of older nodes. DIVERGENCE 5.641.

- **`simfleet` can now measure one job across several driver hosts.** `run -first F -n N -no-submit -out FILE` runs one range of simulated nodes and submits nothing; `simfleet submit` sends one job to the whole fleet; `simfleet merge` times that job across every driver's file against the same SPEC 30 row. Before, each driver submitted and timed its own job, so no row above one machine's size could be measured. `run` also gains `-connect-timeout` and `-json`, and each result now shows how long after the hub accepted the job the last node received it, beside the time from when it was sent. DIVERGENCE 5.640.

- **The hub now enforces SPEC's connection cap: `max_node_connections`, default 25,000.** Before, nothing counted connections, although SPEC and the handbook both said there was a cap. A node that subscribes past the cap now gets a 503 with the code `hub_full`, before the hub reads its request. The node keeps running from what it last received, as it does during an outage, and reconnects on its own backoff. The hub counts each refusal as `halite_hub_node_connect_refused_total` and logs a warning at most once a minute. What is counted is subscribe streams, one per node, and a relay counts as one. A node's returns, pillar and file requests are never refused. The hub also limits each connection to SPEC's 64 concurrent HTTP/2 streams. Before, it allowed net/http's default of 250. Each stream holds a file descriptor, so raise `LimitNOFILE` (65,536 in the shipped unit) before you raise the cap. DIVERGENCE 5.639.

- **On Windows, `win_dacl.has_permission` now refuses a trustee with a deny entry even when a separate allow entry would otherwise cover the permission asked about.** `win_dacl.has_permission`'s own documented rule is that a deny entry disqualifies a trustee outright; the code only skipped over a deny entry rather than checking for one, so a trustee denied one thing and separately allowed something wider was reported as having the narrower access. An `onlyif` or a state comparison that relied on this answer could have proceeded as though access existed when Windows would actually refuse it. DIVERGENCE 5.638.

- **On Windows, two accounts that merely share a short name across different domains no longer compare equal, and a SID now compares equal to the name it resolves to.** `win_dacl`'s account comparison fell back to the text after the last backslash whenever it did not match outright, which also meant a SID's own string form -- what an unresolvable trustee reads back as -- never matched the name it resolves to elsewhere. It now resolves both sides to a SID and compares those first. DIVERGENCE 5.637.

- **On Windows, `win_registry.read_value` now reads a registry value of a type this build does not name by one of its five words, instead of reporting it as present and empty.** `REG_LINK`, `REG_DWORD_BIG_ENDIAN`, `REG_RESOURCE_LIST`, `REG_FULL_RESOURCE_DESCRIPTOR` and `REG_RESOURCE_REQUIREMENTS_LIST` all read back empty, with the real error thrown away; confirmed on a real, machine-shipped value under `HARDWARE\DESCRIPTION\System\CentralProcessor`. DIVERGENCE 5.637.

- **On Windows, `service.enabled`, `service.disabled` and `win_service.get_start_type` now return an error when a service's configuration cannot be read, instead of silently answering as though it had none.** A service whose status could be read but whose configuration could not previously came back as an empty start type, which `Enabled` and `Disabled` both read as a confident "no" rather than "unknown". DIVERGENCE 5.636.

- **Enrolling a new node no longer reads every record in the key store.** The hub counted pending requests, for the bound of 1,024, by opening every record under the store's lock, so each new name cost the size of the estate: 131 ms per identity into a store of 500 and 936 ms into one of 8,000 in a benchmark, and about an hour to issue 20,000 at the rate measured on AWS. It now counts a `pending-index` directory in the key store, made by the first enrolment after upgrading, which reads every record once. The bound is unchanged. DIVERGENCE 5.635.

- **`win_task.present` now converges in three cases that used to replace the task on every run, and now applies a description change it used to silently ignore.** A daily or one-time trigger written with a one-digit hour, such as `3:00`, never matched the scheduler's own padded reading, `03:00`. A declaration given as raw XML never matched the scheduler's read-back, which always adds a `<URI>` element the declaration did not have to. A task whose description, author or path held a non-ASCII character could not be read back at all, because schtasks writes such text in the OEM code page once its output is redirected, not UTF-8. `SameDefinition` did not compare `description` at all, declared or not, so a description change made through a state was accepted and then never checked again. DIVERGENCE 5.631.

- **On Windows, `cmd.run` with `shell: true` no longer corrupts a command holding a double quote, `shell: bash` now runs instead of failing with "Is a directory", and `cmd.script` with `shell: cmd` now runs the script instead of silently reporting success for nothing.** cmd.exe parses quotes and its own switches differently from every other interpreter `shell:` can name, and the code assumed one convention for all of them. DIVERGENCE 5.630.

- **The hub no longer re-reads every return of a job each time a new one arrives.** It used to check whether a job was complete after every return, by reading and decoding every return already filed, and it read the job's whole node list three more times. A job to n nodes cost about n² reads. One `test.ping` to 5,000 simulated nodes took a 16 GiB hub from 2.2 GB to 14.2 GB in a minute, and it accepted 1,508 of the returns. The hub now keeps a count of the targets still owed for each job, and checks for completion only when the last expected return arrives. In a local benchmark at 2,000 nodes, the memory allocated fell from 6.8 GB to 28 MB. A retry that arrives while its first copy is still being written is now counted once, not twice. The hub has not yet been run again at 5,000 nodes. DIVERGENCE 5.634.

- **On Windows, `service.dead` with `enable: False` and `service.disabled` now move a `manual` service to `disabled` instead of leaving it `manual` and reporting success.** A `manual` service already read as not enabled, the same as a `disabled` one, so the shared boot-state logic saw nothing to change. A tree that depended on the old behavior now sees a change on its next run. DIVERGENCE 5.628.

- **On Windows, `cpu_flags` no longer lists `aes`, and `sse4_1`, `sse4_2` and `vmx` now use the right Win32 feature numbers.** Four of the grain's feature numbers were wrong: `sse4_1` and `sse4_2` each named the number for the generation below them, `vmx` named XSAVE instead of virtualization firmware, and `aes` named an unrelated ARM flag because winnt.h has no x86 AES-NI number `IsProcessorFeaturePresent` can answer. On this host all four happened to read the same as the numbers they should have been, so the effect was invisible here; a CPU with SSSE3 but not SSE4.1, or a machine without Hyper-V's virtualization firmware active, would have been told the wrong thing. `aes` is removed rather than pointed at a feature that does not test it. DIVERGENCE 5.627.

- **`make install` now works on a FreeBSD host with nothing in `/usr/local`.** It refused as root (`cannot write /usr/local/etc/halite — run make install as root`), or failed with `No such file or directory` when `/usr/local/bin` or `/usr/local/etc/rc.d` was missing. It now makes those directories. DIVERGENCE 5.625.

- **`examples/hub.yaml` and `examples/node-with-hub.yaml` no longer set FreeBSD paths.** They set `pki_dir`, `state_dir` and `policy` to `/usr/local/etc/halite/…` and `/var/db/halite`, and the same files are in the Linux archives. A Linux hub started from the example, as chapter 30 of the handbook says, stopped at once with `mkdir /usr/local/etc/halite: read-only file system`. The settings are now commented out, so each platform's default applies. If you copied the example onto Linux, delete those lines. DIVERGENCE 5.624.

- **A job whose return is larger than 16 MiB now answers with a failure that says so.** Before, the hub refused the return, the node dropped it, and `halite-hub run` waited for an answer that never came, although the job had run. The node now sends a short failed return in its place. It names the size, the limit, and whether the job itself succeeded (`job_success`, `job_retcode`). The exit code is not zero. The hub now logs a refused return with the node and the jid. A node from before this change still loses such a return, but the hub now logs it. The result itself is not kept; SPEC 6.5's paging by chunk is not built. DIVERGENCE 5.629.

- **Replacing a binary file now reports `Replace binary file` instead of a line diff of both files.** `file.managed`, `file.copy` and `file.diff` wrote out every differing line, so placing a new 17 MB `halite-node` from the tree made a 60 MB return. The hub refused it as too large, and the operator's `run` never got an answer, although the job had succeeded. A file with a NUL byte in its first 8000 bytes counts as binary. The other strings are Salt's, `Replace binary file with text file` and `Replace text file with binary file`, and `New binary file` when there was no file. A return over 16 MiB for any other reason is still lost. DIVERGENCE 5.623.

- **BREAKING on Windows: a mode with no bits for other accounts, such as 0640 or 0750, now makes a file or directory private.** Only the owner, SYSTEM and Administrators can reach it, and inheritance from the parent is off. Before, only the read-only attribute was set. `file.managed` with `mode: '0640'` now converges with no warning. If a state relied on a group, or on the list of the parent, to let another account read the file, that account is now locked out. Use `win_dacl` to grant a named account. A mode with other bits, such as 0644, does not change. DIVERGENCE 5.622.

- **On Windows, a file that another account can alter is now reported as reachable.** The access-list check missed entries that grant delete, append or attribute writes, conditional entries, and the account of an object entry. It also said yes to privileges that the token does not hold. `halite-ext-signer-local` is now 1.0.3. It can refuse a key file that it accepted before, for example one that Users may delete. If it refuses, restrict the file with `win_dacl`. `win_dacl` listings now name the right account for an object entry. DIVERGENCE 5.621.

- **On Windows, the node now logs one warning if it cannot confine the commands that it runs.** Before, a failure to make or assign the job object was silent. A command that timed out could leave the processes that it started running. The command still runs. The warning appears once for each process, with `component=exec`. The extension sandbox still refuses on the same failure. A grandchild that escapes the job during start did not reproduce, and nothing was changed for it. DIVERGENCE 5.620.

- **On Windows, a permission error from a file write or read now appears at once, not after two seconds.** The code treated each "Access is denied." as a reader that holds the file, and retried for two seconds. Now it waits only while another handle holds the file. A refusal with no holder is tried three more times within 10 ms and then reported. The error text is the same. A file in the delete-pending state is also reported at once; nothing in halite deletes a file that it replaces. DIVERGENCE 5.619.

- **`verify-release.yml` now checks the detached signatures after any publish.** A job named `signatures` runs when a release is published, and by dispatch with a tag. It fails if the release was made public without a signature, or with a signature that does not verify. `make release-publish` now uses the same script, `tools/verify-signatures.sh`, so the check before and after publish is one copy. Nothing is prevented. A person with write access can still publish a draft, and a failed run does not unpublish it. It is detected. The job does not start for a release that a workflow publishes with its `GITHUB_TOKEN`. The job has not yet run on GitHub. DIVERGENCE 5.618.

- **An agentless run (`halite-hub ssh`) no longer fails on a state tree with a top-level `..data` entry.** The node refused any path that starts with two dots, so `..data` failed the whole run. A Kubernetes ConfigMap volume writes `..data` and `..2024_...` into each directory it mounts. The node now refuses only a path that leaves the tree, so these paths are written. An empty path, `a/..`, and a path element of only dots (such as `...`, which Windows reads as the directory that holds it) are refused with a clear error. The files in the temporary tree are still written at mode 0600. This was not changed, because we found no consumer that reads the mode. This is a result of reading the code, not of a test. No real `halite-hub ssh` run was made. DIVERGENCE 5.617.

- **A newline in a log message no longer starts a new record in the console format.** The second line of such a message began at column one, where it reads as a record of its own. Further lines are now indented by four spaces. The JSON format does not change. In addition, a logger made with `With` now shares one lock with its parent, so records reach every sink in the same order. DIVERGENCE 5.616.

- **Trace spans are now redacted before they are exported.** The hub and the node sent the name, the status message and the attributes of each span to the OTLP collector as they were. The status message of a failed job is the text of the error, so it could hold a secret. The hub and the node now pass the redactor of the process to the tracer, and each span is scrubbed before export. URL credentials are removed in all cases. If you export traces, you do not need to change anything. It was tested against a local test receiver, not a real collector. DIVERGENCE 5.615.

- **`-S` and `S@` targets now give the answers that Salt 3007.1 gives for zoned and IPv4-mapped addresses.** The old matcher read both the `ipv4` and `ipv6` grains for every expression, and it removed the mapping from grain addresses. It disagreed with Salt in 19 of 176 captured answers. For example, `-S 10.0.0.2` matched the grain `::ffff:10.0.0.2`, and `fe80::/10` did not match the grain `fe80::1%eth0`. The family of the expression now picks the grain. A bare address is an exact string match. A network is a containment test that ignores the zone. Plain IPv4 and plain IPv6 targets against canonical grains do not change. A target can reach a different set of nodes only if a node has a zoned, mapped or non-canonical `ipv6` grain. The grain collector of halite does not write these, so they come from static or custom grains. A network with host bits set, such as `10.0.0.1/24`, is still masked, which Salt does not do. Only Salt 3007.1 was asked. DIVERGENCE 5.614.

- **Label values with a NUL byte no longer share a series.** Two label sets could make the same series key and show as one series. No caller is known to pass a NUL byte. The exposition format does not change. DIVERGENCE 5.613.

- **A NaN no longer sets a counter or a histogram sum to NaN.** `Counter.Add` and `Histogram.Observe` now drop a NaN. No caller is known to pass one. No metric name or label changes. DIVERGENCE 5.612.

- **A cancelled job now stops a `journald` control call at once.** `journald.rotate`, `journald.flush` and `journald.sync` talk to journald over varlink. The call read the deadline of the context only. A job that was cancelled (a job kill, or ^C by the operator) while journald did not answer still waited up to 30 seconds. The call now stops when the context ends, and the error wraps `context.Canceled`. It was tested against a fake socket that never replies, not against a real journald. DIVERGENCE 5.611.

- **BREAKING: a policy with a misspelt key in a rule now refuses to load.** A key that a rule or an argument rule does not know was ignored, so a misspelling was a limit that was not there: `allow_envv: [base]` under `state.apply` loaded, and the role could run `state.apply` in any environment. The same was true of `allow_sls`, `deny_sls`, `allow_mods`, `deny_kwargs`, `require_kwargs`, `allow_env` and `deny_env`, and of `args` itself (`arg:` dropped every argument rule). Now the policy does not load. The error names the role, the rule index, the function, the key, the known keys, and the nearest known key. **The hub and the API do not start with such a policy.** Before you upgrade, run `halite-hub policy show` against your policy with the current build, and compare each `args` line it prints with the file: a limit that you wrote and that prints empty, or not at all, is not read. After you upgrade, `halite-hub policy show` stops with an error that names the key. A key at the top level or in a binding is not refused, because a misspelling there grants less, not more. From this version on, a hub or API refuses a key that a later version adds, and does not enforce the policy without it. DIVERGENCE 5.602.

- **`halite-hub jobs active` finds a job that is older than the 200 newest.** The command looked only at the 200 most recent jobs. If an older batch was still in flight behind them, it printed "nothing is in flight" and exited 0. It now reads every job in the cache. The cache is bounded by `job_cache_retention` (30 days by default) and `job_cache_max_size`. On a very large cache the command can be slower. The time was not measured. DIVERGENCE 5.610.

- **`halite-hub extensions run` refuses a `--timeout`, `--kwargs` or `--args` it cannot read, and does so before it starts the extension.** A `--timeout` such as `5` (no unit), `soon`, `-1s` or `0s` was replaced with 60 seconds without a message. Now each exits 64 with `halite-hub extensions run: ...` and names the flag. A `--kwargs` or `--args` that is not valid JSON is also refused with exit 64, and the extension process is not started. With no `--timeout`, the default is still 60 seconds. DIVERGENCE 5.609.

- **`halite-hub runner <fun>` and `halite-hub orch` refuse a bad `--out` before they call the hub.** An unknown `--out`, for example `--out tabel`, ran the runner call and then exited 1. So a key decision, an orchestration, a resume or an event was done, and an operator who corrected the flag and ran the command again did it a second time. Now an unknown `--out` exits 64 with a usage error before anything is sent. `orch list --limit` is checked in the same way: `abc`, `5x`, `0` and `-1` exit 64 and name `--limit`. DIVERGENCE 5.608.

- **`halite-hub policy test --kwarg` refuses a keyword it cannot read.** The command dropped a pair with no `=`, a bare `--kwarg`, an empty `--kwarg=`, and a positional `key=value`. With `deny_kwargs: [mods]`, the test said "allowed by role" for `--kwarg mods:evil` and exited 0, so a denied call looked allowed. Now each of these is refused with exit 64 before the policy is read. A key that appears twice is refused too. Write `--kwarg key=value`, with pairs separated by commas. A value cannot contain a comma. DIVERGENCE 5.607.

- **`halite-hub keys operator create --lifetime` refuses a lifetime that makes a bad certificate.** The command issued `-1h` (already expired), `0` (expired at once) and `876000h` (a century), and exited 0. Now a value that does not parse, or is 0 or less, is refused with exit 64 and a message that names `--lifetime`. A lifetime that ends after the enrollment CA expires is also refused with exit 64, and the message gives the expiry of the CA. The CA lasts 10 years from creation, so the longest lifetime is about 10 years minus the age of the CA. Nothing is written when the command is refused. DIVERGENCE 5.606.

- **`--hub` accepts an IPv6 address.** The operator commands that reach the hub (`run`, `runner`, `orch`, `jobs resume`, `jobs kill`, `metrics` and `event`) could not use `::1` or `[::1]`, and the port was cut wrongly. They now accept `::1`, `[::1]`, `[::1]:8443` and a zoned address such as `fe80::1%en0`. A bare IPv6 address has no port and uses the port in `listen`, or 4510. To give a port, write `[fe80::1]:8443`. An address that cannot be read, such as `host:` or `:8443`, is refused with exit 64 and a message that names `--hub`. This check now runs before any key file is read. The same fault in a relay's `--upstream`, in `halite-node enroll` and in `halite-api` is not fixed here. DIVERGENCE 5.605.

- **A target word such as `no`, `1`, `true` or `off` after `-L`, `-E`, `-G` and the other matcher flags is now the target.** The command read these words as a bare switch, dropped the target, and stopped with "run needs a target and a function". `-L web1` worked, but `-L no` did not. Now any word after a matcher flag is the target, in `halite-hub run` and `halite-hub ssh`. One written form changes meaning: `--grain=true 'os:FreeBSD' test.ping` now targets the grain expression `true`. The documented form is `-G 'expr' fun`. DIVERGENCE 5.604.

- **`halite-hub run` refuses a `--ttl`, `--batch-wait` or `--batch-timeout` that the hub would read as something else.** The command cut each value to whole seconds. So `500ms` became 0, and a negative value went through. The hub reads 0 or less as a default: 15 minutes for `--ttl`, and "until the job expires" for `--batch-timeout`. Now a negative value is refused. A zero is refused for `--ttl` and `--batch-timeout`, and so is a value that is not a whole number of seconds. Each exits 64 with a usage error that names the flag, before anything is sent to the hub. `--batch-wait 0` is still accepted and means no settle time. To get a default, leave the flag out. DIVERGENCE 5.603.

- **A role can now limit the environment a call runs in, with `allow_env` and `deny_env`.** They are argument rules, written under a function in `args:` beside `allow_sls`, and they take patterns. With gitfs every branch is an environment, so a role with `allow_sls: [web.*]` could apply `web.x` from any branch. The rules judge the `saltenv` of a job and the `env` of an orchestration. An orchestration with no `env` is judged as `base`. A resume is judged on the environment of the run that it resumes. A job with an empty `saltenv` is not judged, because it runs in the environment of the node: use the `env_allowlist` of the node for that case. `halite-hub policy test --env <name>` asks the question, and `halite-hub policy show` prints the rules. **An older hub or API ignores `allow_env` and `deny_env` silently, so upgrade both first and check the spelling.** A policy without the rules behaves as before. DIVERGENCE 5.601.

- **A batch with `--batch-safe-limit` now stops when nodes go quiet, and no slice waits past the job's expiry (breaking).** The limit counted only failed returns. A change that hung, rebooted or cut off a node gave no return, so the batch went on and sent the same change to the next slice. Now a node that has not answered when its slice's wait ends counts the same as a node whose return failed. The count covers every node the batch has delivered to so far. A node from an earlier slice that has answered since counts by its answer: a failed return counts and a success does not. A node that was not connected when its slice was delivered also counts, because the hub cannot tell it from a node that went quiet. **Batches with a safe limit now stop earlier.** If a slow node has answered since, `halite-hub jobs resume <jid>` continues the batch; a node that is still silent counts again and stops it after the next slice. Also, with no `--batch-timeout`, each slice now waits at most 5 minutes, not the whole remaining life of the job (15 minutes by default), and no slice wait runs past the job's expiry. The hub never delivers a slice to an expired job: it stops the batch and closes the job as `aborted`. Before, later slices went to an expired job, and its nodes refused it with a failed return, ran nothing, and counted as failures. The 5 minutes is a chosen value, not a measured one. **If a slice's run takes more than 5 minutes, set `--batch-timeout`**, or the batch counts its slow nodes as quiet and stops. A batch that has delivered to every node but still waits for a return now shows state `dispatched`, not `batching`. DIVERGENCE 5.496.

- **BREAKING: a wildcard no longer grants twelve more functions, and a node that requires a signature for `arbitrary_code` now refuses eleven of them unsigned.** A wildcard (`'*'` or a pattern such as `pip.*`) no longer grants `pip.install`, `npm.install`, `gem.install`, `cargo.install`, `go.install`, `composer.require`, `cpan.install`, `virtualenv.create`, `maven.run`, `at.at`, `win_task.create` and the `cron.present` state. A role that needs one must name it in `functions`. **A node with `require_job_signature: [arbitrary_code]` now refuses the eleven execution functions unsigned.** `cron.present` is a state, so it does not change what a node refuses: a node judges an SLS that contains it under the `state` and `mutating` classes. `halite-hub policy show` lists all twelve in its "never granted by a wildcard" line. `file.*` (other than `file.write` and `file.replace`), `ssh_auth.present` and `sudo.present` keep their grants. DIVERGENCE 5.600.

- **An operator whose roles hold only `act_for` sees fewer events.** `GET /v1/events` and `/v1/ws/events` showed every event that names no node (job and reactor events) to a token whose roles had an `act_for` rule and nothing else. They now show these events only if a role grants `functions` or `runners`. This affects only a token whose every role is an `act_for` rule alone. An operator with ordinary roles sees what they saw before. DIVERGENCE 5.599.

- **`event.send` through the API records the operator, and an operator cannot send a `halite/hook/` tag through the API.** The event carries `_on_behalf_of: <operator>` beside `_principal: cert:CN=api`, taken from the delegation that the hub accepted. The hub removes an `_on_behalf_of` key from a payload. An `event.send` for an operator with the tag `halite/hook` or `halite/hook/...` is refused, because the API writes that namespace for a delivery that it verified. Webhooks are not affected. **The `_principal` of a webhook event is the certificate of the API** (`cert:CN=api` by default). It always was, and `docs/command-reference.md` said that it was the identity of the delivery. The tag path names the hook. DIVERGENCE 5.599.

- **Key events sent through the API carry `on_behalf_of`.** The event `halite/key/<node>/<action>` for `key.accept`, `key.reject`, `key.revoke` and `key.delete` now holds the operator beside `principal: cert:CN=api`, and the log line `enrollment revoked` does too. DIVERGENCE 5.599.

- **`state.orch_resume` is now held to `allow_mods` and `deny_sls` (breaking for some roles).** A limit written for any of `state.orchestrate`, `state.orch` or `state.orchestrate_show_sls` now holds `state.orch_resume` too, and it is judged on the names of the run that it resumes. Before, a caller whose `allow_mods` was narrowed after a run started could still resume that run. **A role that has `allow_mods` or `deny_sls` for an orchestration runner, in a rule that also grants `state.orch_resume`, now has a resume refused when the names of the run are outside the limit.** Run `halite-hub policy show` against your policy before you upgrade. The `holds` line for the orchestration rule now lists `state.orch_resume`. DIVERGENCE 5.599.

- **The `policy.yaml` of the hub must define every role that an API token can carry.** The hub judges an operator by the roles in the token against its own policy. A role that the hub does not define grants nothing, so the hub refuses the call. If the API and the hub run on different hosts, keep the two copies of `policy.yaml` the same: a copy that drifts narrows or refuses operators. The examples for `act_for` now show `['local:*', 'ldap:*', 'oidc:*']` and not `['*']`. Keep only the sources that your API uses. DIVERGENCE 5.599.

- **`halite-node doctor` now says whether the configuration file matches what the agent started with.** The "configuration validity" check said "loads, and matches what this process is running" in every case. `doctor` is a separate process, and the check compared two loads of the same file inside `doctor`. The check now compares the file with the configuration digest that the agent writes to its evidence record when it starts. It says "matches what the agent recorded when it last started (evidence record N, time)" or warns "differs from what the agent recorded…". With `evidence: false`, or before the first record, it says "not compared" and gives the reason. `halite-hub doctor` and `halite-api doctor` record no digest, so they now say "loads; not compared with what the service is running: …" and do not claim a match. **After you edit `hub.yaml` or `api.yaml`, restart the service.** `doctor` cannot tell you if a restart is waiting. DIVERGENCE 5.589.

- **`halite-hub ssh` no longer sends `timeout_seconds` to an agentless target.** The value came from the `timeout` field of the roster. That field is the connect timeout of ssh (30 seconds if not set), and the target never read it. The wait of the hub for a run is `ssh_timeout` (5 minutes if not set) or `--timeout`. No action is necessary. An older target ignores the absent field, and a newer target ignores the field from an older hub. DIVERGENCE 5.590.

- **`state.show_highstate` and `state.show_sls` no longer print a `runas_password` in clear.** This applies to the command line and to the job. A `runas_password` written in the state tree was printed as written. `state.show_lowstate` already masked it. All three functions now show `**********` for it. DIVERGENCE 5.591.

- **`doctor` no longer reports an unreadable certificate file as expired.** On a node, a hub, or an API, a certificate file that `doctor` could not parse gave "expired -9223372036854ms ago". The check now fails with "<name> could not be read: <reason>" and shows no dates. DIVERGENCE 5.594.

- **A node counts the evidence records that it loses: `halite_node_evidence_unrecorded_total`.** If the evidence log of a node failed to open, the node logged this once. Then every later evidence record was lost and counted nowhere. This includes the accepted record and the result record of each job. The new counter counts each lost record. The new alert `HaliteNodeEvidenceUnrecorded` fires on it. The new panel "Evidence records not kept" is in the node row of the example dashboard. **Add the alert rule from `docs/metrics.md` to your Prometheus rules, and import the example dashboard again.** DIVERGENCE 5.595.

- **A node counts its evidence anchor problems: `halite_node_evidence_anchor_problems_total{problem}`.** The values of `problem` are `conflict`, `failed`, `mismatch`, `receipt` and `unsupported`. A node logged each kind of anchor problem once, and after that only at debug level until a report succeeded. A chain that stayed in conflict with the record of the hub was therefore invisible in the log of the node after the first report. The counter counts every report. The new alert `HaliteNodeEvidenceReceiptRefused` fires for `mismatch` and `receipt` only. A `conflict` already pages from the hub as `HaliteEvidenceConflict`. The new panel "Evidence anchor problems, by problem" shows the counts. **Add the alert rule from `docs/metrics.md` to your Prometheus rules, and import the example dashboard again.** DIVERGENCE 5.596.

- **With `render_sandbox: true`, the agent and all its jobs now share one render sandbox child process, and the agent ends it when the agent stops.** A job could start a child process that nothing closed. The child stayed until the Go garbage collector closed its pipes. This happened only when the job reached the sandbox before the agent had built one. In the test runs on macOS and FreeBSD, an agent already shared one child in practice. The change makes this true in every order. DIVERGENCE 5.597.

- **The hub now masks registered secrets in a return before it keeps the return.** Before, the hub kept a return as the node sent it. A secret in the return stayed in the job cache and reached returners and exports. The hub now replaces each registered secret with `**********` before it caches or serves the return. This covers `halite-hub jobs`, `GET /v1/jobs/{jid}`, the `jobs.lookup_jid`, `jobs.list_job` and `jobs.print_job` runners, the API job routes, and a relay forward. The cached return of a runner is masked too. The caller of the runner still gets the direct answer. A secret that never reached the hub is not masked, and neither are the job arguments. **Anything that read a password out of a cached `cmd.run` return, or out of a `pillar.get` or `pillar.items` job, now gets `**********`. A script that needs the secret must read it from where the secret is kept, not from a job return.** DIVERGENCE 5.598.

- **A gitfs tree signed by a key you withdrew from `gitfs_keyring` is no longer served.** With `gitfs_verify_signatures: true`, a remote whose new tip no longer verified kept serving its last good tree, so a running hub went on serving the tree a withdrawn key had signed until it was restarted, and a restarted one served nothing for that remote. A kept tree is now verified again on each update that would keep it, and dropped when it no longer verifies: **after a key is withdrawn, the remotes it signed serve nothing at the next update** (at `gitfs_update_interval`, or on `halite-hub runner fileserver.update`), the hub logs `a gitfs tree is no longer served because its signature no longer verifies` with the remote, ref and commit, and `fileserver.update` lists the ref under `withdrawn`. A tree whose signer is still trusted is kept as before when the remote is unreachable or its new tip is refused. DIVERGENCE 5.585.

- **An argument rule now holds every function that takes the same names (breaking).** `allow_sls`, `deny_sls`, `allow_mods`, `deny_kwargs` and `require_kwargs` were applied only to the function they were written under. So a rule granting `state.*`, with `allow_sls: [web.*]` and `deny_kwargs: [pillar]` written under `state.apply`, allowed `state.sls db.secret`, `state.sls` with `pillar=`, `state.highstate` and `state.show_sls db.secret`, and `allow_mods` written under `state.orchestrate` did not limit `state.orch`. A rule's argument limits written for any of `state.apply`, `state.sls`, `state.highstate` or the `state.show_*` functions now hold all of them, and limits written for any of the `state.orchestrate`, `state.orch` or `state.orchestrate_show_sls` runners hold all three. When several are written in one rule, a call must pass every one. **A role that grants one of these functions beside a limited sibling in the same rule is now refused calls it was allowed before.** For example, `state.highstate` and a `state.show_*` with no names are refused under `allow_sls`, and `require_kwargs: {test: true}` on `state.apply` now applies to `state.show_*` too. If the sibling should not be limited, move it into a rule of its own. A refusal names the function the limit was written under. `halite-hub policy show` lists the functions each argument rule holds, and, for a rule with argument rules, the functions it grants that none of them holds. Run `policy show` against your policy before you upgrade. DIVERGENCE 5.586.

- **An agentless run that fails on a path with a control character now reports the failure.** `halite-node oneshot` quoted its error with Go's `%q`, which is not JSON, so an error naming such a path came back to the hub as `json: error calling MarshalJSON … invalid escape sequence` with no JID and exit status 0. The error is now encoded as JSON and arrives as it was, with its JID and `retcode: 1`. DIVERGENCE 5.583.

- **`grains.item` takes several names, as Salt's does.** It took one name only, so `halite-hub run '*' grains.item fips_mode fips_build fips_module`, the command `docs/operations.md` gives for checking the FIPS state of an estate, failed on every node with `grains.item: takes at most 1 positional arguments`. Any number of names now works. A list passed as one argument, as `--legacy-arg-parse`, a state's YAML or `names=[…]` give it, still works. DIVERGENCE 5.587.

- **Trace spans that the tracer drops are now counted.** `halite-hub` and `halite-node` export `halite_trace_spans_dropped_total`, with a `reason` label of `queue_full` or `export_failed`. Before this, a collector that was down left only a log line (the first failure, then at most one a minute), and no alert could see it. A node exports the counter only when it sets `metrics_listen`. Both series start at 0 from the first scrape, whether tracing is on or off, so `increase()` sees the first loss. The values are the counts that the shutdown log line reports. **To be told about the loss, add the `HaliteTraceSpansDropped` rule** from the alerting section of `docs/metrics.md`. Dashboard panels named "Trace spans lost, by reason" are in the Hub service row and in the Node agents row. Tracing data can be lost while the fleet is not affected, so the rule has severity `warning`. DIVERGENCE 5.588.

- **An operator acting through `halite-api` is held to their own rules at the hub, not to the API's.** The API calls the hub with its own certificate, and the hub judged that certificate alone. An operator whose rules named only `web*` could, through the API, refresh pillar or grains on any node, update any node's mine, run an orchestration step against any node, read another operator's runner calls (a `pillar.show_pillar` and its return included), list, show and resume another operator's orchestrations, and kill any job. The API now tells the hub which operator it acts for, with the roles in their token, on every runner call and every kill, and the hub authorizes that operator as well as the API. **The API service's role must now grant `act_for`**, for example a rule `- act_for: ['*']`: without it the hub refuses every runner call the API makes for a logged-in operator (`GET /v1/nodes`, `/v1/jobs`, `/v1/orch`, `/v1/pillar`, the `runner` client) and every kill, with a 403 that names the line to add. Webhooks and `/v1/metrics` are not affected. Upgrade the hub before the API: an older hub ignores what the API sends. `halite-hub policy show` prints `act_for`. DIVERGENCE 5.582.

- **`aws_secrets_manager` refuses `node_grain` without `node_grain_allow`.** An empty or missing allow list used to mean any secret, as in Salt, so any node could have the hub fetch any secret its credentials can read into its own pillar by setting a grain. **A block with `node_grain` and no `node_grain_allow` now fails every pillar compiled with it**, with an error naming both keys: list the secret IDs or ARN patterns a node may name (a `*` does not match `/`), or remove `node_grain`. The hub still starts; with `fail: ignore` the block's secrets are left out and the error is logged. **The extension is now 1.2.0**: re-sign the bundle with `--ext-version 1.2.0` and move its pin. DIVERGENCE 5.580.

- **The `aws_secrets_manager` cache is bounded.** It held every value it had fetched for as long as the process ran. It now holds at most 1,024 values and 64 MiB of secret text, dropping the least recently used first, and drops a value past its TTL when it is next looked up. DIVERGENCE 5.581.

- **One `aws_secrets_manager` block is no longer served a secret another block fetched.** Every block on a hub shares one extension process and one cache, and the cache was keyed by region, secret and stage only. A block with low-privilege credentials, or a different `endpoint`, was given what another block had read, and Secrets Manager never saw it ask. The cache now also keys on the block's credentials, role, endpoint and partition. A block that was relying on this now fails with the service's own refusal, or reads its own endpoint's value. **The extension is now 1.1.2**: re-sign the bundle with `--ext-version 1.1.2` and move its pin. DIVERGENCE 5.579.

- **An extension is loaded only from the directory its signed manifest names.** The node and hub took an extension's name and version from its directory in the cache and looked its pin up by that name, so a signed bundle copied to another extension's name was checked against that name's pin and then registered under its own: `echo 1.0.0` at `bar/7.7.7` loaded as `echo` while `echo` was pinned to 2.0.0. A bundle whose directory and manifest disagree is now refused, and the log names both. A cache filled by `extensions sync` or `saltutil.sync_*` is not affected; a bundle copied into `extension_dir` by hand must be at `<name>/<version>` as signed. DIVERGENCE 5.578.

- **A node keeps applying its states when the hub is down.** A scheduled `state.apply` fired during an outage and then failed, on pillar and then on files, although the documentation said it kept the node converged. A node now uses the last pillar the hub sent and the tree in its file cache when no hub answers, including after a restart during the outage, and logs the pillar's age. **`pillar_cache_disk` now works and defaults to on**, so a node holds an encrypted copy of its pillar under `<state_dir>/pillar-cache`; set it to `false` to keep none. A hub that refuses, or whose certificate does not verify, is not treated as an outage. A refusal or a revocation removes the copy. A node that never completed a run against the hub still has nothing to run from. DIVERGENCE 5.577.

- **A secret that spans lines is no longer printed line by line when a render fails.** A YAML error after the template stage shows the rendered lines around it, numbered. A pillar secret of several lines, such as a TLS key used without `|indent`, was printed in clear there, one line at a time, and so was the line the parser quoted in its message. The same was true of `lint --rendered` and of a render in the sandbox. The rendered text is now scrubbed before it is numbered; the lines keep their numbers. A secret used with `|indent` is not covered: the rendered text never holds it whole. DIVERGENCE 5.574.

- **A node can no longer renew without limit.** The hub keeps each serial a renewal replaced until that certificate would have expired, and it now refuses a renewal while a node already has eight such serials. A node that renews on schedule has at most two, so `halite-node renew --force` still rotates a key early several times within one certificate's life. A refused node keeps its working certificate, and it can renew again as the oldest replaced certificate expires. To clear the limit at once, use `halite-hub keys delete` and enroll the node again. A renewal request whose CSR is larger than 16 KiB is now refused, as an enrollment's already was. DIVERGENCE 5.573.

- **A service name can no longer be an option or a path.** On FreeBSD, `service.status: -R` ran `service -R status`, which stops and starts every enabled service on the machine, and a name such as `../../../tmp/x` made service(8) run that file as root. Every `service.*` function and state now refuses a name that is empty, starts with `-`, holds a `/` or a control character, or is `.` or `..`, before anything runs. DIVERGENCE 5.570.

- **A hosts entry can no longer add a line to /etc/hosts.** A newline in a `host.present` or `dnsutil.hosts_append` name, address or alias wrote a mapping of its own; a space, tab or `#` split a name or turned the rest of the line into a comment. Such a value is now refused, in `--test` as well. DIVERGENCE 5.571.

- **`ssh_auth` and `ssh_known_hosts` refuse an account's link under a `config` path in its home, too.** The M-30 fix refused a `~/.ssh` the account had replaced with a link only for the default path; with `config:` naming a file in the account's home, even the default file spelled out, root still followed the link and wrote, and chowned to the account, a file wherever it led. A `config` inside the account's home now goes through the same check: every directory between the home and the file is refused if it is a symbolic link, including one that stays inside the home. **A `config` path in an account's home that runs through a link, even a deliberate one, now fails the state**, naming the link. A `config` outside the home is written as before. DIVERGENCE 5.569.

- **A language package manager no longer reads a package name as one of its options.** `pip`, `npm`, `gem`, `cargo`, `go`, `composer` and `cpan` passed each name they were given straight to the tool, so a `pkgs` item such as `--registry=https://evil.example` or `--index-url=…` made a root-run `npm.installed` or `pip.install` fetch from an index the tree never named. A name, `pkgs` item, gem or crate beginning with `-`, or holding whitespace or a control character, is now refused before anything runs, as the OS package managers have refused it since 5.307. A pinned `version` for `gem.install` and `cargo.install`, and `go.env`'s `name`, are refused the same way. DIVERGENCE 5.568.

- **The hub waits for a reaction in flight before it reports it has stopped.** On SIGTERM a runner reaction that was still running went on writing its job return and its `ret` event after "the hub stopped" was logged, and the event returner was closed under a shipper still sending. `serve` now waits for the reactor and its other background loops; a stop can take as long as the slowest reaction in flight, and a second SIGTERM or `^C` stops the hub without waiting. DIVERGENCE 5.567.

- **A rewritten file's ACL can no longer be redirected onto another file.** On Linux, a file replaced through a temporary file inherits the old file's extended attributes, ACL included. The copy was made by name after the temporary file was closed. An account that owned the directory (a home directory managed by `file.managed`, say) could swap the temporary name for a link to another file, and its chosen ACL and the caller's mode were then put on that file, as root. The copy is now made on the open file. The replaced file is read through a descriptor that does not follow a symbolic link, and only when it is a regular file. A writer that may replace a file but not read it no longer copies its attributes. DIVERGENCE 5.566.

- **A hub that is stopping no longer accepts a node's return after it reports that it has stopped.** A request already read off an open connection could still run, and write into the job cache, after `serve` had been told the hub was down. Such a request is now answered 503, and the node retries it. DIVERGENCE 5.565.

- **A wildcard no longer grants an extension's functions, on the hub or through the API.** `functions: ['*']` or `myext.*` granted `myext.exec`, though the node runs every extension function as arbitrary code; and `halite-api` granted `cmd.run` to a `*` role at its own check, because it never knew which functions are arbitrary code. A pattern now grants only functions the build ships and knows are not arbitrary code. **A role that used an extension's function through a wildcard must now name it**, as `cmd.run` is named; that includes the administrator role `keys operator create --admin` writes. `halite-hub policy show` says so. DIVERGENCE 5.564.

- **A wildcard no longer grants reading a node's pillar, by any route.** Only `GET /v1/pillar/{id}` refused `runners: ['*']`; `POST /v1/run`, `halite-hub runner`, a reactor and an orchestration ran `pillar.show_pillar` on it, and `functions: ['*']` sent `pillar.items`, `pillar.raw`, `pillar.get` and `config.get` to any node. All of these now have to be named in the role. **A role, including the API service's own, that read pillar through `*` is refused until it names them**; `halite-hub policy show` prints the list. DIVERGENCE 5.563.

- **A render's strings are limited in total, not only one at a time.** Each string a template builds was held to the output limit (64 MiB), but a render could keep as many as it could put in a list. The bytes of the strings a render makes are now counted across it against the same limit, as the lists it makes already were. A render that builds more than 64 MiB of strings in all, for example a string of a few hundred kilobytes built up by concatenation in a loop, now fails with an error that says so. DIVERGENCE 5.562.

- **A template can no longer end the hub or a node by building a value too deep, too shared or self-containing to walk.** A list nested two million deep, which a loop builds in about a second, overflowed the stack when it was printed, compared, encoded, used as a mapping key or passed to `salt[...]`; a list holding one string many times was rendered whole before anything measured it; and a mapping that holds itself was walked until the stack ran out. Each is now refused with an error at the template line: a value may nest 10,000 deep, and its rendering may be no larger than the output limit. `tojson` and `json` refuse an indent whose padding alone would pass the limit. DIVERGENCE 5.312.

- **`replace`, `join`, `format` and string and list concatenation are held to the output limit.** Each built its result without measuring it, so one expression could ask for many gigabytes, and an allocation the runtime cannot make ends the process. They are now refused before they are built, as `indent`, `center` and `*` already were. DIVERGENCE 5.561.

- **A mode or ownership change no longer reaches a file outside the managed tree through a hard link.** An account that owned a directory a state managed could put a hard link to a root-owned file there, and `file.managed`, `file.directory` with `recurse:`, `archive.extracted` with `user:`/`group:` and the ssh account writers changed that file as root. FreeBSD allows such a link by default. In a directory another account can write, the change is now made on an opened, checked descriptor. A file with more than one name there is refused, and a state that hits one fails, naming it. A symbolic link, socket, FIFO or device in such a directory is skipped with a warning by `recurse:` and `archive.extracted`. Hard links in directories only root can write are changed as before. DIVERGENCE 5.560.

- **A target expression has size limits, and a long glob target no longer exhausts the hub's memory.** Since glob targets became Salt's fnmatch (5.501), every glob was compiled to a regular expression with no bound on its length and kept for the life of the hub: one 1 MiB target allocated some 550 MB, three held 158 MB for good, and a pattern too large for the regular-expression engine panicked. A target is now refused over 1 MiB (a 400 from the API), a glob with `*`, `?` or `[` over 1 KiB, and an expression whose globs and regular expressions come to more than 32 KiB together. A name, or any term with no `*?[`, is not limited by the last two, so long lists of nodes still work. A top-file target over a limit is refused the same way, and a nodegroup's globs count against the expression that names it. DIVERGENCE 5.559.

- **A root file state no longer writes through a symbolic link another account could have planted.** Since 5.346, `file.managed`, the edit functions, `file.sed`, `file.serialize` and the modules' configuration writers followed any link at the path. An account that could write the directory (its home, or an app directory handed over with `user:`) could point the state at any file, for example `/etc/shadow`, and the state wrote it, set its mode and reported it updated. A link is now followed only when it and every directory on the way to it are root's and nobody else can write them. Otherwise the state fails and names the link. A state that relied on following a link in an account's directory must name the real file. Salt follows regardless. DIVERGENCE 5.558.

- **A `state.show_lowstate`, `state.show_highstate` or `state.show_sls` job no longer returns a registered secret to the hub.** The command line's forms were masked in 5.556; the jobs returned the compiled states whole, a password in `contents:` included, into the hub's job cache. DIVERGENCE 5.557.

- **`halite-node state show_highstate`, `show_sls` and `show_lowstate` no longer print a registered secret.** A password in a state's `contents:` or a token in a command was shown whole, though `state apply`, `pillar` and `doctor` masked it. They now mask it the way `pillar` does. The remote `state.show_*` jobs are not changed here. DIVERGENCE 5.556.
- **A misspelt or empty entry in `extension_pins` stops the hub or node at start.** `{version: 1.0.0, rot: <digest>}` pinned the version and silently not the root, and `{}` pinned nothing. Each is now refused by name, so a configuration that was running with a pin that did nothing will not start until it is corrected. DIVERGENCE 5.555.

- **`halite-hub doctor` no longer warns that a git- or S3-backed hub serves nothing.** The file server check looked only at `file_roots`. It now counts a configured git remote or S3 bucket as something served. DIVERGENCE 5.554.

- **A node's grains can no longer be replaced while a job is starting.** The grain refresh and a runtime `grains` change assigned the field while every job copied the node, which read it: a data race the race detector reports. The grains are now guarded. DIVERGENCE 5.553.

- **A node no longer has the hub compile its pillar on every beacon poll.** Each poll of each due beacon asked the hub for a fresh pillar, which the hub compiled, external sources included. The pillar a beacon reads is now at most five minutes old, and a compilation that fails is retried after a minute. DIVERGENCE 5.552.

- **`env_allowlist` and `env_denylist` on a node read `[!x]` the way fnmatch does.** They used Go's `path.Match`, where the negation is `[^x]`, so `[!b]*` as a denylist denied `base` and permitted `dev`; and a pattern that did not parse was skipped, so a denylist entry like `stage[` denied nothing. A list that relied on the inversion now does what it says. DIVERGENCE 5.551.

- **One git remote being down no longer removes the environments it served.** With two or more `gitfs_remotes`, an update in which one failed replaced what the file server served with what the others returned, so the failed remote's branches vanished until it came back. It now keeps the last good tree of a remote that fails, as it already did when all of them failed. DIVERGENCE 5.550.

- **A node counts a job for a function it does not have under `fun="other"`.** `halite_node_jobs_total` and `halite_node_job_duration_seconds` took the function name from the hub, so a flood of made-up names filled the series bound and pushed real functions into `__overflow__`. A function the node has keeps its own label. DIVERGENCE 5.549.

- **A tracing collector that is down is no longer silent.** A failed export was discarded with no log line and no count. The first failure is now logged, then at most one line a minute with the spans lost, and the shutdown line says how many the exporter cost. One NaN or infinite span attribute no longer fails the whole batch. There is still no metric for it. DIVERGENCE 5.548.

- **A failed write or seal no longer costs the evidence log the next record as well.** A write that failed part way left partial bytes that the next record was appended after, and a refused seal left the log holding a closed file, failing every later record until a restart. The segment is cut back to the last whole record, and a segment that cannot be sealed keeps growing and taking records. DIVERGENCE 5.547.

- **`hub_tries` now counts failed attempts in a row, so a node no longer gives up on a healthy hub.** It counted every attempt since the node started and never reset the count, so a node set to give up after five stopped after its fifth dropped stream, however far apart the drops were. The count and the reconnect wait now reset when the hub accepts a stream. Before, a node that had been refused a few times waited a minute after every later drop. The wait now varies by ±20%, so nodes that lose the hub together do not all come back at the same moment. `hub_tries: 0` still retries for ever. DIVERGENCE 5.546.

- **Six settings the programs read are now declared, so they are no longer reported as ignored.** `hub_timeout`, `beacon_tick`, `output`, `gitfs_timeout` and `s3_timeout` were honoured and warned about; they are in the reference now. `halite-node doctor` read a setting that does not exist (`require_signed_extensions`) for whether extensions must be signed and so reported, on a default node, that unsigned ones would load; it reads `extension_require_signature`, which defaults to true. Its remedies named settings that are not settings. DIVERGENCE 5.545.

The configuration reference explains each of the 255 settings in the

- **The D-Bus client no longer panics, loops or over-allocates on a malformed message.** An empty or bare-bracket signature, an array of empty structs, deeply nested variants and an oversized length were each a panic, a hang, or an allocation as large as the peer said. They are now errors. `x` and `d` decode to `int64` and `float64`. DIVERGENCE 5.544.

- **`halite-node verify-evidence` no longer passes a record it could not check.** A record with a schema this build does not know had its link checked and its contents not, and the command said the chain held and exited 0; an edited record given such a schema was invisible, including to `--anchors`. The command now exits 1 and says the records are unverified, with `unverified_records` in `--out json`. A chain written by a newer build reads as unverified under an older one. DIVERGENCE 5.543.

- **A module that panics is now a failed job and not a stopped node.** `executeJob` recovered the panic but returned nil, which the executor read; the agent exited. The job now returns a failure saying it panicked, and the next job runs. DIVERGENCE 5.542.

- **A `traceparent` header that is not lowercase hexadecimal is no longer adopted.** An uppercase id or a non-hex version was accepted; the trace now starts afresh. DIVERGENCE 5.541.

- **A `file_roots` entry that is a symlink to the hub's state is now refused at start.** The check compared paths without following links, so `/srv/salt` linked to the state directory would have served the key store and job cache to every node. DIVERGENCE 5.540.

- **`halite-hub ssh --timeout` refuses a value it cannot read.** `--timeout 30` (no unit), `0s` and a negative duration were ignored and the run took the default. They are now a usage error, as for `halite-hub run`. DIVERGENCE 5.539.

- **`halite-hub ssh` no longer alters a binary file in the state tree.** Any file that was not valid UTF-8 (an image, an archive, a DER certificate) arrived with each invalid byte replaced by U+FFFD, and was written like that. Such files now travel base64-encoded in a new `files_b64` field of the one-shot request. A `halite-node` older than this, pushed with `--thin`, does not read the field and so lacks those files. DIVERGENCE 5.538.

- **A grain or pillar value containing a colon can now be targeted.** `-G 'hwaddr_interfaces:eth0:aa:bb:cc:dd:ee:ff'`, an IPv6 grain value and a `host:port` value matched nothing, because the target was split at its last colon only. It is now read at every colon, as Salt does. A target that matched no node before may now match some. DIVERGENCE 5.537.

### A key accepted, rejected, revoked or deleted with `halite-hub keys` now publishes its `halite/key/...` event

The runners already did (5.511); a decision made at a terminal, which is another process, published nothing, so a reaction on
`halite/key/*/revoke` never fired for it. The hub's reconcile loop now announces what it sees change, tagged `via: terminal`,
within its two-second interval (DIVERGENCE 5.536).

### A node that has one grain it cannot encode still reports the rest, and says which

Previously one such grain (a NaN, say) meant no grains at all were sent, at connect or on refresh, with a warning that
named nothing. The grain is left out and named in the node's log (DIVERGENCE 5.534).

### A relay's late update no longer leaves routes behind a relay that is not connected

An update from a relay with no stream is held for up to 30 seconds for the stream to arrive and then discarded, instead of
being routed to for ever (DIVERGENCE 5.533).

### The `fun` label of the job metrics comes from the hub's record, not from the node

`halite_job_duration_seconds` took its function name from the return a node posted; it now uses the function the job was
submitted with. A name that is not a dotted identifier is counted as `other` in it and in `halite_jobs_dispatched_total`
(DIVERGENCE 5.532).

### Two submissions of the same signed job are no longer both accepted

The identifier check and the job's record are now one step for a signed submission, so the second of two concurrent
submissions is refused with "already has a job" instead of both being told they succeeded (DIVERGENCE 5.531).

### A file replaced while the hub serves it goes out with its own digest

The digest in `ETag` and `X-Halite-Hash` is now computed from the file the body is read from, not from a second open of
the path, so a rename landing in between no longer sends the old content under the new digest (DIVERGENCE 5.530).

### The API no longer makes a series for every hook path

A request to `/v1/hook/<anything>` is counted under `/v1/hook/{id}`, so a scanner posting to distinct paths can no longer
fill the route label's series bound (DIVERGENCE 5.529).

### A runner call a previous run of the hub left in flight is closed when the hub starts

A restart, crash or kill while a runner call was running left its job `dispatched`, listed as running for ever. At startup
the hub now marks those `aborted` (DIVERGENCE 5.528).

### A runner that panics is a failed run instead of a dropped connection and a job that stays running

The call is now recorded as the failure it was, with its `halite/run/<jid>/ret` event, and the caller is told; the
stack goes to the hub's log (DIVERGENCE 5.527).

### `orch list` shows a run record it cannot read, instead of leaving it out

A truncated or corrupt orchestration record used to be missing from the listing without a trace. It is now
listed in the state `unreadable`, with the error, and logged (DIVERGENCE 5.526). Only a caller that sees every run is shown them.

### `event.replay` returns a full page of the events a scoped caller may see

A caller whose scope covered only some nodes could be handed an empty page, with a `next` offset,
because the page was cut at `limit` before the events it may not see were removed. It now reads on until
it has `limit` visible events, the log ends, or it has read 10,000; `next` is where it stopped
(DIVERGENCE 5.525).

### `delivered` is documented as an attempt, which is what it records

The job record's `delivered` was described as the nodes that "have received" the job, but it
counts every node the hub tried, including one that was not connected. The documentation now
says so; behaviour is unchanged (DIVERGENCE 5.524).

### A reconnect that reports no grains no longer erases the hub's cached grains

A node that could not encode its grains reported none, and the hub wrote that over its cache
as freshly seen, so grain targets missed the node. The cached grains and their age are now
kept (DIVERGENCE 5.523).

### A reaction with a target it would ignore, or a structured argument, is refused

`tgt` on a `caller`, `runner` or `wheel` reaction was accepted and ignored, and a mapping or
list in a positional `arg` was flattened into garbage. Both are now refused when the
reaction is parsed, with the fix in the message (DIVERGENCE 5.522).

### Deleting a node's key now clears its mine and cached grains

A deleted key left what the node had published to the mine being served to other nodes, so a
decommissioned host stayed in a backend list. `key.delete`, and a delete made at a terminal
(seen by the reconcile loop), now clear it; a revoked node's data is kept
(DIVERGENCE 5.521).

### Concurrent publications to one node's mine no longer erase each other

`Update` and `Delete` of a mine function were an unlocked read, change and write, so two for
one node could lose a publication or bring back a deleted function. They now take a lock
(DIVERGENCE 5.520).

### The reactor keeps its place when the event bus cannot be read

Any read error other than a bad offset used to send the reactor to the end of the bus with
no pause, skipping the reactions to everything in between and ignoring a shutdown. It now
keeps its position and retries after five seconds (DIVERGENCE 5.519).

### A returner outage is no longer counted as dropped events

The event returner counted every failed shipment in `halite_events_dropped_total`, although
the event is sent again, so an unreachable SIEM raised `HaliteEventsDropped`. It now has its
own `halite_event_returner_failures_total`, an alert, and a series on the example dashboard;
`reason="returner_failed"` is gone (DIVERGENCE 5.518).

### A state result is published only for a job that ran states

`halite/state/<jid>/<node>/<result>` was published whenever a return's output format said
`highstate`, which a node sets itself and also uses for the `show_*` functions. It is now
decided by the job's recorded function: `state.apply`, `state.highstate` and `state.sls`
(DIVERGENCE 5.517).

### Stopping a runner call is authorized as the runner, like reading it

`kill` judged a recorded runner call as a node job against `hub`, so the operator holding the
runner could read the call but not stop it. Reading and stopping now share one rule
(DIVERGENCE 5.516).

### Killing a completed job no longer aborts it, and a late return no longer completes a killed one

`kill` marked any job aborted, including one that had finished, and told its nodes to cancel.
It now refuses a completed job with 409. And a node that answered after its job was killed
used to turn the job back to complete; a killed job stays aborted (DIVERGENCE 5.515).

### The event returner no longer skips events on a read error, or sends a half-sent batch twice

A read error from the event bus used to move the shipper to the end of the bus, losing
everything in between, and could not be stopped. A pruned position now resumes at the oldest
retained event and says what was lost, other errors wait and retry from the same place, and
after a partial batch only the unsent events are sent again (DIVERGENCE 5.514).

### Reading a job is now held to the policy that governed running it

`GET /v1/jobs/{jid}` checked only that the caller held an operator certificate, so an
operator who could not run anything on a host could still read what that host's jobs
returned. It now authorizes the job's own target and function, or the runner function for a
runner call, and refuses with the policy's reason (DIVERGENCE 5.513).

### The API's request metrics no longer grow a series per unknown path

The API labelled a request for a path it does not serve with that path, and that answer
needs no token, so a few hundred different paths filled the families and every route first
seen afterwards was counted as `__overflow__`. Unknown paths now share one `(unmatched)`
label; real routes are unchanged (DIVERGENCE 5.510).

### The `event.send` runner counts, forwards and spells its events like any other

`event.send` appended to the bus directly, so its events were missing from
`halite_events_published_total`, never reached a relay's upstream, and had no `salt/...`
spelling under `event_tag_compat`. It now publishes the way the hub's own events are
published (DIVERGENCE 5.512).

### The key runners publish `halite/key/<node>/<action>`, and `key.revoke` disconnects at once

`key.accept`, `key.reject`, `key.revoke` and `key.delete` published nothing, and a node
revoked through `key.revoke` stayed connected until the reconcile loop's next pass. They now
publish the event, naming the principal, and `key.revoke` ends the node's stream. Key
commands run at a terminal still publish nothing (DIVERGENCE 5.511).

### `--subset` no longer queues for, or is refused over, nodes it left out

`--subset N --offline queue` spooled the job for every matched node, not just the N chosen,
so the others ran it when they next connected. `--subset N --offline require` was refused
because of a matched node outside the subset. The subset is now chosen first, and the
offline policy applies to the nodes the job goes to (DIVERGENCE 5.509).

### The hub's request metrics no longer grow a series per unknown path

The `route` label of `halite_hub_requests_total` was the request's path for anything the
hub does not serve, and that answer is reachable without a certificate, so a few hundred
different paths filled the family and every route first seen afterwards was counted as
`__overflow__`. Unknown paths now share one `(unmatched)` label; the labels of real routes
are unchanged (DIVERGENCE 5.508).

### A hub that accepts no relays refuses a relay's fleet update too

`accept_relays` was honoured when a relay connected but not by `POST /v1/relay`, so a
node the policy allowed to relay could register subordinates on a hub that had said it
takes no relays. The update is now refused with 403 the way the connection is
(DIVERGENCE 5.507).

### A relay that reconnects keeps its subordinates

When a relay reconnected while the hub still held its old stream open, the old
stream's exit forgot every node behind that relay, so none could be targeted until the
relay next reported a change. The same exit published a `node/<id>/stop` event for a
node that was connected, and the "left" presence event counted the node that was
leaving. A replaced stream now ends without doing either (DIVERGENCE 5.506).

### `state.orch_resume` no longer shows a run the caller may not see

A caller scoped to a few nodes is told another principal's orchestration run does not
exist by `state.orch_show` and `state.orch_list`, but `state.orch_resume` of the same
run returned its timeline, with each carried-forward step's comment. It now gives the
same refusal. `state.orch_list` also lists a scoped caller's own runs up to its
`limit` (looked for among the 5,000 most recent) instead of cutting everyone's runs
first (DIVERGENCE 5.504).

### `jobs.list_jobs` lists a scoped caller's own jobs up to the limit

The limit applied to the whole estate's recent jobs before the caller's scope did,
so an operator limited to a few nodes could be shown none of its own jobs on a busy
hub. A scoped caller is now looked for among the 5,000 most recent jobs and given up
to `limit` of the ones it may see; a job older than that is not found (DIVERGENCE 5.503).

### `tolerate_failures` globs mean what they mean in Salt

An orchestration step's `tolerate_failures` (and `fail_minions`) matched node
names with `path.Match`, so `['web[!1]*']` forgave `web1` alone instead of every
web node but `web1`. They are now Salt's globs (DIVERGENCE 5.502). A step that
relied on `[!x]` or `[^x]` here changes meaning.

### A glob target now means what it means in Salt

`halite-hub run 'web[!1]*'` reached `web1` and skipped `web2`: the target glob used
Go's `path.Match`, where `[!1]` is the set `!` and `1` and negation is `[^1]`, the
reverse of Salt's fnmatch. It is now fnmatch, so `[!seq]` negates and `^` does not,
and `*` crosses `/` in a grain value (`-G 'shell:*sh'` against `/bin/sh`). The
policy's `target:` and a bootstrap token's node scope share the matcher and move
with it. **Check any target or policy written with `[^...]` or `[!...]`**: neither
was found in the production config (DIVERGENCE 5.501). Other globs still on `path.Match`
are listed there.

### A queued job is no longer lost on a busy hub

A job queued for an offline node (`--offline queue`) was only looked for among the
200 most recent jobs when the node came back, so on a hub running more than 200
jobs in the queue's hour the node was given nothing, and nothing reported it. Each
node's queued jobs are now found directly and delivered oldest first (DIVERGENCE
5.500). The first node to connect after a hub start reads the whole job cache once.

### A reactor restart no longer loses the events it had accepted but not finished

The reactor recorded its position as soon as it had handed a batch to its
workers, so an event that was debouncing, queued or mid-reaction when the hub
stopped was skipped by the next start, with nothing to say it had been. It now
records the position before its oldest unfinished event. **Restart is at least
once:** the events that finished after that one are repeated, so a
non-idempotent reaction can run twice across a restart (DIVERGENCE 5.495). A
reaction cut short by shutdown is covered by reading and not by a test.

### Two reactor entries with the same tag now each react

Reactor entries that used the same tag glob shared their rate limit, dedupe
window and debounce timer, so with `dedupe_window` or `debounce` on both, the
second entry's reaction was dropped as a duplicate of the first's, silently. Each
entry now has its own (DIVERGENCE 5.497). An exact duplicate entry reacts twice,
as it is written.

### `reactor.test` no longer says a caller reaction is denied when it is not

For a `caller.` reaction (which runs on the node that fired the event),
`reactor.test` asked the policy about a placeholder instead of the node, so a
role scoped to `web*.example` was reported as denying a reaction the reactor then
dispatched. It now asks about the node it is given, and says it cannot know when
it is given none (DIVERGENCE 5.498).

### The reactor no longer slows down as it counts causality chains

Each event made the reactor walk every causality chain it still held, and an
event with no chain starts one, so under a steady load the cost per event grew
with the load (74 us at 10,000 chains held, 813 us at 80,000, measured on the
counting alone) and a busy reactor fell behind the 5,000 events a second SPEC
asks for within seconds. The chains are now forgotten in a sweep every ten
seconds instead (DIVERGENCE 5.494). The throughput target was not run end to
end, and the map's memory under that load was not measured.

### A policy can require a keyword, so a credential can be held to `--test`

A rule's `args` take `require_kwargs: {test: true}`: the call must carry each
named keyword with exactly that value (a bool, a string or a number, compared
by type) or it is refused. With it, a `reporter` role that may run `state.apply`
may run it only as a dry run; before, nothing in the grammar could say so and
the same role could apply for real (DIVERGENCE 5.487, issue 526). The dry-run
flag counts as the keyword `test`, because that is what the node receives, and
`halite-hub policy test` takes `--test`.

**One behaviour changes for existing policies.** `deny_kwargs` now sees `test`:
the policy used to be asked about a job's keywords without its dry-run flag, so
a pattern such as `['*']` let `--test` through. It now refuses it (DIVERGENCE
5.493). Run on one hub and node; the API and the scheduler were covered by
tests, not run live.

### A rewritten file keeps its ACL and extended attributes

A file rewritten by a state (hosts, sysctl, fstab, modprobe, iptables and
nftables rules, PAM files, the keystore) was replaced by a new file, which
lost the old one's POSIX ACL and extended attributes: a `user:backup:r--` entry
added with `setfacl` was gone after the first state that touched the file. The
SELinux context was kept for the config files only (DIVERGENCE 5.484). Every
file replaced this way now keeps all of them, and the mode a state asks for
still wins: an ACL entry is narrowed by a stricter mode, never widened past it
(DIVERGENCE 5.492). Linux only; the SELinux path was not re-run on an enforcing
host with this change, and FreeBSD and macOS ACLs are not kept.

### `mac_keychain.friendly_name` no longer puts the passphrase on the command line

`friendly_name` ran `openssl pkcs12 -passin pass:<passphrase>`, so the PKCS#12
file's passphrase was visible to every account on the Mac in `ps` while openssl
ran. It now sends the passphrase on standard input. A passphrase containing a
line break is refused by name, because openssl reads it as one line; `pass:`
could carry one. `mac_keychain.install` still passes the passphrase as an
argument: `security import -P` is the only form macOS's tool offers (its own
help says "Use of the -P option is insecure").

### The local signer extension refuses a key file others can read

`halite-ext-signer-local` (the reference `signer` bridge, version 1.0.2) read
its key from `HALITE_EXT_SIGNER_KEY_FILE` whatever the file's mode. It now
refuses to start when any other account can read the file, naming the file and
saying what to run, as the node does for its own signing secrets. A key that
was `0644` stops the signer starting until it is `chmod 600`. On Windows the
check reads the file's access list: a key that inherits `BUILTIN\Users` is
refused, and the message prints the `icacls` command that fixes it.

### Config files keep their SELinux context when halite rewrites them

On an SELinux host, the modules that rewrite a system file (hosts, hostname,
sysctl, fstab, locale.gen, modprobe, the package-repository files) gave the
new file the context the directory's policy gives a new file, so `/etc/hosts`
went from `net_conf_t` to `etc_t` until something ran `restorecon`. The new
file now carries the old one's context. Other extended attributes and ACLs are
still not carried over.

### `make install-man` makes a `MANDIR` that does not exist yet

`make install-man MANDIR=/tmp/stage/man8` printed "cannot write" and exited 0
with nothing installed when `/tmp/stage` was not there, so staging an install
looked like it had worked. It makes the directory now. An existing directory
you cannot write still warns, as before (DIVERGENCE 5.481).

### `--help` says `--root` does not move `state_dir`

`--root` moves the configuration root and what is written in terms of it;
`state_dir`, and so the extension cache, stays under `/var`. The manual
said so and `--help` did not, so a test run with `--root <tmpdir>` read the
real `/var/lib/halite/ext` and looked like a bug (issue 312, DIVERGENCE
5.143). Set `state_dir` to isolate a run.

### Requisite forms now behave as Salt's captured runs do

A fired `watch` on a `test` state reports "Watch statement fired." and the
states that changed, as Salt's `test.mod_watch` does. `use` no longer
orders the state that uses another. A state naming itself in more
requisite forms is refused as a cycle. **Breaking:** the `_any_in` forms
(`require_any_in`, `watch_any_in`, `onchanges_any_in`, `onfail_any_in`,
`onfail_all_in`) and `listen`/`listen_in` naming an `sls:` are refused,
where Salt passes the first to the function as an argument and fails the
run on the second (DIVERGENCE 5.478).

### A format width or precision too large to allocate is refused

`'{:.9223372036854775807f}'.format(x)` and `'%99999999999999999999s'|format(x)`
asked for a string of that length; the first took a process to the memory
limit. A width or precision past 64 MiB, or past what an int holds, is now
an error. `'{:.99999999999999999999}'.format('x')`, which Python answers
with `x`, is refused too (DIVERGENCE 5.477).

### A requisite may name `sls:` with a glob, and `_in` forms may name an sls

`require: [sls: 'web.*']` depends on every state of every matching SLS,
and `require_in: [sls: web]` adds the requisite to every state of that
SLS, as Salt does; both were refused. An `_in` requisite naming a glob or
a missing SLS is still refused, where Salt silently attaches nothing
(DIVERGENCE 5.475, 5.476).

### An OIDC signing key the provider withdraws stops being trusted

The provider's key set is fetched again once its cache window passes, so
a key the provider has withdrawn is refused from then on; it was trusted
until the hub or API restarted. Logins that arrive while the set is being
fetched now wait for it instead of being refused (DIVERGENCE 5.474).

### Policy function and SLS patterns read `[!x]` as "not x"

Patterns in `functions`, `runners`, keyword lists, `deny_sls`,
`allow_sls` and `allow_mods` are now Salt's fnmatch globs, as principals
already were. Go's matcher read `[!w]` as the set of `!` and `w`, so
`deny_sls: ['[!w]*']` denied `web` and allowed everything else
(DIVERGENCE 5.472).

### System configuration files keep their mode when a module rewrites them

hosts, hostname, sysctl, fstab, locale.gen, modprobe, environment and
package-repository files were rewritten 0644 whatever mode they had, so a
file an estate had made 0600 became world-readable. They keep their mode
now, as Salt's in-place writes do; the SELinux label is still not kept
(DIVERGENCE 5.471).

### A node refuses a file the hub sent without a digest

The node cached a file the hub sent without a digest, unchecked, and the
hub sent every file so under `hash_type: sha3-256`, which the reference
offered and nothing implemented. `sha3-256` now works; a `hash_type` the
file server does not offer stops the hub at start; the hub does not send
a file it cannot hash; and the node refuses a body with no digest
(DIVERGENCE 5.469).

### `__replace__`, `__overwrite__` and `__aggregate__` are ordinary pillar keys

halite read them as merge directives, which SPEC 12.3 said were Salt's;
Salt has no such directives and keeps them in the pillar as data. A
mapping that set `__replace__: True` lost what an earlier pillar file had
put beside it. They are now plain keys, merged as Salt merges them
(DIVERGENCE 5.468). **Breaking** for a tree that used them.

### A requisite may name its target with a glob

`require: [pkg: 'nginx*']` and the bare `require: ['nginx*']` now depend on
every matching state, as Salt resolves them, where halite refused them as
undeclared. A glob that matches nothing is still an error (DIVERGENCE 5.467).

### `make dist` stops on files in `dist/` it did not make

A leftover binary or any other file in `dist/` was summed into the release
manifest; `make dist` now names such files and stops (DIVERGENCE 5.466).

### A `*` in a policy binding's principal matches across `/`

Principal globs in `bindings` now match as Salt's fnmatch does: `hook:*`
covers a webhook whose path has a `/` in it, which it silently did not.
`hook:github/*` now also covers paths nested below it (DIVERGENCE 5.465).

### A foreign-architecture Debian package is listed as `name:arch` (breaking on multi-arch hosts)

On a Debian or Ubuntu host with a foreign architecture, `pkg.list_pkgs` now
lists a package of that architecture as `name:arch`, as Salt does, so
`pkg.installed: hello` no longer counts `hello:i386` as installed, and
`hello:i386` is found. Single-architecture hosts are unchanged
(DIVERGENCE 5.464).

### Log fields that print a secret are scrubbed

A log field whose printed form carries a registered secret is now written
scrubbed, and a URL field has its password redacted; other fields are written
as before (DIVERGENCE 5.462).

### A state that is its own requisite fails to compile (breaking)

A requisite that names its own state, directly, through `require_in`, or by an
`sls:` that includes it, is now a requisite cycle (`a -> require -> a`) and the
run does not compile. It used to be ignored, so the state ran as if the
requisite were absent, and a self-`onchanges` skipped the state every run.
Salt 3006 and 3008 refuse all of these too (DIVERGENCE 5.461).

### `permutations`, `combinations` and list repetition count against the render's limit

The items these build are now counted across the whole render, as `range()`'s
are, instead of only per call: several lists each under ten million items, and
over it together, now fail the render (DIVERGENCE 5.460).

### The release archives keep the rc.d scripts executable

The rc.d scripts were packaged at 0644 (v0.1.1's archives have them so); they
now carry the executable bit git records for them (DIVERGENCE 5.459).

### `cron.present` adopts the jobs Salt wrote

A crontab Salt manages is now read as managed: Salt's marker and
`SALT_CRON_IDENTIFIER` comments are understood, so the same jobs declared in a
tree change nothing instead of being added a second time. The first change
rewrites them in halite's own markers (DIVERGENCE 5.458).

### The release packager skips untracked files; the cron module no longer claims to adopt Salt's crontabs

`disttar` packages only the files git tracks under `contrib/examples`, `man`,
`rc.d` and `systemd`, and names what it skips (DIVERGENCE 5.457). Comments in
the cron module said a crontab Salt manages is recognised; it is not, and they
now say so (5.455). Dead code staticcheck found was removed (5.456).

### Archives extract in a stream; netplan follows a link; a dotted jail name is explained

Archive entries are written to disk as they are read instead of being held
whole in memory (DIVERGENCE 5.454). `netplan.managed` edits through a symbolic
link at its path (5.453). Starting a jail whose name contains a dot now says
that a dot separates a jail from its parent, as FreeBSD's jail(8) defines it
(5.452).

### `cmd.run` has an output limit; LDAP role mapping is case-exact (breaking)

`cmd.run`, `cmd.run_all`, `cmd.shell` and `cmd.script` now stop a command that
writes more than 64 MiB to stdout or stderr and fail the call, instead of
buffering it in the node. `max_output` (bytes) raises the limit and `0`
removes it (DIVERGENCE 5.450). **Breaking:** the LDAP role map is matched
against the directory's group names exactly, as Salt matches eauth groups; a
map written `PLATFORM` no longer grants a role for a group the directory calls
`platform` (5.449); nothing logs that, so check the map after upgrading.

### `dnf_module` says so on dnf5; the authselect live tests accept `local`

On a node whose `dnf` is dnf5 (Fedora 41 and later) `dnf_module` now refuses,
naming dnf5, instead of listing no streams (DIVERGENCE 5.447). The authselect
parameter help and the two live tests no longer assume the local-users profile
is called `minimal`, which Fedora 42 calls `local` (5.448).

### TLS certificates are re-read at most every 5 seconds; `range()` is bounded per render; config modules edit through a symlink

`certreload` no longer reads the certificate and key on every handshake
(DIVERGENCE 5.444). Lists built by `range()` are counted across a whole
render, so thirty 9M-item ranges no longer allocate 6 GB (5.445). The hosts,
hostname, sysctl, locale, fstab, modprobe, environment and repository modules
write through a symbolic link at their path instead of replacing it (5.446).
A template that builds more than 10M items with `range()` in all now fails.

### A webhook sender no longer receives the hub's error text; deep merges keep both sides; `snap.installed` accepts short channels

The hook endpoint's 502 now says the hub declined the delivery and logs the
detail (DIVERGENCE 5.441). `Merge` no longer drops one side past 100 levels
of nesting (5.442). `snap.installed` with `channel: stable` no longer
refreshes a snap already on `latest/stable` on every run (5.443).

### `pkg.installed` fails when the package is still not there afterwards

A package manager that exits 0 and installs nothing (a held, excluded or
filtered package) left the state reporting "installed" and Changed, and the
next run did it again. The state now re-reads the package list and fails,
naming the package, if it is absent. If the list cannot be re-read the
state stays Changed and says so. DIVERGENCE 5.440.


### `halite-node enroll --token-file`: a bootstrap token out of the process table

`--token SECRET` is listed by `ps` to every account on the node while
`enroll` runs, which with `--wait` can be hours. `--token-file PATH` reads
it from a file instead, and the FreeBSD rc script has
`halite_node_token_file`. `--token` still works and now says on stderr that
it is visible. A token beginning with `-` is no trouble in a file.
DIVERGENCE 5.439.


### An archive is limited in how many entries and bytes it may hold

`archive.extracted` refused one file past 1 GiB but counted nothing
across files, so a gzip of 300,000 empty files was accepted. An archive
may now hold 250,000 entries and 8 GiB in all, tar or zip, and is refused
at the entry that crosses either. A tree that extracts something larger
will be refused. DIVERGENCE 5.438.

### A grain provider's output limit now stops the provider

The 1 MiB limit on a bridged grain provider was checked after the node had
read everything the provider wrote: a provider that wrote without end was
held in memory until its timeout (320 MiB for a 64 MiB flood, measured).
It is now stopped when it passes the limit. `cmd.run` and every other
command are unchanged. DIVERGENCE 5.437.


### `ps.pkill` and `ps.kill_pid` refuse to signal init or the node itself

A pattern a little too wide, `.*` or the name of the node's own agent,
signalled PID 1 and the process running the call. They are now refused,
whole, naming which; `force: True` signals them anyway. Signal 0 is
unaffected, and sshd is not guarded. DIVERGENCE 5.436.


### The API no longer sends a failing hub's error text to its callers

When the hub failed or could not be reached, an API call answered 502
with the hub's own words: a path on the hub's disk, or its address and
port. It now says what was being attempted and that the API's log has the
detail. A hub's refusal (403) is unchanged. DIVERGENCE 5.435.

### `keys operator create --admin` writes a policy the hub can read

Run as root, as the handbook says, it wrote `policy.yaml` owned by root
with mode 0600. A hub running as its own account then failed to start
with "permission denied". The policy now takes the owner of the
directory it is written into, as accepted key records already do.
DIVERGENCE 5.434.


### The OIDC login log no longer holds the state or unbounded text

`halite-api` logged an OIDC login's `state` when the login started.
Anyone who could read the log could use it to cancel the login. The log
line now carries `login`, a short digest of the state, in place of
`state`, so a log query on `state` stops matching it. A provider
refusal's `error` and `error_description` come from an unauthenticated
request, and they are now cut to 256 bytes in the log. DIVERGENCE 5.433.


### A followed event stream no longer misses an event for 25 seconds

An event appended at the wrong instant could reach `halite-hub event
listen`, or an API event stream, only at the next 25-second heartbeat.
An idle stream also left the hub holding one more waiting channel at
every heartbeat. Both came from the stream asking to be woken after it
had read, not before. DIVERGENCE 5.432.


### `lvm.lvresize` no longer refuses the size it made last run

LVM rounds a size up to a whole extent, so `lvm.lvresize` with `34M` on
4 MiB extents made a 36 MiB volume, and the same call on the next run
was refused as a shrink; `lvm.lv_present` warned that the volume was
larger than declared. A size is now compared as LVM rounds it.
DIVERGENCE 5.430.

### The node's systemd units no longer hide the kernel's modules

`halite-node.service` and `halite-highstate.service` set
`ProtectKernelModules=yes`, which makes `/usr/lib/modules` inaccessible
to the node. Under it `kmod.check_available` answered False for modules
that exist, without an error; systemd documents the setting as
refusing module loads too, which was not tried. Both now set
`ProtectKernelModules=no`. A unit already installed from an earlier
archive keeps the old line until it is replaced: copy the new one and
run `systemctl daemon-reload`. DIVERGENCE 5.427.

### Verify a release's provenance against the release workflow and its tag

The release notes, README, handbook chapters 30 and 36 and
`docs/releasing.md` told you to check provenance with
`gh attestation verify <file> --repo edlitmus/halite`. That accepts an
attestation made by any workflow, from any branch, in the repository,
and `release.yml` can be dispatched from any branch and attests what it
builds. They now say:

    gh attestation verify halite-$v-$p.tar.gz --repo edlitmus/halite \
        --signer-workflow edlitmus/halite/.github/workflows/release.yml \
        --source-ref refs/tags/v$v

Releases already published verify with the new flags. DIVERGENCE 5.425.

### Built with Go 1.27.3, for GO-2026-6809 in `crypto/x509`

`govulncheck` v1.9.0 reports GO-2026-6809, fixed in `crypto/x509` in Go
1.27.3, as reachable from halite: the LDAP client's StartTLS handshake
verifies the directory's certificate through it
(`internal/ldap/conn.go`). The pin is now `toolchain go1.27.3`, and CI,
the fleet images and the lab move with it. DIVERGENCE 5.424.

### An LDAP username holding `>=`, `<=` or `~=` can log in

The user filter read a comparison inside the username as the filter's
operator. `(uid=a>=b)` became a search on an attribute called `uid=a`,
so no such operator could log in. The operator is now the first `=`
in the filter item. DIVERGENCE 5.420.

### `swap.on` and `swap.off` recognise a device named through a link

The kernel lists a swap device by its real path. A tree that named it
through a symbolic link, such as `/dev/mapper/…` or a link of its own,
had `swap.on` run `swapon` again on every run after the first and fail
"Device already in use", and `swap.off` report "already off" with the
device still on. Both now compare the resolved paths too. Measured on
FreeBSD. DIVERGENCE 5.418.

### `dpkg.set_selections` reports a hold on a library package

dpkg prints a Multi-Arch: same package such as `libc6` with its
architecture, `libc6:amd64`, even on a host with only one. Holding it as
`libc6` placed the hold and reported no change, and `--test` predicted a
change for a hold already in place. The plain name now finds the
qualified one. DIVERGENCE 5.417.

### The ufw firewall reports a change when only the IPv6 rule was added

When a rule's IPv4 half was already present and its IPv6 half was not,
ufw added the IPv6 rule and `firewall.allowed`, `firewall.denied` and
`firewall.allow` reported that nothing
changed, under `--test` too. Any line from ufw saying a rule was added,
inserted, updated or deleted now counts as a change. DIVERGENCE 5.416.

### A shutdown message beginning with `-` is refused

On Linux, `shutdown` reads options wherever they stand, so a broadcast
message given to `reboot.schedule`, `reboot.scheduled`, `system.reboot`
or `system.shutdown` that began with `-` was read as options: `-h`
turned a reboot into a halt. Such a message is now refused with an
error saying why. FreeBSD was not affected. DIVERGENCE 5.415.

### Bridge skeletons quote the names they are built from

`halite-hub migrate --bridge-skeleton` copied a Python module's
`__virtualname__`, function names and file path into the generated Go
unescaped, so a module could choose code that the skeleton would
compile and run. Names are now quoted string arguments and comments are
kept to one line. A generated stub's error text is unchanged.
DIVERGENCE 5.413.

### `halite-ext-signer-local` signs only a SHA-256 digest

The reference local signer signed a digest of any length, while the KMS
signer refuses anything but 32 bytes. It now refuses the same requests
the KMS signer does. The hub only ever sends 32 bytes, so a working
setup sees no difference, but **the extension is now 1.0.1**: re-sign
its bundle and move its pin. DIVERGENCE 5.412.

### `aws_secrets_manager` refuses two pillar keys where one nests in the other

A secret named `db` beside one named `db.password` used to compile
with whichever came last replacing the other, and the node's own
`node_grain` list comes last, so a node could replace a secret the hub
configured. That pillar now fails, naming both keys, as two equal keys
already did. **The extension is now 1.1.1**: re-sign the bundle with
`--ext-version 1.1.1` and move its pin. DIVERGENCE 5.409.

### Two overlapping secrets no longer leave part of one in a log

When two secret values overlapped in a message, such as a password that
is the start of a longer token, redaction replaced one and printed the
remainder of the other. Every byte any secret covers is now replaced.
DIVERGENCE 5.407.

### OIDC refuses plaintext endpoints and redirects to them

`halite-api` already required the OIDC issuer to be https, but it
accepted a discovery document naming `http://` key set, token or
authorization endpoints. It also followed an https URL that redirected
to http. In a test, that sent the client secret to the plaintext
address. Every one of those URLs must now be https, and a redirect away
from https is refused. **A provider configured that way now fails to
log anybody in.** While the provider is down, a failed discovery is
also retried no more than once every ten seconds, not on every login
attempt. DIVERGENCE 5.419.

### `file.touch` updates the times of a file that exists

The execution function `file.touch` said it would create a file or
update its times, and on a file that existed it returned success and
changed nothing. It now sets the access and modification times to now,
as touch(1) and Salt's `file.touch` do, and `--test` says it would. The
`file.touch` state is unchanged: it ensures the file exists, so it does
not report a change on every run. DIVERGENCE 5.405.

### `git.latest` refuses an argument git would read as an option

A `remote` beginning with `-`, such as `--upload-pack=<command>`, was
given to `git fetch` as an option, and on a checkout that already
existed git ran the command. `git.latest` now refuses a `name`,
`remote`, `rev` or `branch` that begins with `-`, and the clone puts
`--` before the URL. DIVERGENCE 5.414.

### An S3 state tree whose keys hold `$ : @ + = &` now updates

The S3 file server signed an object's path as Go escapes it, which
leaves those characters literal, while S3 checks the signature against
the path with them percent-encoded. A bucket holding a key such as
`top+base.sls` failed its whole update with SignatureDoesNotMatch. The
path is now encoded the way S3 does; the signature agrees with AWS's
own published example. Not yet run against S3 itself. DIVERGENCE 5.401.

### `halite-hub ssh` makes its cache directory private from the start

On a target whose login umask is 002, which Ubuntu gives an ordinary
account, `halite-hub ssh` made `thin_dir` group-writable for a moment
before tightening it. A second run against the same machine at that
moment was refused. A directory `mkdir -p` made above `thin_dir` was
never tightened, so a `thin_dir` under a directory that did not exist
yet, such as `~/.cache/halite-thin`, was refused on every run. Both are
now made private when they are created. DIVERGENCE 5.402.

### A websocket event stream no longer risks a corrupt frame

`GET /v1/ws/events` could send two frames mixed together when an event,
the heartbeat ping and a pong were written at the same moment. A client
then lost the stream from that frame on. Each frame now goes out whole.
DIVERGENCE 5.406.

### The hub no longer sends its own enrollment errors to the node

When the hub failed on its own side during enrollment, for example on a
record in its key store it could not read, it sent the error, with the
record's path, to the node as a 400. That node had not been
authenticated. A 400 also tells a node it has been refused for good, so
`halite-node enroll --force` discarded the new key it was enrolling. Such
a failure is now a 500 saying `the hub could not complete this
enrollment request; its log says why`, and `enroll --force` keeps the
new key for the next attempt. A request the hub could not read, such as
a broken CSR, is still a 400 with the reason. DIVERGENCE 5.400.

### The security model says what reaches the hub without a certificate

SPEC 25.1 and the handbook's hardening chapter said nothing on the
hub's port parsed a request before authentication, and that the health
check was the only thing reachable without a certificate. Enrollment is
reachable too, by design, and it reads the caller's request and parses
the certificate signing request in it before anybody is authenticated.
The SPEC and handbook chapters 12 and 28 now say so, and a test fails if a
third route is mounted without a certificate check. Nothing the hub does
changed. DIVERGENCE 5.399.

### The hub limits enrollment requests from one address

Anybody who can reach the hub's port can ask to enrol, and one address
could make the 1,024 pending requests the hub allows in about thirty
seconds, after which manual mode refused every new node until an
operator cleared them. The hub now holds each address (each /64 for
IPv6) to 32 requests at once, then one every ten seconds
(`enroll_source_burst`, `enroll_source_rate`), and answers 429 over it.
Only requests that create a pending request, are refused or are
malformed count: certificates being issued and nodes waiting under
`--wait` do not. `halite-node enroll --wait` now waits and retries when
the hub limits it, and without `--wait` it exits 2 with a message.
**Breaking** for a manual-mode rollout of more than 32 machines behind
one address, which now takes ten seconds for each one after the 32nd
unless the limit is raised, and for an older node, whose `--wait` stops
at the first 429. DIVERGENCE 5.398.

### iptables commands wait for the xtables lock, up to 30 s

The `iptables` module ran its commands without `-w`. iptables 1.8.7 on
the legacy backend, Ubuntu 22.04's, then fails at once with exit 4 when
another program holds the xtables lock, so a state could fail because
fail2ban or Docker was changing the firewall at the same moment. Every
command that takes the lock now passes `-w 30`, so it waits, and gives
up after 30 s with iptables' own message rather than waiting for ever.
DIVERGENCE 5.397.

### `halite-hub ssh` refuses a host, user or jump host that is not a name

The `cache` roster takes a target's host from the grains its node
reports. With an ssh older than 9.6 on the hub, a node reporting
`fqdn: -oProxyCommand=<cmd>`, or `localhost$(<cmd>)` where the ssh
config has a `ProxyCommand` using `%h`, ran the command on the hub when
an operator ran `halite-hub ssh --roster cache`. ssh and scp now get
`--` before the destination. A host, user or `proxy_jump` that begins
with `-` or contains anything but letters, digits and `._-` (plus `:` in
a host, `@` in a user, `@:/` in a jump host) is refused for that target,
with the reason, and the other targets still run. **Breaking** for a
roster that used `%` or `@` in a host. DIVERGENCE 5.396.

### An API request with an unknown token no longer reads every token

The API looked a bearer token up by reading and parsing every token it
had issued, on every request. A request carrying a made-up token, which
anybody who can reach the API can send, cost time in proportion to the
token store: 257 ms at 5,000 tokens on a FreeBSD host. Tokens are now
found through an index (`tokens/by-digest/` under the API's state
directory), in about 9 µs at any size. The first start after upgrading
indexes the tokens already issued, which takes a few seconds for a
large store, and logs how many. DIVERGENCE 5.395.

### `keys export-crl` lists everything the hub refuses

The CRL listed revoked nodes only, so a renewed node's old certificate
and a deleted node's certificate passed `openssl verify -crl_check`
while the hub refused them. It now lists both, with RFC 5280 reason
codes (`superseded`, `cessationOfOperation`). Its CRL number was a
count, which fell when a revoked node was deleted, so a reader could
keep an older list. It is now kept in the key store (`keys/crl-number`)
and only rises. The first list after upgrading jumps to the current Unix
time, so that it is above every number issued before. `--out` prints the
number. DIVERGENCE 5.394.

### A deleted node's certificate stays refused

`keys delete` revoked a node and then removed the record that said so.
The revocation lived only in the deleting command's memory, so the
running hub never refused the deleted node's certificate, and after a
restart neither did any hub, until the certificate expired. Deleting a
node that had been revoked undid the revocation at the next restart.
A delete now keeps every certificate the record named, under
`keys/deleted/` in the key store, until each expires; the hub loads them
at start and every two seconds after, and `keys delete` prints what it
kept. A node can still enrol again under the same name. DIVERGENCE 5.393.

### A renewed node's old certificate stays refused after a hub restart

When a node renews, the certificate it replaces is refused. That
refusal used to live only in the serving hub's memory, so a hub restart
forgot it and the old certificate worked again until it expired, up to
45 days at the default lifetime. A renewal made from the command line
never reached the running hub at all. Each node's record in the key
store now keeps the serials its renewals replaced, until each would
have expired, and the hub loads them at start and every two seconds
after. `revocations_loaded` in the hub's start-up line counts them.
`keys export-crl` does not list them yet. DIVERGENCE 5.392.

### A runner reaches only the nodes its rule's target covers

**Breaking.** A runner rule may now name a `target`, and a runner that
reads or changes what the hub holds about a node -- `pillar.show_pillar`,
`key.*`, `cache.grains`, `mine.get`, `jobs.*`, `manage.*` -- is refused
for a node outside it and lists only the nodes inside it. **A runner
rule with no target reaches no node.** Runners that act on every node at
once (`cache.clear_all`, `jobs.prune`) need `target: '*'`. Through the
API, a runner is held to the operator's scope as well as the API's
(issue 321, M-56). DIVERGENCE 5.391.

Before upgrading, give each role that uses such runners a target. An
administrator role becomes:

```yaml
  administrator:
    - target: '*'
      functions: ['*']
    - target: '*'
      runners: ['*']
```

`halite-hub policy test --runner=true <principal> hub <runner>` says
which nodes a runner reaches.

### A TOTP code logs in once

A local account's TOTP code could be used again for as long as it was
valid, up to ninety seconds. A code is now accepted once, and an earlier
one is refused after a later one has been used, as RFC 6238 requires
(issue 321, section 5). DIVERGENCE 5.388.

### The policy file refuses a list item that is not a string

An item that was not a string in a policy list, `deny_kwargs: [pillar,
5]` or `roles: [ops, 7]`, was dropped, so the rule was weaker than
written. **Such a policy now fails to load**, saying where (issue 321,
section 5). DIVERGENCE 5.387.

### `file.recurse` writes nothing outside its destination

A file-server listing holding `..` placed files outside `file.recurse`'s
destination, and a prefix such as `web` also matched `webby/`. A listing
that leaves its directory is now refused, and the prefix is matched as a
directory (issue 321, section 5). DIVERGENCE 5.386.

### A PKCS#12 bundle is private while it is written

`openssl_cert.pkcs12_create` let openssl write the bundle at its own path
under the process umask, and only then made it 0600, so the bundle, and
the private key in it, was readable by other accounts while it was
written. It is now written privately beside it and moved into place
(issue 321, section 5). DIVERGENCE 5.385.

### `file.rename` with `force` keeps the destination until the move works

With `force: true`, `file.rename` deleted the destination first. Renaming
a file onto itself, or onto the same file by another path, deleted it,
and a move that failed had already lost the old destination. The
destination is now kept until the move has worked, and put back if it
did not (issue 321, section 5). DIVERGENCE 5.377.

### The `ps` user filter matches long user names on Linux

`ps.pgrep`, `ps.pkill` and `ps.psaux` with a `user` longer than eight
characters matched nothing, because procps truncated the name
(`systemd+`). The whole name is now read (issue 321, section 5).
DIVERGENCE 5.376.

### `sysrc` states fail on an rc.conf they cannot read

An `rc.conf` with a syntax error made every `sysrc -n` read fail, and
halite took each failure for an unset variable: `sysrc.get` said a set
variable was unset and `sysrc.absent` said it was already absent. Only
sysrc's own "unknown variable" now means unset; anything else is an error
that says what sysrc said (issue 321, section 5). DIVERGENCE 5.375.

### `yaml_squote` keeps a multi-line value's line breaks

A multi-line string through `yaml_squote` -- a PEM key, a certificate, a
script -- came back on one line, each line break turned into a space,
when the YAML was read. It is now written as PyYAML writes it, and reads
back as it was (issue 321, section 5). DIVERGENCE 5.374.

### `ssh_auth` and `ssh_known_hosts` refuse a value that adds a line

A newline in an `ssh_auth.present` comment, option, key type or name, or
in an `ssh_known_hosts.present` name, key or type, wrote a second key
into `authorized_keys` or a second host into `known_hosts`, and the state
reported success. Such a value is now refused (issue 321, section 5).
DIVERGENCE 5.373.

### A `check_cmd` no longer exposes the pending contents

The temporary file a `check_cmd` reads was world-readable while the
checker ran, so the contents about to be written to a private file
could be read from `/tmp`. It is now private, and given to the `runas`
account when the checker runs as one (issue 321, section 5). DIVERGENCE
5.372.

### `cmd.shell`, `cmd.exec_code` and `network.connect` refuse an unreadable `timeout`

A `timeout` that did not parse, `banana` or a template that rendered
something else, was dropped: the command ran with no deadline, and
`network.connect` with its default. It is now an error, as it already
was for `cmd.run` (issue 321, section 5). DIVERGENCE 5.371.

### The `format` filter formats as Python's `%` does

`"%s" | format(true)`, `%r` and `%(name)s` used to fail, and other
conversions rendered Go's answer rather than Python's: `%g` of 1/3 was
`0.3333333333333333`, not `0.333333`, and `%x` of a string printed its
bytes in hex. The filter is now Python's `%` operator, as in Jinja. **A
file rendered through it may change** to what Salt wrote (issue 321,
M-52). DIVERGENCE 5.370.

### `str.format` in templates applies its spec, and floats render as Python's

`"{:>8}"`, `"{:.2f}"`, `"{:,}"` and every other format spec were
ignored, so the bare value was rendered. They are now applied as Python
applies them. A float renders as Python's `str()` writes it, so `1e15` is
`1000000000000000.0` and an infinity is `inf`, not `1e+15` and `+Inf`.
**A file rendered through either changes** to what Salt wrote (issue
321, M-52). DIVERGENCE 5.369.

### `round` in templates rounds as Jinja does

`round` now rounds half to even, as Python and Jinja do, on the number's
exact value, and leaves an integer an integer: `2.5 | round` is `2.0`,
not `3.0`; `2.675 | round(2)` is `2.67`; `5 | round` is `5`, not `5.0`
(issue 321, M-52). DIVERGENCE 5.368.

### `dict()` in templates takes a list of pairs

`dict([('a', 1)])` and `dict(mapping.items())` rendered an empty mapping
without an error. They now build the mapping, as Python's `dict` does,
and what Python refuses is refused (issue 321, M-52). DIVERGENCE 5.367.

### `tojson` escapes its output as Salt's does

`tojson` now writes non-ASCII as `\uXXXX` and `<`, `>`, `&` and `'` as
`\u003c`, `\u003e`, `\u0026` and `\u0027`, as Salt's own `tojson` does.
A file rendered through it changes once, to what Salt wrote (issue 321,
M-52). DIVERGENCE 5.366.

### `~` in templates binds as it does in Jinja

`"a" ~ 1 + 2` rendered `a3`; in Jinja `~` binds tighter than `+` and `-`
and looser than `*`, so it is `("a" ~ 1) + 2`, an error. **A template that
relied on the old order now fails** where it rendered, as it does under
Salt (issue 321, M-52). DIVERGENCE 5.365.

### A systemd service that takes over 90 seconds to start is waited for

`service.running`, `service.start` and the other job verbs gave up after
90 seconds on systemd's D-Bus API and reported failure, while systemd
went on starting a unit whose `TimeoutStartSec` allowed longer. They now
wait as long as systemd does, as `systemctl start` does; a state's own
`timeout` still ends the wait (issue 321, M-48). DIVERGENCE 5.363.

### `iptables.save` and `nftables.save` stop reporting a change every run

`iptables.save` compared the file including iptables-save's timestamp
lines, and `nftables.save` compared it including rule counters, so both
rewrote the file and reported a change on every run. `iptables.save` now
ignores comment lines. `nftables.save` now writes the ruleset stateless
(`nft -s`), **so a saved file no longer carries counter values**: a
restore starts every counter at zero (issue 321, M-40). DIVERGENCE 5.362.

### An RPM package pinned without its release converges

On RedHat and SUSE, `pkg.installed` with `version: 1.8.0` never matched
the installed `1.8.0-10.el9`, so it reinstalled the package and failed
on every run. A pin without a release is now met by any release of that
version, as in Salt; the epoch must still match (issue 321, M-34).
DIVERGENCE 5.361.

### A certificate renewal that is interrupted finishes itself

If a node stopped between writing its new key and writing its renewed
certificate, it kept the new key, the old (already revoked) certificate,
and no copy of the new one, and needed to be enrolled again by hand. The
certificate is now written first, as `node.crt.new`, and the node
installs it the next time it starts (issue 321, M-26). DIVERGENCE 5.360.

### Chained comparisons and `**` in templates now mean what they do in Jinja

`{% if 0 < x < 10 %}` with x of 15 took the in-range branch, because the
comparison was read as `(0 < x) < 10`. Comparisons now chain as in
Jinja. `**` is now left associative and binds looser than unary minus, as
in Jinja, so `2 ** 3 ** 2` is 64 and `-2 ** 2` is 4, where they were 512
and -4. A template that relied on the old reading gets a different answer
(issue 321, M-52). DIVERGENCE 5.359.

### s3fs serves what the bucket holds now

The s3fs cache compared files by size only, so a change that kept the
size was never deployed. An object over 256 MB was served truncated, and
an object deleted from the bucket kept being served. The ETag is now
compared too. An oversized object is refused, deleted objects leave the
cache, and files are written atomically. Two environment names that
sanitise alike (`base?` and `base`) no longer share a directory. The
first update after upgrading fetches every object once (issue 321, M-51).
DIVERGENCE 5.357.

### gitfs no longer reads a whole branch into memory

The hub read each gitfs branch's `git archive` fully into memory before
checking its size, so a pushed branch of a few gigabytes could exhaust
the hub's memory on every update. The archive is now unpacked as it
streams, and refused as soon as it passes the 2 GiB or 200,000-file limit
(issue 321, M-53). DIVERGENCE 5.356.

### `sysrc` refuses a value that would run as code at boot

rc.conf is sourced as root at every boot, and `sysrc` writes values into
it unescaped. A value containing `"`, `$(...)` or a newline ran as root at
the next boot. `sysrc` now refuses a value holding `"`, `$`, a backquote,
a backslash or a control character, and a name that is not a shell
variable. `sysctl` and `debconf` likewise refuse a newline that would add
a line to their configuration (issue 321, M-45). DIVERGENCE 5.355.

**This breaks** a `sysrc` state whose value refers to another variable
(`${foo_flags}`) or holds a backslash: it is refused where it was
written. Such a value is shell, and is better in a file managed whole.

### modprobe, pkgrepo, nftables and fstab values are checked before they are written

These modules spliced state values into files or scripts read as root,
without checking them. A newline in a modprobe parameter could add an
`install` line, which modprobe runs as root. A module or repository name
could hold a path, and write or delete outside its directory. A newline
or `;` in an nftables rule could add `flush ruleset`. A newline in an
fstab option could add a mount. Such values are now refused (issue 321,
M-45). DIVERGENCE 5.354.

### An alias of an LVM physical volume is recognised as one

`lvm.pvcreate` and `lvm.pv_present` compared device names by spelling, so
a `/dev/disk/by-id/...` or `/dev/vg/lv` alias of an existing physical
volume was taken for a new disk. With `force`, that meant `pvcreate -ff`
over a live label. Names are now resolved to their device first (issue
321, M-42). DIVERGENCE 5.353.

### `cmd.script` and `cmd.exec_code` work with `runas`

The temporary script was written as root, 0700, and not handed to the
`runas` account, so the account could not open it and every run failed
with "Permission denied". It is now made in `/tmp`, rather than a `$TMPDIR` the
account may not be able to enter, and given to that account, and stays
private to it (issue 321, M-27). DIVERGENCE 5.352.

### `enroll --force` no longer breaks a node it does not finish enrolling

`halite-node enroll --force` replaced the node's key before the hub had
issued a certificate for it. A pending or refused answer, or an
interruption, left a key and certificate that did not match, and every
later `enroll` and `connect` failed. The new key now waits as
`node.key.pending` until a certificate arrives for it. A plain `enroll`
continues the request, and a refusal drops the key and leaves the node as
it was (issue 321, M-25). DIVERGENCE 5.351.

### `git.latest` runs as its `user`

`git.latest`'s `user` parameter was ignored, so checkouts were made and
updated as root. That left root-owned files in the account's tree, and ran
the checkout's hooks as root wherever git allowed it. git now runs as the
named account, with its home (issue 321, M-24). DIVERGENCE 5.350.

### `ssh_auth` and `ssh_known_hosts` refuse an account's linked `~/.ssh`

As root, for `user: <account>`, these states followed a `~/.ssh` the
account had replaced with a symbolic link. They wrote `authorized_keys` or
`known_hosts` into the directory it named, and chowned an existing file
there to the account, including a root-owned file. A named account's
`~/.ssh` is now read and written through its home directory, and a link
there is refused by name (issue 321, M-30). DIVERGENCE 5.349.

### `file.directory`'s recursive changes cannot be led outside the directory

With `recurse:`, the paths were found first and changed afterwards by
full path. A user who owned something in the tree could swap it, or a
parent directory, for a symbolic link in between, and the node would set
the mode, as root, on whatever the link named. The changes now go through
the directory itself, and nothing outside it can be reached (issue 321,
M-29). DIVERGENCE 5.348.

### `file.recurse` keeps excluded files on `clean`, and applies a changed mode

`clean: True` deleted files that `exclude_pat` matched; they are now kept,
as in Salt. A `file_mode`, `user` or `group` is now applied to files
whose contents already match, where before only rewritten files got it,
so changing the mode of a deployed tree did nothing. `include_pat` and
`exclude_pat` now match as Salt's fnmatch does, where `*` crosses `/`. A
rewritten file with no `file_mode` keeps its mode instead of becoming
0644 (issue 321, M-22). DIVERGENCE 5.347.

### A file state writes through a symbolic link instead of replacing it

`file.managed`, `file.replace`, `file.line`, `file.append` and the other
edit states, `file.sed` and `file.serialize` used to replace a symbolic
link with a regular file. That left the real file stale, and gave the new
file the link's own 0777 or 0755. They now write the file the link names
and keep the link, as Salt's `file.managed` does. A link to nothing is
refused (issue 321, M-19). DIVERGENCE 5.346.

### setuid, setgid and sticky work, and a new directory gets its mode

`mode: '4755'` set 0755 and reported success, and a file with setuid
was called converged at `'0755'` and kept the bit: the special digit
was dropped (issue 321, M-23). It is now set and compared. And
`file.directory` created the directory, and its `makedirs` parents, under
the process umask, so a `'0775'` came out 0750 and was corrected only on
the next run (M-31). They are created with the modes asked for. **A
special bit a state does not name is now cleared**, as Salt does: a
setgid directory managed as `'0755'` loses setgid. DIVERGENCE 5.345.

### An unquoted mode is refused everywhere, and `file.serialize` keeps a file's mode

`file.recurse`'s `file_mode` and `dir_mode`, `file.serialize`'s `mode`, and
the `mode` of the x509 states read an unquoted `0600`, which YAML makes
the integer 384, as the decimal text "384". The file then got 0644, or,
for `0640`, the nonsense `0416`. They now refuse an unquoted mode, as
every other mode parameter does, and say to quote it. `file.serialize`
with no `mode` now keeps an existing file's mode instead of forcing 0644,
which made a 0600 file world-readable (issue 321, M-21). DIVERGENCE 5.344.

### An edited file keeps its owner and group

`file.replace`, `file.line`, `file.blockreplace`, `file.append`,
`file.prepend`, `file.comment`, `file.uncomment`, `file.serialize`,
`file.sed`, and every module that rewrites a system file (`/etc/hosts`,
sysctl.conf, fstab and others) gave the rewritten file to the account
running the node: as root, a `postgres:postgres` configuration became
`root:root`, and the service lost access to it. Only `file.managed` had
been fixed. The owner and group of a replaced file are now kept by every
writer (issue 321, M-20). DIVERGENCE 5.343.

### A relay claims only the nodes `relay_subordinates` gives it

A relay could name any node id its upstream did not have connected at that
moment. The upstream would then route that node's jobs to the relay, take
the relay's returns for it, and replace its cached grains (issue 321,
M-15). The new hub setting `relay_subordinates` maps each relay's node id
to the node-id globs it may claim. **A relay with no entry now claims
nothing**, so a hub with `accept_relays` needs one per relay. No relay
can claim a node enrolled with the upstream directly. A refused name is
logged and emitted as `halite/relay/<relay>/refused`. DIVERGENCE 5.342.

### A node's event data is rate limited, and a return is held to 16 MiB

Each node may now post 64 KiB of event data a second, sustained, and
8 MiB at once (`node_event_rate`, `node_event_burst`). Past that, an event
is refused with 429 and counted as
`halite_events_dropped_total{reason="node_rate"}`. Before, one enrolled
node could fill the bus until pruning deleted every node's oldest
history. A return over 16 MiB, SPEC's stated bound, is now refused; it had
been accepted up to 64 MiB (issue 321, M-13). DIVERGENCE 5.341.

### A node can only return for a job it was sent

The hub used to file a return from any enrolled node for any job it
named. That return then appeared on the bus as `halite/job/<jid>/ret/<node>`
(and, for a state run, `halite/state/<jid>/<node>/ok`, which reactors
watch), and was counted by a synchronous API run. Such a return is now
refused with 403 and logged. A return with a chunk number other than 0 is
refused too: nothing paginates returns, and a chunk let one node write
unbounded files against a job (issue 321, M-12). DIVERGENCE 5.340.

### A job too long for a node is refused, and a long event no longer ends the event stream

A job whose wire form is longer than the 1 MiB a node reads in one message
is now refused when it is submitted. Before, it was accepted, recorded as
dispatched, and silently never arrived: each node's stream broke on it
and reconnected without it. An event longer than a stream line, such as a
node event near its 1 MiB limit, used to end `halite-hub events` and the
API's SSE and WebSocket streams, and resuming met it again. It is now
streamed as a stand-in carrying its tag, node and offset, with
`_oversized: true` and its size in `data`. The bus and reactors still see
the whole event (issue 321, M-11). DIVERGENCE 5.339.

### Enrollment is bounded, and a bogus token can no longer hold a node's name

`POST /v1/enroll`, which anybody who can reach the hub's port may call,
now takes a body of at most 64 KiB within 10 s and a CSR of at most
16 KiB. A new name is refused once 1,024 requests are pending, until an
operator accepts or rejects some. A retry from a name already pending,
and a request whose token spends, are not counted. In token mode, a
request whose token spends now replaces a pending request for that name
held by another key, and the hub logs the fingerprint it replaced. Before,
a request with a bogus token left a pending record that refused the real
node until an operator deleted it (issue 321, M-06). There is still no
per-source rate limit. DIVERGENCE 5.338.

### `mount` works on FreeBSD, and refuses a table line it cannot write

`mount.mounted`, `mount.mount` and `mount.remount` used Linux's spelling on
every platform. On FreeBSD, `defaults`, which is the default for `opts`,
is refused by `mount`, and a table line with it is skipped at boot
without an error. A remount was `-o remount`, which FreeBSD refuses. On
the BSDs and macOS, `defaults` now becomes `rw`, and a remount is `mount
-u` (issue 321, M-44). If an earlier run wrote a `defaults` line to a
FreeBSD fstab, the next run rewrites it with `rw`. DIVERGENCE 5.336.

`mount.mounted` (with `persist`, its default) and `mount.set_fstab` now
refuse an entry without `fstype`. Such a line is refused by both FreeBSD
and Linux, and was rewritten on every run (M-35). Give `fstype`, or
`persist: false` to mount without a table entry. DIVERGENCE 5.337.
### `service.enabled` on FreeBSD sets the variable rc actually reads

On FreeBSD, `service.enable`, `service.disable` and the `service.enabled`
and `service.disabled` states wrote `<name>_enable` whatever the rc.d
script's `rcvar` was. For `ipfw` (`firewall_enable`), `nfsd`
(`nfs_server_enable`), any script with a hyphen in its name, 39 scripts in
all on one 15.1 host, that wrote a variable rc never reads, enabled
nothing, and repeated on every run (issue 321, M-43). The variable now
comes from `service <name> rcvar`. Enabling a script that has no rcvar is
refused, since rc runs it at every boot. If an earlier run left a line
such as `ipfw_enable="YES"` or `avahi-daemon_enable="YES"` in rc.conf, it
did nothing and can be removed. DIVERGENCE 5.335.

### A pinned package on FreeBSD is now installed at its pin, or fails

`pkg.installed` with a `version` on FreeBSD installed whatever version the
repository carried, reported success, and did it again on every run: the
pin never reached `pkg install` (issue 321, M-33). The pin is now passed
as `name-version`. A pin the repository does not carry fails with pkg's
own message, where it used to pass. On any platform, a pinned package
whose installed version does not meet the pin after the install now fails
and names the version that came instead. Alpine's apk still installs the
repository's version, so a pinned apk package now fails until that is
fixed, rather than reporting a change each run. DIVERGENCE 5.334.

### An extension's signature now covers its manifest; re-sign every bundle

An extension bundle's signature covered its files and not what its
manifest says about them. So anyone who could write `manifest.json`, on
the file server, in a gitfs tree or in a node's cache, could give a
signed extension `root` and `network` access its publisher never
declared, point it at a different signed file, or relabel it, and it
still loaded as signed and matched its pin. The signature now covers
every field of the manifest, and a pin's `root` fixes them too.

**This is breaking. Re-sign every bundle** with a current
`halite-hub extensions sign` (or `tools/extbundle`), **and move every
`extension_pins` root** to the root that prints. Trust keys are
unchanged. A bundle signed the old way is refused, and the message says
it is the old format. A pin still holding a bundle's old root is
reported as that, with the new root to use. A `manifest.json` edited
after signing, or holding a field this build does not know, is refused.
The exact bytes signed are in docs/extensions.md, for anybody with a
signer of their own. See DIVERGENCE 5.333.

### Signed jobs use a new format, and old signatures are refused

**Hubs, every `halite-hub` used to sign, any signer that builds the
signed bytes itself, and nodes must be upgraded together.** The shipped
signer extensions, `halite-ext-signer-local` and `halite-ext-signer-kms`,
sign a digest the hub computes, and do not need replacing. The bytes a job signature covers now carry
each keyword argument's type (`halite-job-v2`). Under the old format the
boolean `true` and the string `"true"` signed identically, and a node runs
a dry run only for the boolean, so a hub could turn a signed `--test` run
into a real one without breaking the signature. A node now refuses a
`halite-job-v1` signature, saying so by name; a signed job still queued on
the hub from before the upgrade is refused on delivery and has to be
submitted again. A node not yet upgraded refuses a new signature as
"the signature does not verify against any of this node's trusted signer
key(s)". That is the format, not the key, so do not rotate keys over it.
A CI job or KMS signer that builds the bytes itself must follow the new
encoding in docs/operations.md.

A signed job must now carry an expiry, and a node refuses one whose
expiry is more than the new `job_signature_max_ttl` (default `1h`) away
when it arrives. `halite-hub run` signs for 15 minutes unless given
`--ttl`; raise the setting on nodes that should accept longer.

Any job, signed or not, whose `test` is not `true` or `false` is now
refused. It used to run for real. See DIVERGENCE 5.330.

### A pillar top file may no longer target on an address

`S@` and `- match: ipcidr` in a pillar top file are now refused, and the
pillar fails to compile with an error naming the expression. They read the
`ipv4` and `ipv6` grains, which a node reports about itself and which a
pillar target never saw. So `not S@10.0.0.0/8` was true on every node and
delivered its pillar to hosts inside 10/8 as well, and `S@10.0.0.0/8`
silently delivered nothing. Target the node ID (a glob, `L@` or `E@`) or a
hub-authoritative attribute under `node:` instead. Adding `ipv4` to
`pillar_trusted_grains` does not re-enable it, because the node chooses
the address it reports. Job targeting with `-S` is unchanged. See
DIVERGENCE 5.329.

### A signed job can no longer be replayed to a node

A node now keeps the identifier of every signed job it accepts in
`<state_dir>/signed-jobs`, synced before the job runs and kept until a
day after the job's expiry, and refuses that identifier again whatever
nonce it arrives with. Before, a hub could replay a signed job after the
node restarted, or after sending it a few thousand other jobs, or by
giving it a new nonce. Jobs refused for their signature no longer take
places in the replay cache. If the file cannot be read or written, signed
jobs are refused and say why; do not delete it. See DIVERGENCE 5.328.

### Webhooks: one delivery once, a sender an anonymous caller cannot starve, and no `auth: mtls`

Three changes to `/v1/hook/{path}`. Two copies of one signed delivery
arriving together were both put on the bus; the second is now refused
with `409 Conflict` while the first is in flight, and as a replay once it
has landed. A delivery that fails downstream can still be retried with
the same signature. The `rate_limit` used to be taken before
authentication from one bucket per path, so requests without the secret
could use up the sender's allowance and its deliveries got `429`; it now
counts only deliveries that authenticated, and refusals are logged at
that rate rather than once each. **`auth: mtls` is now refused when the
API loads its configuration**, and `halite-api serve` exits 78 on it: the
API never asked clients for a certificate, so no delivery to such a hook
could authenticate, and the check would have accepted any certificate if
one had been sent. Change such a hook to `hmac` or `token`. A new
`result` value appears on `halite_api_hook_deliveries_total`: `in_flight`,
and refused replays are counted as `replayed` instead of
`unauthenticated`. See DIVERGENCE 5.327.

### An extension runs only as the name and version it was signed as

The hub compared an extension's pin with its manifest, but never the
version the executable itself reports. So a build signed with the wrong
`--ext-version` loaded, and the pin and `sys.list_extensions` named a
version that was not what ran. **A bundle whose executable reports a
different name or version from its manifest now fails to start**, and
the message gives both. To fix one, re-sign it with what the executable
reports and move the pin. `halite-ext-aws-secrets` reports 1.1.0 and
`halite-ext-signer-kms` reports 1.0.1, so a bundle of either signed
under an older version has to be signed again. See DIVERGENCE 5.325.

### A node's `region` grain no longer chooses where the hub sends AWS credentials

The `aws_secrets_manager` pillar extension put the region into the
endpoint's host by string concatenation. The region could come from the
node's `region` grain, or from a secret a node named through
`node_grain`. So a node could make the hub send a signed request, with
its access key ID and session token, to a host the node chose, and put
the answer in its own pillar. Every region must now look like an AWS
region (`us-east-1`, `us-gov-west-1`, `cn-north-1`) before it becomes a
host, and an unknown `partition` is refused.

**A node-supplied region is no longer used by default.** A region from
the node's `region` grain, or from the `region` or ARN of a `node_grain`
entry, is used only if it is the block's `region` or is listed in the new
`node_region_allow`. Otherwise that node's pillar fails, and the message
names the setting. If your nodes span regions and name secrets without
ARNs, add their regions:

```yaml
ext_pillar:
  - aws_secrets_manager:
      region: us-east-1
      node_region_allow: [us-west-2, eu-west-1]
```

The extension's version is now 1.1.0; sign the new bundle as 1.1.0 and
move its pin. `halite-ext-signer-kms` is now 1.0.1: it shares the STS
code, which now refuses a `region` that is not a region name before
sending anything. See DIVERGENCE 5.324.

### A node renewing at the moment it is revoked now stays revoked

`halite-hub keys revoke` writes the key store from the operator's shell,
while the hub renews certificates in its own process, and nothing kept
the two apart. A renewal that overlapped a revocation could leave the
node accepted, or revoked with a new certificate that nothing had
denylisted. The same race let `keys token revoke` be undone by an
enrollment that was spending that token. Every change to the key store
now holds an OS lock on a new file, `.lock`, in the store's directory,
so the hub and the CLI take turns. A revoked node also can no longer be
rejected or renewed. Before, rejecting a revoked node took its serial
off the denylist at the next hub restart. Delete the record to enrol it
again. See DIVERGENCE 5.323.

### `firewall` refuses a value that is not one address, port or comment

A newline in `from` or `to` put a second rule into pf's `halite` anchor.
`from`, `to`, `port` and `comment` are now checked before any provider
runs. `from` and `to` take an IPv4 or IPv6 address or network, `any`, or
a pf table as `<name>`. `port` takes a port, a range, a service name, or
a list of these. **States that used a host name, an interface name, `!`,
a `{ }` list or an IPv6 zone in `from`/`to`, or port 0, now fail** and
change nothing. pf accepted those before. ufw gets the same check. See
DIVERGENCE 5.322.

### `allow_mods` now judges the orchestration names `orch run` sends

A role limited by `allow_mods` -- the example policy's `deployer`, with
`deploy.*` -- could run any orchestration through `halite-hub orch run`,
because the CLI sends the name as the keyword `sls` and the policy
judged only positional arguments. It could also hide a name in a comma
list (`deploy.web,teardown.everything`), which the runner splits and
the policy did not. Both are now judged: every name, positional or
keyword, each name of a comma list on its own, for `state.orchestrate`,
`state.orch` and `state.orchestrate_show_sls`. A runner request under
`allow_mods` that names no orchestration is refused by the policy.
`deny_sls` on these runners is judged the same way.

`POST /v1/orch` now authorizes the keyword arguments it forwards, so a
role's `deny_kwargs: ['pillar']` stops a `pillar` sent there; it used
to reach the hub unchecked.

**What you may notice:** an `orch run`, API call or reaction under a
role with `allow_mods` that names an orchestration outside its patterns
is refused where it used to run. Check reactions and pipelines that run
orchestrations under a narrowed role with `halite-hub policy test …
--runner --kwarg sls=<name>`. See DIVERGENCE 5.321.

### A role with `allow_sls` can no longer run the highstate

**This changes what operators see.** `allow_sls` restricts a role to a
set of SLS names, but a request that named none -- a bare
`state.apply`, `state.sls`, or `state.apply mods=...` -- passed the
check, and the node ran the highstate: everything the top file assigns.
`state.highstate` was the same with any arguments, because the node
ignores them. Such a request is now refused, and `policy test` says why:

```
denied: state.apply with no SLS names runs the highstate, which is not in the SLS names this role may apply (webserver.*, common.*)
```

A role that should run the highstate needs a rule for `state.apply` (or
`state.highstate`) without `allow_sls`. Check a policy before upgrading
with `halite-hub policy test <principal> <target> state.apply`. Roles
without `allow_sls` are unchanged. See DIVERGENCE 5.320.

### `deny_sls` and `allow_sls` now refuse an SLS name in a second spelling

The hub's policy matched the arguments of `state.sls` and `state.apply`
as written, so `deny_sls: [secret.x]` refused `secret.x` but authorized
`secret/x`, `secret..x`, `.secret.x` and `secret/./x`, which load the
same file. Where a rule has `deny_sls` or `allow_sls`, an argument that
is not a plain dotted name is now refused, and the message gives the
dotted spelling. A node built since DIVERGENCE 5.294 already refused
those spellings when it compiled; an older node ran them. A pattern in
either list written with a slash or a doubled dot now matches nothing;
write it with single dots. `state.apply` with no arguments under
`allow_sls` is a separate change, the entry above (audit M-01). See
DIVERGENCE 5.294.

### An agentless state run no longer leaves the hub's state tree on the target

`halite-node oneshot`, which `halite-hub ssh` runs on a target, wrote the
state and template files the hub sent into a `halite-oneshot-*` directory
in the target's temporary directory and never removed it, so every
agentless `state.*` run left one behind, for good on a host that does
not clear `/tmp` at boot. It is now removed when the run
ends: on success, on failure, when the hub has gone away, and on SIGINT,
SIGTERM or SIGHUP. A run killed with SIGKILL still leaves its directory.
Directories left by earlier runs are not swept; remove
`$TMPDIR/halite-oneshot-*` (usually `/tmp`) on agentless targets by hand.
See DIVERGENCE 5.318.


### `hostname.system` now sets a qualified name on a node that has the short one

A state asking for `web1.example.com` on a node that had `web1` reported
the name as already set and changed nothing, in the running name and in
the boot-time record (rc.conf on FreeBSD, /etc/hostname, scutil's
HostName). Now it sets both. A state asking for `web1` on a node that has
`web1.example.com` still reports converged and leaves the domain alone.
Expect a change on the first run wherever a state names a qualified name
that a node does not have yet. See DIVERGENCE 5.317.


### `netplan.managed` no longer reports a refused document converged on the next run

When `netplan generate` refused the document, the state failed and left
the file in /etc/netplan. The next run found the file equal to the
declaration and reported True without validating it, and the next boot
read it. A failed `apply: true` was not retried for the same reason. The
state now puts the file back as it was (or removes it) on either failure
and renders the tree again, so the next run fails again or tries the
apply again. A file left refused by an earlier build still reads as
converged; `netplan.generate` on each Ubuntu node finds one. See
DIVERGENCE 5.316.


### pf keeps firewall rules in the order they were declared

The pf provider sorted the `halite` anchor alphabetically every time it
changed it, so every deny sat above every allow. Every rule is `quick`,
and pf stops at the first rule that matches. So an allow inside a wider
deny, such as ssh from one host in a denied /8, never matched. New rules
are now appended in the order the states run, and rules already loaded
keep their place, as ufw does. An anchor loaded by an earlier build keeps
the sorted order: flush it (`pfctl -a halite -F rules`) and apply the
states again to get the declared order. While it is empty its denies do
not apply either. See DIVERGENCE 5.315.


### `timezone` refuses a zone name that is not one

`timezone.set_zone` and `timezone.system` now refuse a name outside the tz
database's grammar: components of letters, digits, `_`, `+` and `-`
separated by single slashes, with no `.` or `..`, no leading `/` and no
leading `-`. They do this in test mode too. On FreeBSD, and on Linux
without systemd, the zone file must also resolve to a regular file
inside `/usr/share/zoneinfo`. Before this, `set_zone timezone=../secret`
copied that file into `/etc/localtime` at 0644 on FreeBSD and recorded
`../secret` in `/var/db/zoneinfo`; on Linux it pointed `/etc/localtime`
at the file. Real names, such as `Etc/GMT+5` or
`America/Argentina/Buenos_Aires`, are unaffected. Windows names are
unaffected. See DIVERGENCE 5.314.


### `mount.mounted` no longer remounts a filesystem declared by UUID or label

A filesystem declared with `device: UUID=…`, `LABEL=…`, `PARTUUID=…`,
`PARTLABEL=…` or a `/dev/disk/by-*` path was reported as "remounted from
a different device" on every run. The state ran `mount -o remount` and
fired its `onchanges` and `watch` each time, because the kernel's table
names the resolved node, such as `/dev/nvme0n1p2`. Both names are now
resolved through udev's `/dev/disk/by-*` links and compared as the node
they reach. When either name cannot be resolved and the two differ, the
state now **fails** and names both, and does not remount. Before, it
remounted. `mount.unmounted` with a `UUID=` `device` filter now finds
the filesystem. Before, it said nothing was mounted. FreeBSD label
devices (`/dev/gpt/…` against `/dev/ada0p2`) are not handled yet. Not
run on a host. See DIVERGENCE 5.313.


### A template can no longer end the hub or node that renders it

A template could overflow the Go stack or ask for more memory than
exists. Both end the process, not just the render, and the hub compiles
pillar in its own process. Deep nesting did it: some hundreds of
thousands of `(` or `not`, or one long `1 + 1 + ... + 1`. So did a
builtin asked for a huge result, such as `indent(width=...)`, `[1] * n`,
`range` across the whole int64 range, or `batch(n, fill)`. Five more
inputs panicked out of the renderer, among them `indent(width=-1)` and
`'abc'.zfill()`. Lexing a long template took time quadratic in its length.

- A statement nested deeper than `MaxDepth` (100) is now a parse error.
  Before, it was a render error, and only on the branch taken.
- An expression nested deeper than 1,000 levels is now a parse error.
  Jinja itself stops at well under that for everything except a `~`
  chain.
- One string a builtin builds may be no larger than `MaxOutput`, and
  one list may hold no more items than `MaxIterations`. Both are checked
  before the value is built.
- Negative counts follow Python: `'ab' * -1` is empty and
  `indent(width=-1)` is no indent.
- `truncate` with a length shorter than its end string is an error, as
  it is in Jinja. Before, it returned `...`.
- `cidr_subnets` gives the right subnets for IPv6 splits past 64 bits.
- `value.DecodeJSON` refuses nesting past `encoding/json`'s own 10,000.
- Any panic left in the engine becomes a render error that names itself
  as a halite defect.

See DIVERGENCE 5.312.


### ZFS states compare `off` and `10G` the way zfs reads them back

`zfs.filesystem_present` and `zpool.present` compared each declared
property with `zfs get -p`/`zpool get -p` output as plain strings. An
unquoted `atime: off` or `autotrim: on` is a YAML boolean, which was
compared and passed to zfs as `false`/`true`, so the state reported a
change every run and ran `zfs set atime=false` (or `zfs create -o
atime=false`, `zpool set`, `zpool create -o`/`-O`). A size such as
`quota: 10G` or `recordsize: 128K` never equalled the byte count `-p`
prints, and `quota: none` never equalled `0`, so those were set again
every run. Booleans now go to zfs, and are compared, as `on`/`off`, as
Salt does; the size properties are compared in bytes, with Salt's
1024-based `K`/`M`/`G`/`T`/`P`/`E` suffixes, and `none` equals `0` for
the quotas and reservations. Other properties are compared as written,
as before. A run of these states should now report no change where it
used to report one every time. Not yet run against a real zfs: see
DIVERGENCE 5.311 for what is unverified.


### `mdadm.create` now refuses a member holding a filesystem or partition table

Without `force`, `mdadm.create` checked members only for an md
superblock, then ran `mdadm --create --run`, and `--run` stops mdadm
asking before it writes over a filesystem it found. A member holding
ext4, XFS, LVM, ZFS or just a partition table was overwritten, although
the `force` documentation said it would be refused. `create` now runs
`wipefs --no-act` on every member and spare first and refuses, naming
the device and the signature, if anything is listed. It also refuses
when a member cannot be probed: `mdadm --examine` or `wipefs` fails, or
`wipefs` is not installed. Before, an `--examine` error let the create
go ahead. With `force` the create runs as before, and the comment says
what it overwrote. A state or script that created arrays over formatted
disks without `force` will now fail; pass `force` if that is intended.
Not yet run on a real machine. See DIVERGENCE 5.310.


### `service` starts and enables systemd units whose names contain a dot

On systemd, a unit name with a dot in it, such as `php8.2-fpm`, was sent
to systemd's D-Bus API without `.service`. systemd refused it. The state
read the unit's status correctly, then every start, stop, restart,
reload, enable, disable, mask and unmask of it failed. A name now gets
`.service` unless it ends in one of systemd's unit types (`.socket`,
`.timer`, `.slice` and the rest). The `systemctl` fallback gets the same
name. This has not yet been run against a real systemd. See DIVERGENCE
5.309.


### A dry run no longer masks units, changes files, or detaches Ubuntu Pro

Thirty-four execution functions changed the node when they were called
directly with `--test`. They no longer do:

- `service.mask` and `service.unmask` masked or unmasked the unit.
- `file.chmod`, `chown`, `chgrp`, `mkdir`, `makedirs`, `rmdir`, `move`,
  `hardlink` and `truncate` changed the file.
- `beacons.add`, `modify`, `delete`, `enable`, `disable`,
  `enable_beacon`, `disable_beacon` and `reset` changed the running
  beacons. `beacons.reset` removed all of them.
- `x509.create_private_key`, `create_csr` and `create_certificate` wrote
  to `path`, so a dry run could replace an existing key.
- `pro.attach`, `detach`, `enable` and `disable` ran `pro`. A dry-run
  `pro.detach` removed the subscription.
- The `dnf_module` functions ran `dnf module`.
- `dnsutil.hosts_append` and `hosts_remove` wrote the hosts file.

Under `--test`, each function now checks what the real call would check
and returns without the change. The answers are:

- `beacons.*` returns `would_add`, `would_reset` and so on, as
  `schedule.*` does.
- `pro.*` and `dnf_module.*` return the command they would run. They
  do not predict its effect, and they stay `test mode is unreliable`.
  The `pro attach` token is not shown.
- `dnsutil.hosts_append` returns the line it would add.
  `dnsutil.hosts_remove` returns whether the file would change. Both are
  now `honours --test` in docs/modules.md.

`service.mask` and `unmask` now also declare that they need root.

`module.run` checks test mode before it calls any execution function, so
a state that calls one of these through `module.run` was not affected.
A direct call with `--test` was affected. A template that calls one of
these while a `--test` run renders it was not checked. Nothing here was
run as root or against systemd, `pro` or `dnf`. See DIVERGENCE 5.308.


### A package name that begins with `-` is refused

Every `pkg` provider put the names and versions it was given straight
into the package manager's argv. A name such as
`-oDpkg::Pre-Invoke::=<command>` was read by apt-get as its own `-o`
option, which ran the command as root. dnf's `--setopt=` works the same
way. `pkg.installed`, `pkg.latest`, `pkg.removed`, `pkg.purged` and every
`pkg` execution function that takes a name now refuse it before they run
anything, in a dry run too. They refuse an empty name, a name or pinned
version that begins with `-`, and one that holds whitespace or a control
character. FreeBSD origins (`www/nginx`), flavours (`py311-foo@py311`),
`name:arch`, `+` and dots are unchanged. A state that named such a
package now fails, saying why, where before the package manager took it
as an option. See DIVERGENCE 5.307.


### Agentless mode no longer runs a cached binary another account could have planted

Before running the cached `halite-node` on a target, and before copying a new
one, `halite-hub ssh` now checks who could have written it. The binary,
`thin_dir`, and every directory above `thin_dir` must be owned by root or by
the account it connects as, and no other account may write to them. A parent
such as `/var/tmp` may be writable by others if it is sticky. Before this, a
file with the right name was enough. The default `thin_dir` is under
`/var/tmp`, and the name is the published build's digest, so any account on a
target could put a binary there that the next run with `sudo: true` executed
as root. The default `thin_dir` is unchanged. Three things an operator may now
see: a run that refuses a target, naming the path and why; a `thin_dir` that
you own but others may write to is refused instead of being quietly changed to
mode 700; a relative `thin_dir` is refused. If another account made
`/var/tmp/halite-thin`, find out why before you remove it. The copy is now
staged under a random name, so two roster entries for one host no longer fail
on each other's staging file. See DIVERGENCE 5.306.


### A login for an unknown name takes as long as one for a real account

A failed local login for a name with no account checked a cheaper hash
than a real account's: about 47 ms against 135 ms. So timing a few
logins showed which account names exist. An unknown name now does the
same work as an account hashed with the default settings. An account
hashed with a different `--iterations`, or before the default was
raised, still takes its own time. Setting its password again with
`halite-api account hash` fixes that.


### Login backoff is per address, and spraying names is throttled

A failed login backed its *name* off for everybody, so anyone who knew
an account's name could keep its owner out of it by failing once each
time the window opened, about 105 requests a day. The backoff is now
per address and name: guessing from one address no longer affects a
login from another. A right password from an address inside its window
is still refused there.

- **New: a per-address budget of failed logins**, across all names:
  thirty, draining one every thirty seconds. Past it, every login from
  that address gets 429, "too many failed logins from this address",
  with `Retry-After`.
- The address is the connection's peer. `X-Forwarded-For` is not read,
  so behind a reverse proxy every caller shares the proxy's address and
  its budget. An IPv6 address is counted by its /64.
- **A username over 256 bytes is refused with 400** and is not logged.


### A revoked API token can no longer be brought back by a request in flight

Every authenticated API request rewrote its token's record to move the
idle clock. A revocation, by `halite-api token revoke` or a logout, that
landed between that request's read and its write was overwritten, and
the token worked again. A request no longer writes the record. The idle
clock is kept in a separate `<id>.last_used` file beside it in the token
store, and `halite-api token prune` removes it with its token. Nothing
needs to change on upgrade: a record's own `last_used` is still read
until the new file exists. See DIVERGENCE 5.303.


### `listen` reactions now honour their state's guards and account

A `listen` reaction ran at the end of the run without its state's
`creates`, `unless`, `onlyif`, `runas`, `umask`, `timeout`, `retry` or
`check_cmd`. It now runs exactly as a `watch` reaction does. A listened
`cmd.run` with `runas` that has been running as root will run as that
account. A reaction whose `onlyif` fails, whose `unless` succeeds, or
whose `creates` path exists is now skipped, where before it ran. See
DIVERGENCE 5.302.


### A background command now runs as its `runas` account

`cmd.run` with `bg: true` and `cmd.run_bg` ignored `runas`, and started
the command as the node's own account, which is root. They now switch
account as a foreground command does. A state that has been starting a
background command as root with `runas` set will start it as that
account from now on, and one whose `runas` names an account the node does
not have now fails instead of starting it. Without `env`, `cmd.run_bg`
now uses the same default environment as `cmd.run`. See DIVERGENCE 5.301.


### An archive can no longer write or delete outside its destination

`archive.extracted` and `archive.extract` checked each entry's name and
each symlink's target as text, then wrote by path. An archive whose own
symlinks were each "inside" by name could chain them to write a file
above the destination, or to delete a file outside it and leave a
symlink in its place, even with `overwrite` unset. The ownership pass
for `user:`/`group:` could be steered the same way, and so could a
symlink already on disk under the destination. Every write, directory,
removal, symlink and `chown` now goes through an `os.Root` on the
destination, so a symlink is followed only while it stays inside. An
extraction that would leave is refused and names the entry. A symlink
entry now honours `overwrite`, as a file does: with it unset, an
existing symlink is left alone where it used to be replaced. Archives
whose links stay inside, such as `libfoo.so -> libfoo.so.1`, extract
as before. See DIVERGENCE 5.300.


### `file.line` now treats `match`, `before` and `after` as regular expressions

They were compared as plain text, so `match: '^PermitRootLogin'` never
matched: `mode: ensure` appended another `PermitRootLogin no` on every run
and left the original `PermitRootLogin yes`, the line sshd honours, first.
As in Salt, each value is now searched in each line as an RE2 pattern, and a
line where it appears as plain text matches too. What can change on a tree
upgraded to this: an anchored or regex-shaped value now matches the lines it
says; a value with metacharacters can also match lines its regex reading
finds (`a.b` matches `axb`); a value that is not a valid RE2 pattern —
including a `content` used as the default `match`, such as `*.* @loghost` —
now fails the state instead of being compared as text; a `match` with
surrounding whitespace no longer matches the trimmed line. `mode: absent` or
`delete` with neither `match` nor `content` deleted every line of the file;
it now fails. Run the highstate with `test=True` first if your tree uses
`file.line`. See DIVERGENCE 5.299.


### `cpan.module_version` no longer runs a module name as Perl

`cpan.module_version` put the module name into the Perl program it ran.
A name such as `Carp;BEGIN{...}` ran that code as root, from a function
that a read-only grant reaches. The name must now be a Perl package
name, such as `JSON::PP`. Any other name is refused with an error, and
nothing runs. A valid name gives the same version as before. See
DIVERGENCE 5.298.


### Four more code-running functions are no longer granted by a wildcard

`cmd.script`, `cmd.script_retcode`, `cmd.exec_code` and `cmd.run_bg` run
code the caller supplies, and now declare `arbitrary_code`. **A role that
granted them through a wildcard (`'*'` or `'cmd.*'`) no longer has them.**
A role that needs one must name it, as `cmd.run` must already be named. A
node with `require_job_signature: [arbitrary_code]` now refuses these four
unless the job is signed. Before this, it ran all four unsigned. The hub
already refused `cmd.script` to a wildcard, because it also reads the state
module of the same name, but the node did not. See DIVERGENCE 5.297.


### A scoped role is now authorized by the kind of target it asks for

**Security fix.** A role scoped to part of the estate, such as `target:
'web*.prod'`, could reach any node. The policy judged a request's
target string as a glob, without its kind, and the hub then sent the
job under the kind the request named. `web1.prod,db1.prod` as a list,
`web1.prod or db1.prod` as a compound and `web1.prod|db1.prod` as a pcre
were all allowed, and all reached db1.prod. This was true through the
API, through submission straight to the hub, through runners,
orchestration and reactions that send jobs, and through mine reads.
`POST /v1/nodes/{id}/state` with a comma in `{id}` reached several nodes
too.

What changes for an operator whose role names a target other than `*`:

- A **list** target is allowed only if every node in it is inside the
  role's target. Use a list to name several nodes.
- A **compound, nodegroup, pcre, grain, grain_pcre, pillar, pillar_pcre
  or ipcidr** target is now refused. Before, it was allowed when its
  text looked like a node inside the grant. To keep using these kinds,
  the role needs `target: '*'`. Otherwise, name the nodes as a list or a
  glob.
- A **glob** is unchanged, except that a string which is not a valid
  node ID (one with a comma, a space or `|`, for example) now matches
  only a rule whose target is that exact text, or `*`. As a glob, such a
  string matched no node.
- `/v1/nodes/{id}` and `/v1/nodes/{id}/state` return 400 for an `{id}`
  that is not a valid node ID.
- A mine read with an unknown `target_kind` is refused. Before, it was
  read as a glob.

A role with `target: '*'` is not affected. `halite-hub policy test`
takes `--target-kind` (`L`, `C`, `E`, … or `list`, `compound`, …), so a
policy test can ask the same question the hub asks. Restart the hub and
`halite-api` together: each checks the policy. See DIVERGENCE 5.296.


### `file_ignore_glob` now hides nested files, as Salt's does

`file_ignore_glob` was matched with Go's glob, where `*` stops at `/`.
Salt uses Python's `fnmatch`, where `*` matches `/` too. So
`secrets/*` hid `secrets/a.txt` and still served and listed
`secrets/deep/b.txt`. Hide rules copied from Salt hid less than they
did on Salt. The globs are now fnmatch globs: `*` and `?` match `/`,
negated sets are `[!a]` (not `[^a]`), `\` is a literal, and a `[`
with no `]` is a literal. A rule now hides everything below the level
it names. If a state needs a nested file that such a rule now covers,
the node can no longer fetch it. See DIVERGENCE 5.295.

### On Windows, a relative include in an `init.sls` resolved one level too high

On a Windows node, an `init.sls` read from local roots was treated as a
flat file. So `include: - .app` in `web/init.sls` looked for `app`, not
`web.app`. It now resolves to `web.app`, as on other platforms. See
DIVERGENCE 5.84.

### `state_denylist` can no longer be bypassed by spelling an SLS name differently

The node's `state_denylist` matched an SLS name as written, but the file
server loaded `secret.x`, `secret..x`, `secret/x`, `.secret.x` and
`secret/./x` as the same file. So `state_denylist: [secret.x]` refused
only the first spelling. An SLS name must now be written in its one
dotted form: non-empty components separated by single dots, with no `/`
or `\`. Any other spelling is an error, in a `state.sls` or
`state.apply` argument, a top file entry or an `include:`. The error
gives the dotted spelling. A script or tree that wrote `web/nginx` for
`web.nginx` must change. Relative includes (`include: - .foo`) are not
affected. The hub's role policy (`deny_sls`, `allow_sls`) has the same
weakness and is not changed yet. See DIVERGENCE 5.294.

### gitfs no longer deletes the tree it keeps serving

When every ref of a reachable remote was refused (a commit adding a
symlink, a blob too large to unpack, a signature that did not verify),
gitfs kept serving the last good tree, as documented, and then its cache
sweep deleted that tree's files. The file server listed the environment
and served nothing from it. The sweep now keeps every tree that is
being served. (DIVERGENCE 5.293)

### gitfs signature verification checks the commit it serves

With `gitfs_verify_signatures: true`, a branch was verified by its short
name and served by its commit id. git reads an ambiguous short name as
the tag, and the mirror fetches every tag, so a tag pointing at an old
signed commit could get an unsigned branch tip of the same name served.
gitfs now verifies the exact object it serves. A branch whose name
begins with a dash is no longer refused for being read as a git option.
A hub upgraded to this release may stop serving a branch it served
before, if that branch's tip was not signed; the refusal is logged and
counted as a signature refusal. See DIVERGENCE 5.292.

### A target nested more than 100 levels deep is now an error

A compound target with more than 100 levels of `(` and `not` is now
refused when it compiles, with the column where it went over. Before,
deep enough nesting overflowed the hub's stack, and one request could
end the hub. A long `or` chain could also end it, the first time it was
matched. That chain is still accepted and now evaluates in a loop. No
real target comes near 100 levels. A nodegroup at the deepest nesting
that is allowed uses eleven. Long targets are not capped. See DIVERGENCE
5.291.

### Built with Go 1.27.2, off a Go with ten standard-library advisories

halite was pinned to Go 1.26.6. An external audit (edlitmus/halite#321,
section 1.2) found ten Go standard-library advisories that affect it. Six
are on the hub's server paths: HTTP/2 in `net/http`, ECH in `crypto/tls`,
and `net/textproto`. All are fixed in Go 1.26.9. The pin is now
`toolchain go1.27.2`. The `go 1.26.0` floor is unchanged, so SPEC 4.1
still says Go 1.26 or later.

One behaviour change comes with it. Go 1.27 builds `encoding/json` on its
v2 implementation by default, and that refuses a JSON document nested more
than 10,000 levels deep. halite's JSON decoder used to accept any depth. It
now refuses such a document with `exceeded max depth`. The test suite
passes under 1.27.2, so none of its inputs nests that deep; production
input was not surveyed. See DIVERGENCE 5.290.



### The API's systemd unit now restarts an API whose listener was early

`halite-api.service` stopped on exit status 1, and `halite-api serve`
exited 1 for every failure. So an API whose listen address was not on the
host yet at boot, or whose port was still held, stopped and stayed down,
as did one that failed while serving. `serve` now makes the same split as
the hub. It exits 78 (`EX_CONFIG`) when it stops at start-up on its
configuration, its certificates or its token store, and 1 for those
listener failures and for a failure while it is serving. The unit has
`RestartPreventExitStatus=78` in place of `=1`, so it restarts on 1 and
stops on 78. A script or monitor that expected 1 from an API that would
not start will now see 78. Install the new unit file with the new binary:
the old unit restarts on 78 every five seconds. See DIVERGENCE 5.289.

### The hub's systemd unit no longer restarts a hub that cannot start

`halite-hub serve` now exits 78 (sysexits' `EX_CONFIG`) when it stops at
start-up on its configuration or key material, such as an `ext_pillar` source
with no extension installed, a setting that does not parse, or a state directory
it may not write. `halite-hub.service` has `RestartPreventExitStatus=78`, so the
unit stops and the reason stays in the journal. Before this, it restarted every
five seconds; one hub restarted 427 times. `serve` still exits 1 when the listen
address is not on the host yet, when the port is still held, and when the hub
fails while it is serving, and the unit restarts on those. A script or monitor
that expected 1 from a hub that would not start will now see 78. Install the new
unit file with the new binary: the old unit restarts on 78, as it did on 1. See
DIVERGENCE 5.287.

### An alert now names the node that is not connected

`HaliteNodesAbsent` only counts, so it could not say which node. The new
`HaliteNodeDisconnected` rule (docs/metrics.md) names it by `instance`. See
DIVERGENCE 5.286.

### `keys token create` as root no longer makes a token store the hub cannot read

Run as root, it made `keys/tokens` owned by root inside the hub account's
directory, and the hub then refused every token enrolment (`permission denied`
in its log, nothing on the node). The directory now takes the owner of the one
above, a wrongly owned one is put right on the next mint, and `serve` warns at
start in token mode if it cannot read the store. See DIVERGENCE 5.285 (#317).

### FreeBSD: `halite_hub_flags`, `halite_api_flags` and `halite_node_flags` work

Setting any of them made `service … start` fail with `daemon: unrecognized
option`, because `rc.subr` passed the value to `daemon(8)`. The rc.d scripts now
keep it for the program. This was found by running the install chapters on
FreeBSD 14.5 and 15.1; with v0.1.1, install the corrected script from the
repository before setting the variable. The Handbook's chapters 30 to 32 and 37
were corrected from the same run (the hub certificate is not reissued by a
restart; `--names` replaces the default names). See DIVERGENCE 5.283.

### Pillar with no `pillarenv` is every environment's, as in Salt

With `pillarenv` unset, a node's pillar now merges every environment in
`pillar_roots`: each environment's top file is read, and each file it lists is
read from the environment whose heading lists it. It used to be the node's
`env` alone, so a second pillar repository served as its own environment
reached no node outside it. With `pillarenv` set, only that environment's top
file and only entries under its own heading count, as in Salt. A top file
heading naming an environment `pillar_roots` does not serve is now an error
rather than a file read from the wrong environment. The `pillar.show_pillar`
and `pillar.show_top` runners take `pillarenv`. A tree with one pillar
environment is unaffected. DIVERGENCE 5.288.

## 0.1.1 — 2026-10-12

### FIPS builds are part of the release

Each release now carries `halite-<version>-linux-amd64-fips.tar.gz` and
`…-linux-arm64-fips.tar.gz` (SPEC 27.4), with SBOMs, checksums, provenance and
signatures like every other archive. They were defined and buildable but never
published. The Handbook's install chapter now says which release layout holds
`service/` and `handbook/` (every release after v0.1.0, not v0.1.0 itself).
See DIVERGENCE 5.282.

### The release manifest no longer lists itself

About one `make dist` in a hundred wrote a `SHA256SUMS` containing a line for
`SHA256SUMS`. The manifest is now written to a temporary name and renamed.
See DIVERGENCE 5.281.

### The Handbook

`docs/handbook/` is a book: introductions that assume no knowledge of
Salt, chapters on states, grains, pillar and idempotency, remote
execution, orchestration, reactors and beacons with worked examples,
runbooks for installation, configuration, monitoring, backup, upgrades
and incidents, a reference with an index, and the code itself. It is built
to HTML by `make handbook` and carried in every release archive under
`handbook/`; the archives also now carry `service/` (rc.d scripts and systemd units)
and `man/man7`, where a new `halite(7)` overview page lives, beside
`man/man8`. Two bugs found while writing it are fixed:
`--out txt` now prints a nested value as JSON, and the `cert_info` beacon
now passes its `certificate` argument. See DIVERGENCE 5.280.

### A release stays a draft until it is signed

`release.yml` now creates each release as a draft, visible only to
maintainers. `make release-publish TAG=...` makes it public, and only
once every archive, SBOM and the manifest in the release as GitHub holds
it carry a signature that verifies against the committed key. A release
is no longer public before it is signed, as v0.1.0 was for a while.

### An SBOM for every release archive

Each release archive now has a CycloneDX SBOM beside it,
`halite-<version>-<os>-<arch>.cdx.json`. It is taken from the shipped
binaries themselves, the modules, toolchain and build settings `go
version -m` reports, rather than from the source tree. It is in
`SHA256SUMS`, so the release's attestation and signatures cover it.

### Sign jobs with a key held in AWS KMS

`halite-ext-signer-kms` is a signer extension for `halite-hub run
--sign-extension` whose key never leaves AWS KMS. Neither the hub nor
the machine submitting a job holds anything that can sign one, and
every signature is a CloudTrail record. Name the key with
`HALITE_EXT_SIGNER_KMS_KEY`; `docs/operations.md` gives the line for a
node's `job_signer_keys`.

## 0.1.0 — 2026-10-10

The first release of the rewrite, a pre-release: every change below,
which is the state of the rebuild by what it means rather than by
commit. Its archives and `SHA256SUMS` carry keyless SLSA provenance and
detached signatures made with the key in `contrib/keys/halite-release.pub`.

### halite-api picks up a re-issued operator certificate without a restart

halite-api loaded its operator certificate to the hub once, at startup.
Re-issuing it with `halite-hub keys operator create` therefore did
nothing until the API was restarted, and an API left running was refused
by the hub once its first certificate expired, 30 days after issue by
default. It now reads the certificate again before each request.

### One fully qualified name: the `fqdn` grain follows Salt's rule

The node's identity, the `fqdn` grain and the hub's certificate names
now come from one lookup, with Salt's rule: the canonical name, then any
name with a domain from reverse lookup. **On a host whose address
reverses to a name that does not begin with its hostname, the `fqdn` and
`domain` grains change** to that name, as Salt reports them. Targets on
`fqdn` may match differently there. Enrolled node IDs do not change.
DIVERGENCE 5.273.

### Warnings in state output wrap as Salt's do

A state's warnings are now wrapped exactly as Salt wraps them, by a port
of Python's `textwrap`: a hyphenated word breaks across lines, and a
word too long for a line breaks at its last hyphen. The output already
matched Salt everywhere else. DIVERGENCE 5.274.

### A signing tool for releases, with the key in AWS KMS

SPEC 4.3's detached signature per artifact was deferred on where a
signing key would live. `tools/relsign` signs `dist/SHA256SUMS` and
every artifact it lists with an asymmetric KMS key, through a client in
`internal/awskms` that speaks the two calls it needs with SigV4 and no
SDK. The key never leaves KMS; each signature is a CloudTrail record. The
signatures are DER beside their files, so an operator with nothing but
the public key checks one with `openssl dgst -sha256 -verify`.

`make release-sign` signs, `make release-verify` checks a set without
credentials, and `make release-pubkey` prints the key's public half. The
tool refuses to sign a set whose files do not match the manifest, one
already signed, or one whose KMS key is not the committed public key.

The key is `alias/halite-release`, its public half committed as
`contrib/keys/halite-release.pub`, and 0.1.0 is signed with it;
`release.yml` is unchanged, and the signatures are added after it
publishes. The client has been run against the real
key: `TestLiveKMSSignsADigestThisBuildVerifies` had KMS sign a digest
that this build and OpenSSL both verified, and `make release-pubkey`
matched the committed key byte for byte. Signing a real release has not
been run.

### Options and requisites given to one name under `names` work

`unless`, `onlyif`, `require` and the other options and requisites
given to a single entry under `names` are now that name's, as in Salt.
Before, they were passed to the module and the state failed to compile.
A per-name `require_in` and its kind are refused with an explanation.
DIVERGENCE 5.270.

### Agentless targets get the same pillar as enrolled nodes

`halite-hub ssh` compiled a roster target's pillar with a compiler of its
own that ran no external pillar sources and ignored most of the hub's
pillar settings, so a target never received Secrets Manager values and a
pillar file calling `salt[...]` did not compile for it. It now compiles
exactly as the hub does for an enrolled node. `pillar.items`,
`pillar.get` and `config.get` over `ssh` are now sent the target's
pillar too; they answered `{}` or their default.

### The Salt differential runs against Salt 3006, 3007 and 3008

CI compares halite with Salt 3006.28, 3007.1 and 3008.3, not 3007.1
alone. That includes the check that state-run output matches Salt's
byte for byte, now also covering changes that hold numbers, lists and
nested maps, and parallel states. All three releases match.
DIVERGENCE 5.265.

### `show_lowstate` shows `unless`, `onlyif`, `creates` and the other options

`halite-node state show_lowstate` left out every runner option, so a
gated state read as unconditional. They are now printed as written, as
Salt's low chunk carries them, with `runas_password` masked.
DIVERGENCE 5.266.

### `makedirs` follows the file's mode, as Salt's does

The directories `file.managed`, `file.serialize` and `file.copy` create with
`makedirs: true` now take the file's mode plus execute bits (`0600`
makes `0700`) unless `dir_mode` says otherwise, and the state's `user`
and `group`. Before, they were always `0755` and owned by whoever ran
the state. `file.serialize` and `file.copy` gain `dir_mode` and a clear
error for a missing directory. DIVERGENCE 5.269.

### Relays renew their own upstream certificate

A relay's certificate for its upstream was never renewed, so the relay
was refused upstream 90 days after it enrolled. It now renews it at half
its life, the same way a node does, and reconnects on the new one. A
relay also no longer needs `node_id` in its hub configuration, which a
hub does not otherwise read: its identity comes from its certificate.
The relay setup guide in `docs/operations.md` is rewritten. Followed as
written, the old one did not produce a relay that started, and could
rename the host's own node.

### The hub and the `fqdn` grain no longer wait on DNS

`halite-hub serve` looked up its hostname's canonical name with no time
limit before it would listen: 9.3 seconds on a host whose name does not
resolve, and longer with DNS down. The `fqdn` grain, collected by every
node command, did the same. Both now give up after two seconds and use
the names they already have. DIVERGENCE 5.264.

### See what a template rendered

A YAML error in a templated SLS or pillar file now shows the rendered
lines around it: three either side, numbered, with the template line
each came from. It used to show the one line. `halite-hub lint
--rendered` and `halite-node lint --rendered` print each file's whole
rendered output, and a template that does not render shows its source
around the error. At `--log-level debug` the node and hub log every
rendered state, pillar, orchestration and reactor file, which is what
Salt shows at debug without the module loading around it. In the
console format a multi-line value prints as an indented block.

### Example states and pillar with which halite manages itself

`contrib/examples/tree/` holds states and pillar for running halite's
own estate:
- every node writes its own `node.yaml` and schedule;
- the hub host keeps `hub.yaml`, `policy.yaml` and `api.yaml`, and
  renews the API's serving certificate (from an API CA) and its operator
  certificate daily;
- a signer node, never the hub, signs extensions and publishes them into
  the tree.

A test compiles it for every role on FreeBSD and Linux and loads
everything it writes. It has not been applied on a real estate; its
README lists what has not been run. Release archives now include the
whole of `contrib/examples`, subdirectories included. DIVERGENCE 5.262.
### `halite-hub extensions key create` and `extensions sign`

Extensions can be signed with the shipped binary instead of
`go run ./tools/extbundle` from a source checkout:
- `extensions key create <name>` makes the key and prints the
  `extension_trust_keys` line.
- `extensions sign <dir> --name … --exe … --key <name>` signs the bundle,
  prints the `extension_pins` entry, and with `--publish <tree>` places
  it under `_ext/<name>/<version>/`.

Both refuse to replace a key or a published version, and `sign` refuses
a missing key instead of making one. Run them on a machine other than
the hub. DIVERGENCE 5.260.
### The hub renews its own certificate

`halite-hub` used to issue its serving certificate again only once it
had expired, and only at startup. A hub running past
`certificate_lifetime` (90 days by default) served an expired
certificate, and every node failed to connect until it was restarted.
It now renews at half the certificate's life, at startup and while
running, and serves the new one without a restart, as nodes already do.
**A hub that has run for close to 90 days should be checked:**
`halite-hub doctor` warns 30 days before expiry. DIVERGENCE 5.259.

### A hub with `ext_pillar` and no `pillar_roots` refuses to start

A hub with no pillar roots compiles no pillar, so its external pillar
sources never ran and nothing said so: a misconfigured source started
without complaint. `halite-hub serve` now refuses that configuration and
`halite-hub doctor` reports it. A root whose top file lists nothing is
enough for a pillar of external sources alone.

### An external pillar source can be marked as not secret

Every value an external pillar source returned was masked. A source's
block in `ext_pillar` now takes `secret: false` for a source of ordinary
data, whose values then print like the rest of the pillar. It defaults to
true. `aws_secrets_manager` is always secret, and `secret: false` on it
stops the hub from starting.

### `halite-node pillar` masks only the secrets

`halite-node pillar items`, `item` and `get` replaced every string value
with `**********`, so addresses, host names and paths could only be read
with `--reveal`, which prints the credentials too. They now mask only
what was gpg-encrypted or came from an external pillar source such as
AWS Secrets Manager. Values from an external source were also missing
from the list of secrets a hub sends its nodes, so a node masked none of
them in state output; they are now included.

### A relay picks up its renewed certificate without a restart

A relay loaded its certificate for the upstream once, at startup. The
upstream revokes the old serial when it renews one, so renewing a relay's
identity with `halite-node renew` locked it out of its upstream until its
hub was restarted. It now reads the certificate from disk again and
reconnects on the renewed one. Nothing renews a relay's identity by
itself yet; the operations guide gives the daily `renew` line.

### The x509 states keep a certificate's owner when they renew it

`x509.certificate_managed` and `x509.private_key_managed` gave a file they
rewrote to the account that ran them unless the state named an owner, so
a certificate whose group was set some other way lost it at every
renewal. They now keep the replaced file's owner, and a requested one
still wins.

### `file.managed` keeps a file's owner when it rewrites it

When `file.managed` changed a file's contents, the new file was owned by
whoever ran the write, so a file a service reads through its group could
become unreadable to it, even with `user` and `group` set in the state.
It now keeps the replaced file's owner and applies a requested one after
the rewrite.

### Secrets are masked in the keys of a state's changes too

A state that keys its changes by data, such as `host.present` by address,
could print a secret in full in the changes while masking it in the
comment. Keys below a return's own fields are now scrubbed like values,
and two that mask to the same text are both kept.

### Only encrypted pillar values are masked, and agentless runs mask them too

A node fetching its pillar from the hub masked every pillar value, so a
plain address or host name showed as `**********` in state comments. The
hub now tells the node which values it decrypted, and only those are
masked; a hub older than this keeps the old behaviour. `halite-hub ssh`
targets, which masked nothing from their pushed pillar, now mask the
decrypted values too.

### halite-api serves a renewed certificate without a restart

`halite-api` loaded its serving certificate once at startup, so a
certificate renewed on disk was not served until the process restarted.
It now picks up a replaced `tls_cert`/`tls_key` on the next connection, as
a node's metrics endpoint already does, and keeps serving the previous
pair if the new one will not load.

### `x509.certificate_managed` reissues when what it asks for changes

A change to a certificate state's subject, `subject_alt_names`, key usage or
extended key usage now reissues the certificate on the next run, saying what
differs. Before, an existing certificate that matched its key and CA was
left alone until it neared expiry, so an added name could take months to
appear.

### A node serves its renewed metrics certificate without a restart

A node's metrics endpoint loaded its certificate once, at startup, so a
certificate renewed by the documented state was never served until the
agent restarted, and the old one would have expired under it. The endpoint
now picks up a replaced certificate on the next connection, keeps serving
the previous one if the new pair will not load, and says so in the log.

### The metrics-certificate page no longer points Prometheus at the wrong CA

`docs/metrics.md` gave the enrollment CA as the CA for Prometheus to trust
when scraping nodes, with the metrics CA only as a comment; with
certificates from the documented state, every node target fails with
`certificate signed by unknown authority`. The page now gives both, says
which goes with which, and also covers Linux's `pki_dir` paths, node IDs
that do not resolve from the Prometheus host, and key ownership.

### x509 states take `makedirs`, and a missing directory says so

`x509.private_key_managed` and `x509.certificate_managed` take
`makedirs` and `dir_mode`, as Salt's do. Directories created get the
file's mode plus execute bits (a key's 0600 makes 0700) unless
`dir_mode` says otherwise. Without `makedirs`, a missing directory now
fails as `Parent directory not present: <directory>`. Before, it failed
with an error naming a temporary file. `file.managed` gives the same
message. DIVERGENCE 5.246.

### State runs print exactly as Salt's highstate output does

`halite-node state ...` and `halite-hub run ... state.*` now print a
state run as Salt's highstate outputter does, from one shared renderer:
- the host first (`local:` on a node), with the blocks not indented
  under it;
- `Changes:` on every state, rendered as Salt renders it;
- multi-line comments and warnings laid out as Salt lays them out;
- Salt's summary block, `Summary for <host>` through `Total run time:`.

Test mode counts `None` as succeeded, with `unchanged=N`, as Salt does.
The old one-line summary is gone, and with it the node's count of states
held back by a requisite. Scripts that parsed either output format need
updating. CI checks the output against Salt's own outputter.
DIVERGENCE 5.245.

### `halite-node` prints a state's result as Salt does

`halite-node state apply`, `highstate` and `sls` printed
`Result: succeeded`, `failed` or `would change`, where the hub's view of
the same run, and Salt, print `True`, `False` or `None`. They now
print the same words, from the same code. Durations now follow Salt
too: whole microseconds, written as Python writes a float (`0.293 ms`,
`12.0 ms`). This applies on the node and in the hub's rendering, and
in a return's `duration` field. Anything that matched the old words in
the node's output needs updating. DIVERGENCE 5.244.

### `docs/metrics.md`'s Prometheus setup is consistent

- **Missing files:** the `halite-nodes` scrape job read three files the
  page never made (`halite-nodes-ca.crt`, `scraper.crt`, `scraper.key`).
  It now copies them out of halite's pki directory, and says which CA is
  which for each certificate route.
- **Empty token:** the API setup emptied its own token. Prometheus's
  files are now made before the login that writes into them. **If you
  followed the old order, check that `halite.token` is not empty.**
- **Paths:** the API setup mixed Linux and FreeBSD paths. It now uses
  FreeBSD's throughout, as it said it did.
- **Rules:** the node alert rules gain the scrape-missing and
  scrape-down rules the page said they needed.

DIVERGENCE 5.243.

### `config.get` and `opts` now include the defaults

`config.get`, `config.option`, `config.values` and the `opts` template
variable used to see only what a configuration file set, so
`config.get pki_dir` was None on most nodes. They now include every
default the node or hub applies, typed (`hub_port` is the number 4510),
with `pki_dir` and `policy` following `--root`. A tree that relied on
None for an unset key now gets the default, as Salt's does.
`docs/metrics.md`'s certificate state uses this to find the node's pki
directory, which is `/etc/halite/pki` on Linux, rather than naming
FreeBSD's. DIVERGENCE 5.242.

### The metrics-certificate state in `docs/metrics.md` now compiles

The `x509.certificate_managed` example that signs a node's metrics
certificate from a CA kept in pillar substituted the PEM bare, which
breaks the YAML on its second line. It now writes `| json` after each
pillar value. Copy the corrected block if you used the old one. A test
now applies the block exactly as the page prints it. DIVERGENCE 5.241.

### The example dashboard is checked against the metrics

A new test fails when the build registers a metric family that no panel on
`contrib/examples/grafana-dashboard.json` queries, so a new metric cannot
land without its panel (or a written reason in the test). It found
`halite_reactor_queue_depth` had none; the dashboard gains a "Reactor queue
depth" stat and moves to version 6.

### The "evidence stopped" alert now sees a node's first job

`HaliteNodeEvidenceStopped` could not count the first job a node ran
after a restart, so a node that ran one job and then stopped recording was
invisible. It now reads a new `halite_node_jobs_accepted_total`, which
starts at 0, and every evidence record kind is exported at 0 on a node that
keeps a record, so a node's first job ever, recorded correctly, does not
raise it. The dashboard's node row has a "Jobs accepted" panel. Needs the
new node build; copy the rule again if you took the old one.

### How to update the example Grafana dashboard

`docs/metrics.md` now says to re-import the dashboard with Overwrite to
pick up a new version, and why editing the JSON Model in place can fail
with a UID precondition error.

### A node says when its evidence log did not open

If a node cannot open its evidence log at startup it logs one error and
carries on running jobs with no record, and no metric moved: every
evidence alert was quiet. The node now exports `halite_node_evidence_log_open`
(1 or 0) when `evidence` is on, and `HaliteNodeEvidenceNotKept` in
`docs/metrics.md` alerts on 0. A node with `evidence: false` exports no
series, so nothing alerts on a choice. The dashboard's node row has a panel
for it. Needs the new node build; older nodes simply have no series.

### A clean stop no longer pages "evidence record not written"

If a node's agent stopped while an evidence-head report was in flight, the
hub's receipt arrived at a log that had just closed, was counted in
`halite_node_evidence_failures_total` and logged as an error, and
`HaliteNodeEvidenceNotWritten` could page on a normal shutdown. A late
receipt is now dropped quietly, because the head it covers is already in
the chain and on the hub. Any other record that arrives after the close is
still counted as lost.

### The example Grafana dashboard covers the evidence record

`contrib/examples/grafana-dashboard.json` gains an "Evidence anchors" row
(conflicts in the last 24 hours, and heads by result), and in the node
row the evidence records by kind, write failures, beacon queue depth,
requests to the hub and job duration. Two more hub panels cover returns
from a newer node and failing external pillar sources. Every documented
metric family is now on the dashboard; before, eight were not.

### The "node evidence stopped" alert could not fire

`HaliteNodeEvidenceStopped` in `docs/metrics.md` joined two series that
share no labels, so it never matched anything, including a node whose
evidence record had stopped. The rule is corrected; copy it again if you
took the old one. It is still silent on a node with no evidence-record
series at all (evidence turned off, or a log that failed to open at
startup, which `halite-node doctor` reports), and the docs now say that is
a decision and what it costs.

### The first dropped event or failed compile now reaches its alert

The hub exports every drop reason of `halite_events_dropped_total` and the
`compile_failed` result of `halite_orch_runs_total` at 0 from startup, as
it already did for the evidence anchors. Before, the first of either was
a series born at 1, and `increase()` over it is empty, so the alert on it
missed the one event it existed for. A beacon's first drop is still
missed, because beacon names are not known in advance; the alert's comment
says so.

### Alerts for evidence-anchor conflicts and failures

`docs/metrics.md` has two new rules: `HaliteEvidenceConflict`, for a node
whose evidence chain contradicts the hub's record of it, and
`HaliteEvidenceNotRecorded`, for a hub that could not write an anchor.
The hub now exports every `halite_hub_evidence_anchors_total` result at 0
from startup, so the first conflict after a restart is seen by
`increase()` rather than missed.

### A hub that crashed mid-write no longer locks a node out of evidence anchoring

If the hub stopped while appending to a node's evidence-anchor file, that
node's head reports were refused until somebody edited the file by hand.
The hub now drops the unfinished last line when it next reads the file
(or keeps it, if it was whole and only lacked its newline) and logs a
warning. A failed append on a running hub, such as a full disk, is also
cut back. A broken line anywhere else in the file is still refused.

### Logins are throttled per name, and password checks are bounded

`halite-api` now throttles `POST /v1/login`, which needs no credentials
and costs about 50 ms of CPU per password check.

- **Per-name backoff:** a failed login backs its name off, answering
  429 with `Retry-After` for a window that doubles from one second to 15
  minutes, until a successful login clears it. Unknown names are held to
  the same backoff, so it doesn't reveal which accounts exist. LDAP
  logins get the same backoff.
- **CPU cap:** password checks in flight are capped at half the CPUs,
  and a login past the cap gets 503.

`halite_auth_attempts_total` gains the results `throttled` and `busy`.
Before this, password guessing was unlimited, and enough parallel
requests could occupy every core.

### Evidence-head reports are rate-limited per node

The hub now rate-limits each node's evidence-head reports:
`evidence_anchor_rate` reports a second (default 1), with a burst of
`evidence_anchor_burst` (default 60). A report over the limit is
refused with 429, nothing is written, and it's counted as
`halite_hub_evidence_anchors_total{result="rate_limited"}`. The node
logs it only at debug, since its next report covers the same head.
This bounds how fast a compromised node can grow its anchor file.

### OIDC logins in flight are bounded

`halite-api` now holds at most 1,024 OIDC logins in progress at once. A
new `POST /v1/login/oidc` past that is refused with 503 and a warning in
the log. That endpoint needs no credentials, and before this a flood of
login starts grew memory without limit and made each start slower than
the last.

### Evidence chains are anchored at the hub

A node's evidence record is now anchored at the hub, so a compromised
node can't quietly rewrite its own history.

- **Reporting:** the node reports the head of its evidence chain on
  connect and after every job.
- **Receipts:** the hub keeps an append-only record per node and answers
  with a receipt signed by the enrollment CA, which the node files in its
  own chain. A head that contradicts what the hub recorded gets no
  receipt, and is logged, counted and raised as
  `halite/node/<node>/evidence/conflict`.
- **Checking a node:** `halite-hub evidence anchors <node>` prints the
  hub's record. `halite-node verify-evidence --anchors <file>` checks a
  chain against it; receipts in the chain are checked on every run.
- **Restored or wiped nodes:** a node restored from a snapshot, or whose
  evidence directory was wiped, conflicts from then on. Move its file in
  `<state_dir>/evidence-anchors/` aside to start its record again.

### --config with a Salt file reads its .d directory

`--config /etc/salt/minion` now also reads `/etc/salt/minion.d/`, as
Salt does, and `--config /etc/salt/master` reads `master.d/`. Before,
keys kept in the drop-in directory, such as `id:` and `master:`, were
silently ignored, so a node configured that way ran under its hostname,
even though `halite-hub migrate` had reported those keys as translated.
A halite configuration file passed with `--config` still takes its
drop-ins from `<config root>/<role>.d`.

### YAML: twelve kinds of document PyYAML refuses are refused

**This may refuse a file that loads today.** Before deploying it, lint
the state and pillar trees. `halite-hub lint` takes files, not
directories, so give it each one, for example
`find /srv/halite -name '*.sls' -exec halite-hub lint {} +`. A refused
file names the line and exits 1.

halite's YAML parser now refuses twelve kinds of document that PyYAML,
the dialect SPEC 10.1 names, refuses, and that halite used to read.
Salt would also have refused all of them, so they can only be in a tree
written since the migration:
- a block mapping or sequence starting on the `---` line (`--- a: b`);
- content after `...` on its line;
- a document marker in column zero inside a quoted scalar or a flow
  collection;
- `#` straight after a block-scalar header;
- an anchor or tag on the same line as a block sequence entry;
- a scalar with two anchors;
- a tag directly followed by `,`, `]` or `}`;
- a flow-mapping key whose colon, or the key itself, runs onto another
  line, such as `{foo` with `: bar}` on the next line.

A `%` directive in column zero now ends the document before it, as
PyYAML reads it.

### run --out refuses an unknown format

`halite-hub run --out` now refuses a format it doesn't know, before
sending the job. An unknown format, such as `--out table` or a typo,
used to print the nested format silently, after the job had already run
on every node.

### extensions and policy test refuse a bad command line cleanly

`halite-hub extensions` with a mistyped subcommand no longer creates the
hub's log file before refusing it. `halite-hub policy test` with fewer
than three operands now exits 64 rather than 1.

### halite-api doctor scrubs its report

`halite-api doctor` now scrubs the API's configured secrets from its
report, as text and as `--out json`/`yaml`, as the hub's and the node's
doctors already did. No check was found that prints one, so this closes
a gap rather than a leak anyone saw.

### A node keeps one renewed-away key, not all of them

A node no longer keeps a private key for every certificate renewal. A
renewal now sets the old key aside as `node.key.renewed.<UTC time>`, and
once a renewal has succeeded, the keys earlier renewals set aside are
removed, so the node keeps one. A key moved aside by
`halite-node enroll --force` is never removed. Neither is a
`node.key.<UTC time>` left by an earlier build; remove those by hand.

### Missing operands and malformed numbers exit 64

All three programs now exit 64, sysexits' `EX_USAGE`, before contacting
the hub or opening any store, when a subcommand is missing an operand or
a numeric flag isn't a whole number. They used to exit 1, the same as a
failed command.

- **Missing operands:** `halite-hub keys show` with no node, `jobs kill`
  with no jid, `halite-node call` with no function,
  `halite-api token show` with no identifier, and the like.
- **Numeric flags:** `--limit`, `--uses`, `--ssh-concurrency` and
  `--indent` used to read `10x` as 10, keep the default for `abc`, and
  silently turn `--ssh-concurrency 0` into 8. They now refuse anything
  that isn't a whole number in range.
- **`halite-hub ssh --out`:** an unknown format is refused before the
  command runs, not after it has run on every target.

### A mistyped keys or jobs subcommand no longer touches the hub

`halite-hub keys`, `keys token` and `jobs` now refuse a mistyped
subcommand, with exit 64 and the name they did not recognise, before
opening anything.

Before, `keys lsit` on a machine without an enrollment CA reported that
there was no CA, with exit 1. On a hub, it created the log file and the
key store's directory before saying "unknown subcommand", and `jobs lsit`
created the job cache directory. Run as root, either could leave a
root-owned path where the hub's service account needs to write.

### Usage errors exit 64, and run refuses a malformed --subset

`halite-hub run` now exits 64, sysexits' `EX_USAGE`, for a command line
it cannot read, before anything is sent. It used to exit 1, the code it
uses for a node that failed.

**`--subset` and `--batch-safe-limit`** must now be whole numbers above
zero. A value that was not a number, such as `--subset abc`, or a
non-positive one, such as `--subset=-1`, used to mean no subset, and the
job went to every node the target matched. A number with something after
it, such as `--subset 2x`, was read as far as its digits went.

**A flag a subcommand does not take** now exits 64 in `halite-node`,
`halite-hub` and `halite-api`. So does a `key=value` argument that looks
like JSON and doesn't parse. Both used to exit 1.

### halite-api starts under systemd without a state_dir

`halite-api` now starts under its systemd unit with no `state_dir` set.
The unit made only `/var/lib/halite-api` writable, so on the built-in
default (`/var/lib/halite/tokens`) the API could not create its token
store and exited at startup. The unit now makes
`/var/lib/halite/tokens` writable, and nothing else in the hub's state
directory, and keeps `/var/lib/halite-api` working for configurations
that name it. `contrib/examples/api.yaml` no longer sets
`state_dir: /var/lib/halite-api`, a path FreeBSD does not have.

### Pillar targeting works in the mine and in agentless mode

Pillar targeting now reads compiled pillar in the mine and in agentless
mode, as it already did for dispatched jobs. Before, all three matched
against an empty pillar.

- **`mine.get`**: a pillar term in its target (`-I`, `-J`, `I@`/`J@`)
  used to match nothing, or under `not` everything. It now reads each
  publisher's compiled pillar, and a publisher whose pillar won't
  compile refuses the read, naming it.
- **`allow_tgt`**: this one failed open. An entry published with
  `not I@role:web` was readable by the web hosts. A pillar term now
  reads the reader's compiled pillar, and a reader whose pillar won't
  compile is withheld the entry.
- **`halite-hub ssh`**: a pillar target selected nothing, or under
  `not` every roster target. It is now matched against the pillar each
  target is sent. A target whose pillar won't compile refuses the run,
  naming it, and a hub with no `pillar_roots` refuses the expression.

### halite-api scrubs its secrets from its log

`halite-api` now scrubs its secrets from its log and from its fatal
error messages, as the hub and the node already did: the LDAP bind
password, the OIDC client secret (the inline and `_file` forms of both),
and every webhook's `secret` or `secret_file`. Before, it built its
logger with no redactor and removed only credentials embedded in URLs.
No log line that printed one of these was found, so this closes a gap in
the guarantee rather than a leak anybody saw.

### Signed pillar targets are refused when the node's pillar is broken

A node now refuses a signed job targeted by pillar when its own pillar
does not compile, and the refusal names the compiler's error. Before, it
matched the target against an empty pillar, so a job signed for
`not I@role:db` ran on a database host whose pillar was broken. A
positive pillar target in the same situation used to be refused as "does
not match"; it is now refused for the actual reason. Targets decided
without reading pillar, such as `G@os:FreeBSD or I@role:db` on a FreeBSD
node, no longer compile pillar at all.

### extensions verify tells a slow start from a buffering writer

`halite-hub extensions verify` no longer fails a conforming extension
that is slow to start, or calls one a buffering writer. The first answer
of each session has its own allowance, `--start-timeout` (default 30 s),
and when it is missed the report says whether the extension never read
the hello or read it and held its answer.

### cron with user: no longer falls back to root

`cron.present` and `cron.absent` with `user:` no longer fall back to
root's crontab when the account's crontab cannot be read or written.
Such a failure could copy root's entries into the account's crontab, or
install the account's job in root's crontab, where it ran as root. The
state now fails and names the account.

### halite-hub and halite-api exit 64 on a usage error

`halite-hub` and `halite-api` exit 64 (`EX_USAGE`) for a command line
they do not understand -- no subcommand, an unknown one, or a missing or
malformed operand -- instead of 2, or 1 for `orch`, `account` and
`token`. `halite-hub event help` and `policy help` exit 0.

### migrate no longer claims to translate Salt ACLs

`halite-hub migrate` and the configuration start-up warning no longer say
Salt ACL keys are translated into RBAC rules. Nothing translates them:
they are kept under `legacy_acl`, which is never consulted, and the
messages now say so and tell you to write `policy` by hand.

### make install on macOS installs no systemd units

`make install` on macOS no longer installs systemd units or suggests
`systemctl` and `useradd`. It installs the binaries, manual pages and
directories, says that no launchd job is shipped, prints how to run each
program, and names `sysadminctl` for the account. FreeBSD and Linux are
unchanged.

### The job metrics count what they say

`halite_jobs_missing_returns` falls when a job ends, not only when a node
answers, so jobs that expire, are killed, or stop at
`--batch-safe-limit` no longer hold `HaliteJobsUnanswered` up until the
hub restarts, and a return for a job from before a restart no longer
drives it negative. `halite_jobs_expired_total`, which always read 0,
counts each job whose time to live passed with a node unanswered.

### Root flags imply --local on an enrolled node

`halite-node` treats `--file-root` and `--pillar-root` as implying
`--local` on `state`, `pillar` and `call`, as `--help` always said. On a
node with a hub, the flags were ignored and the hub's tree and pillar
used. `halite-node connect` is unchanged: a root flag there still names
the fallback roots, and the agent now warns about it at startup.

### halite-api honours its log settings

`halite-api` honours `log_format` and `log_file`; it read the format
from `log_fmt`, which is not a setting, and opened no file. All three
services now build their logger with the same code, the API's records
carry `component: api`, and an invalid `log_format` or `log_level` stops
the API at startup instead of being silently reinterpreted.

### Pillar targeting on the command line works

`halite-hub run -I`/`-J`, and `I@`/`J@` in compound targets, now match
against each node's pillar compiled on the hub. They matched against an
empty pillar: `-I role:web` matched nothing and `not I@role:db` matched
every node. A pillar target is refused, naming the node, if a
candidate's pillar will not compile or it has never connected, and on a
hub with no `pillar_roots`.

### `extbundle` files a binary under its own platform

`extbundle` reads an executable's platform from the file instead of from
the machine running it, so a binary cross-compiled for linux/amd64 on a
Mac is filed under `linux/amd64` rather than `darwin/arm64`, which every
Linux host refused. `-platform goos/goarch` names it explicitly, is
refused when it disagrees with the file, and is required for scripts and
non-Go Linux ELF binaries.

### The hub's systemd unit can write its cache

The hub's unit now creates and makes writable `/var/cache/halite`, its
default `cache_dir` on Linux, with `CacheDirectory=halite`. Under
`ProtectSystem=strict` that directory was read-only, so a hub on default
paths stopped at startup. A drop-in added to work around it can be
removed. Checked by a test that reads the unit file, not yet by running
it under systemd.

### `orch resume` keeps the run's pillar override

`orch resume` takes `--pillar` and refuses a resume whose override is not
the one the run was started with. It used to take none, so a run started
with an override was resumed without it, and the remaining steps compiled
against a different pillar.

### The release gate sees state modules, and `ssh_auth` keys work for other accounts

`make release-gate` now covers modules whose states change a machine
themselves -- `group`, `host`, `cron`, `ssh_auth`, `ssh_known_hosts` and
`zfs` -- which it could not see before, and `doctor`'s module verification
with it. All six are demonstrated on CI's live legs.

`ssh_auth.present` and `ssh_known_hosts.present` with `user:` now hand
the account its own `~/.ssh` and file. They were left owned by root, so
a key added for an account could not be read by sshd for that account.

### Release archives are named for the version, not the tag

A tag `v0.1.0` would have produced `halite-v0.1.0-*.tar.gz` while the
release notes and the README fetch `halite-0.1.0-*`. The build now drops
the tag's `v`, so the archives, `halite-node version` and the
`haliteversioninfo` grain all say `0.1.0` -- the grain used to start
with the string `"v0"`.

### A mistyped `halite-node` command no longer reads as converged

`halite-node` with no arguments, or with a subcommand that does not
exist, exited 2 -- the code a state run uses for "nothing to do", which
monitors and the shipped units treat as success. It now exits 64
(`EX_USAGE`). A script that checked for exactly 2 after a typo will now
see a failure, which is the point.

### `orch resume` will not treat a dry run as done

Resuming a `--test` orchestration for real used to carry its predicted
steps forward as if they had run, and then dispatch the steps after them
for real. It is now refused: resume it with `--test`, or run it for real.
Runs record whether they were a test, and an older record is refused if
any step it would carry forward recorded a predicted change.

### An external pillar failure no longer costs a node its pillar

On a hub with metrics on, any external pillar source that failed
panicked the pillar request, so the node got no pillar -- even from a
source set to `ext_pillar_fail: ignore`. It now counts the failure in
`halite_pillar_ext_failures_total` as documented, an ignored failure
serves the rest of the pillar, and a hard one is the hub's ordinary
refusal.

### Node certificates renew themselves

A running `halite-node connect` now renews its certificate at half its
life, with a new key and no operator, as SPEC 7.4 has always said and
the documentation claimed. Before this nothing renewed one: every node
would have stopped authenticating 90 days after it enrolled unless
somebody ran `halite-node renew`. `renew` still works by hand, and now
keeps the node's key algorithm instead of defaulting to P-256.

### macOS means Apple silicon

Intel Macs are not supported: SPEC 27.1's tier 2 now reads "macOS 14
and later on Apple silicon", and no `darwin/amd64` binary or archive is
built or published. A release is 48 binaries and 16 archives across 16
platforms.

### `test=True` on `halite-node` is a dry run

`halite-node state apply test=True` and `halite-node call state.apply
test=True` -- Salt's spelling of a dry run -- **applied the states for
real**: the argument was parsed and then ignored. They are dry runs
now. `test=True` can turn test mode on but never off, so `test=False`
under `--test` or a node's `test: true` is refused; and any other
`key=value` argument to a state function, which used to be ignored the
same way, is refused by name.

### `pkg` works on a Mac node

Every `pkg` function on macOS failed on a real node: the node runs as
root, Homebrew refuses root, and brew was run as root. It now runs as the
account that owns the `brew` binary, from that account's home. A state's
`runas` still wins, and a Homebrew owned by root is refused by name.
`pkg.list_pkgs` (and so `pkg.installed`) no longer fails on a Mac with a
cask Homebrew cannot load: brew left such a cask out of its own listing
and then failed the listing anyway, and the provider now asks brew the
question that does not. The version reported for a formula is the
linked one, which is the one on the PATH.

`pkg.latest_version` on a Mac fails when brew fails, instead of
answering an empty version, and `pkg.latest` fails with brew's reason
instead of reporting the package up to date. A name brew has nothing
for is still an empty version.

`pkg.latest_version` answers for a Homebrew cask, and `pkg.latest` sees
a cask that is behind or not installed. Every cask used to be reported
current. A name that is both a formula and a cask means whichever brew
says it means.

### A `kernelpkg` module and its three states

`kernelpkg.active`, `list_installed`, `latest_available`,
`latest_installed`, `needs_reboot`, `upgrade`, `upgrade_available`,
`remove` and `cleanup`, and the states `kernelpkg.latest_installed`,
`latest_active` and `latest_wait`, on Linux nodes whose package manager is
apt or dnf/yum. Where they differ from Salt's:

- They work on Debian 13, where Salt's patterns match none of its kernel
  packages: a release is read from the image package's name, and the newest
  available from what the flavour's metapackage depends on.
- Kernels are ordered by dpkg's and rpm's own version comparisons, and on EL
  every installed `kernel-core` is listed, not only the newest.
- `remove` and `cleanup` refuse the running kernel, and simulate first:
  a removal apt would answer by installing the unsigned twin of the same
  kernel, or that would take the metapackage (`linux-image-amd64`) with it,
  is refused with the packages named.
- `needs_reboot` is an error rather than `false` where the running kernel is
  no package the node holds, such as in a container.
- `latest_active` and `upgrade reboot=True` schedule the reboot through
  `reboot.schedule`, never immediately: `at_time` defaults to five minutes,
  and a reboot already pending counts as converged.

### A `logrotate` module and `logrotate.set`

`logrotate.show_conf`, `logrotate.get`, `logrotate.set` and the state
`logrotate.set` ship with Salt's arguments (`key`, `value`, `setting`,
`conf_file`), on Linux and on FreeBSD where the sysutils/logrotate port is
installed (default `/usr/local/etc/logrotate.conf` there; FreeBSD's own
newsyslog is not managed). Where they differ from Salt's, they follow what
logrotate itself does:

- Values compare as logrotate reads them: `rotate 010` is eight rotations,
  not ten; `size 1k` is `size 1024`; `create 644` is `create 0644`.
- `set` changes one line of the file in place, keeping comments and order,
  and a setting such as `daily` replaces the `weekly` it would override
  rather than being added where it would lose.
- A stanza naming several logs is changed only when `key` names all of
  them, since a change to one is a change to all. Salt's rewrite, by its
  source, drops the other names from the stanza.
- Every write is checked with `logrotate -d` before it is made, and a write
  logrotate would reject (`rotate four`, `size 1m`) is refused. A drop-in
  is checked again within the whole configuration afterwards and put back
  if that found something new.
- `get` and `show_conf` leave out a setting that a later one overrides.

Driven on Debian 13 and on FreeBSD 15.1 with the port. DIVERGENCE 5.186.

### `acl.wipe` finishes on a FreeBSD POSIX.1e file

On FreeBSD, `setfacl -b` on a UFS file with POSIX.1e ACLs keeps the mask
entry, so `acl.wipe` left the file extended and reported a change on every
run. It now runs `setfacl -b -n`, which leaves the trivial ACL on FreeBSD's
both families and on Linux. DIVERGENCE 5.185.

### `acl` and `sudo` states, and `acl` on Linux and POSIX.1e

`acl.present`, `acl.absent`, `acl.list_present` and `acl.list_absent` ship
with Salt's arguments (`acl_type`, `acl_name`/`acl_names`, `perms`,
`recurse`). They work in whichever ACL family a path's filesystem speaks:
POSIX.1e on Linux and on UFS mounted `-o acls`, NFSv4 on ZFS and UFS
mounted `-o nfsv4acls`. On NFSv4, `perms` is NFSv4's grammar, so `rwx`
means read_data, write_data and execute, and a `d:` type is refused.
`recurse` manages every path beneath, a default ACL on directories only,
and skips symlinks. Salt's `force` is not built.

The `acl` execution module, which was FreeBSD and NFSv4 only and refused a
POSIX.1e entry by name, now reads and writes POSIX.1e too and runs on
Linux (it needs the `acl` package there). `acl.get` returns a `family` key
and, for a POSIX.1e directory, `default_entries`; `acl.set` and
`acl.remove` take `default`, and `acl.set` takes the tags `mask` and
`other`. On Linux, `follow_symlink: false` is refused: Linux's
`getfacl -h` is its help flag.

`sudo.present` and `sudo.absent` manage one sudoers drop-in each, in the
directory the node's sudoers includes. The text is checked by
`visudo -c -f -` before anything is written, test mode included, and the
whole policy by `visudo -c` afterwards, which must also list the file; if
either fails the previous text is put back and the state fails with
visudo's words. A policy visudo already rejected for other files' reasons
(as on a GitHub runner, whose /etc/sudoers.d/runner it calls "bad
permissions") does not block the write when visudo says exactly the same
about those files afterwards; the result carries a warning naming them. A name containing `.` or ending in `~`, which sudo would
silently skip, is refused. The drop-in is root's, mode 0440. DIVERGENCE
5.184.

### `user.present` refuses a `password:` that would be a second record

On Linux, `user.present` passed its `password:` to `chpasswd` unchecked, and
`chpasswd` reads one `name:hash` record per line — so a hash containing a line
break could set a different account's password, root's included, from a state
about another. A password hash or account name containing a colon, a line
break or a control character is now refused, on Linux and FreeBSD alike, before
any command is built. A real crypt hash contains none of those, so a working
state is unaffected. DIVERGENCE 5.182.

### `locale`, and `locale.system` and `locale.present`

`locale.system` and `locale.present` used to be states this build could not
run. They ship, with Salt's five execution functions: `list_avail`,
`get_locale`, `set_locale`, `avail` and `gen_locale`. Locales are compared the
way glibc compares them, so `en_US.UTF-8` and `en_US.utf8` are one locale —
`locale -a` prints the second, localectl stores whichever it is given, and a
state that compared the text would have reported a change forever. What lands
on the node is the operator's spelling. `set_locale` changes LANG alone and
refuses a locale the node cannot load. `locale.present` compiles through
/etc/locale.gen and `locale-gen` on Debian, and on EL 8 and 9 installs
`glibc-langpack-<language>`, because EL ships no locale sources to compile.
Linux only. Driven as root on Rocky 9.8, Alma 8.10 and Debian 13 in the lab;
on Debian, where `locales-all` was installed, nothing ever needed compiling,
so that path is not demonstrated. DIVERGENCE 5.181.

### `shadow`, on Linux

`shadow.info`, `set_password`, `lock_password` and the rest of Salt's Linux
shadow module used to be "not a function". Twelve now ship under Salt's names:
`info`, `list_users`, `set_password` (an already-hashed value, on chpasswd's
standard input), `del_password`, `lock_password`, `unlock_password`, and the six
`chage` setters `set_mindays`, `set_maxdays`, `set_warndays`, `set_inactdays`,
`set_expire` and `set_date`, which take a day count or a `YYYY-MM-DD` date.
Every function answers from /etc/shadow after acting, not from the tool's exit
status, and an operator will see why: Debian's `usermod -U` refuses to unlock a
password-less account and exits 0. `info` reads the file, so an LDAP or SSSD
account is not in it. A hash with a colon or a line break, and an account name
beginning with `-`, are refused. `user.present`'s ageing arguments now read
through the same parser, with no change in what they do. Linux only: a FreeBSD
node is told `shadow` runs on linux. Driven as root on Rocky 9.8, Alma 8.10 and
Debian 13 in the lab, and added to fleet.yml's linux leg (Ubuntu), where it has not yet run. `gen_password` is not built.
DIVERGENCE 5.180.

### `selinux`: the module, its seven states, and file's context pair

- **New `selinux` module**, Linux only: `getenforce`, `getconfig`,
  `setenforce`, `list_sebool`, `getsebool`, `setsebool`, `setsebools`,
  `list_semod`, `getsemod`, `fcontext_get_policy`, `fcontext_add_policy`,
  `fcontext_delete_policy`, `fcontext_policy_is_applied`,
  `fcontext_apply_policy`, `port_get_policy`, `port_add_policy` and
  `port_delete_policy`. Built and driven on Rocky Linux 9.8 and AlmaLinux 8.10.
- **New states**: `selinux.mode`, `selinux.boolean`,
  `selinux.fcontext_policy_present`, `selinux.fcontext_policy_absent`,
  `selinux.fcontext_policy_applied`, `selinux.port_policy_present` and
  `selinux.port_policy_absent`.
- **`file.get_selinux_context` and `file.set_selinux_context`** now exist.
  The read fails on a node with no SELinux rather than returning Salt's
  "No selinux context information" sentence in place of a context.
- **Different from Salt, on purpose:**
  - **`setenforce` and `selinux.mode` change the running mode only.** They
    never write `/etc/selinux/config`, so neither can disable SELinux.
    `selinux.mode` refuses a mode that file disagrees with, because the node
    would go back to the file's mode at its next boot.
  - **The mutating functions return `{changed, comment, changes}`** and make
    no change in test mode. Salt returns its command's output.
  - **A local port rule wins over the policy's own.** semanage still lists
    the policy's type after a local rule moves a port. Salt reads that line
    and reports a rule in place that is not.
  - **`fcontext_policy_is_applied` uses `restorecon -F`**, as the relabel
    does, so a user or level drift is seen.
  - **Two file specifications are refused**: a relative one, and one ending
    in `/`. semanage accepts both and they never match anything.
  - **The `absent` states refuse a rule the policy itself defines**, since
    semanage cannot delete one, rather than reporting it gone.
- **Not built**: policy module install, remove, enable and disable (Salt's
  `setsemod`, `install_semod`, `remove_semod` and the `module*` states), and
  fcontext equivalence rules.

### `pkg` on the RedHat and SUSE families: what the lab found, fixed

- **`pkg.owner` of a path several packages own** returned their names run
  together — `filesystembinutils` for `/usr/share/man/man1` on Rocky 9. It now
  returns the first owner rpm names, as it already did on Debian; `rpm.owner`
  lists them all.
- **`pkg.list_pkgs` and `pkg.version` on the RedHat family** reported
  whichever of two side-by-side kernels rpm happened to print last. They now
  report the newest, as the SUSE provider already did.
- **RPM version comparison follows rpm 4.16.** `pkg.version_cmp` and
  `rpm.version_cmp` said `1.0` and `1.0-1` were equal; they now say `1.0` is
  older, as rpm 4.16.1.3 does. A version without a release sorts before the
  same version with one. `pkg.installed` with `allow_updates` still accepts
  an installed `1.0-1` for a pin of `1.0`. An exact pin of `1.0` without
  `allow_updates` never matched an installed `1.0-1` and still does not;
  that is recorded, not fixed.

The version comparison has since been run against rpm 4.16.1.3 on Rocky 9.8 and
in CI's `rpm` legs (DIVERGENCE 5.178); the owner and installed-set fixes are held
by unit tests built on bytes a lab host printed. DIVERGENCE 5.177.

### `pkg` on SUSE, and `zypperpkg`

`pkg.installed` on an openSUSE or SLES node used to answer "no package manager
was found on this node". It now has a zypper provider, and SPEC 15.3's
`zypperpkg` is its alias, the way `dnfpkg` is the dnf provider's — so the SUSE
row is complete. Written and driven as root on openSUSE Leap 16.0 in the lab:
install, remove, `latest` (a real one-release upgrade), a pinned downgrade,
holds as zypper locks, `list_upgrades`, `list_repos`, `file_list` and `owner`.
Three things an operator will see: an install on a node with one unreachable
repository succeeds when the package really was installed (zypper's exit 106),
and `refresh_db` there fails naming the repository; a pinned version below the
installed one is installed, where zypper on its own would do nothing and exit
0; and `pkgrepo` still has no zypper provider and refuses on SUSE. On a SUSE
node with dnf also installed, `pkg` now picks zypper. `pkg.upgrade` was not
driven, and SLES was not run. fleet.yml's `rpm` leg for Leap 16.0 runs it, in a
container (DIVERGENCE 5.178). DIVERGENCE 5.176.

### `rpm` and `chattr`: the first two RHEL-row modules

SPEC 15.3's RHEL row had nothing of its own but the `pkg` provider's aliases. Two of
its modules now ship, written against the real tools on a Rocky Linux 9.8 and an
AlmaLinux 8.10 lab instance rather than from their manual pages. `rpm` is Salt's
`rpm_lowpkg`, read-only: `list_pkgs` and `info` return a list per package name,
because both hosts really do carry several installed instances of one name (two
kernels, several `gpg-pubkey` keys), plus `file_list`, `file_dict`, `owner`,
`verify` and `version_cmp`. `chattr` reads attributes with `get` and changes them
with `add` and `remove`, reads every change back from lsattr because chattr's exit
status does not say what the filesystem did, and refuses `e`, since clearing it
really does convert an ext4 file back to block maps. Both run in fleet.yml's `rpm`
legs, in Rocky 9, Alma 8 and Leap 16 containers (DIVERGENCE 5.178). DIVERGENCE 5.172.

### An `authselect` module, built on real RHEL-family hosts

SPEC 15.3's Common Linux row now ships entirely. `authselect.current`, `check`,
`list`, `list_features` and `backup_list` read a Fedora/RHEL 8+ node's
authentication profile; `authselect.select` (a profile and exactly a set of
features, with `force` to take over files authselect did not write),
`enable_feature` and `disable_feature` change it, and report no change when there
is none — which authselect itself does not: it rewrites every file on a repeat, and
exits 0 for disabling a feature that does not exist. All eight were driven as root
against authselect 1.2.6 on Rocky Linux 9.8 and AlmaLinux 8.10, and the module is
`Hardware`. There is no `opt_out`: the version both releases ship does not have
one. On a node authselect manages, `pam.set_module` on one of its generated files
breaks authselect's symlink and the next forced select discards the edit —
DIVERGENCE 5.173.

### `pam` no longer edits a service file that is a symbolic link

`pam.set_module` and `pam.remove_module` rewrote a service file with an atomic
rename, which on a link replaces the link rather than the file it points at. On a
Fedora/RHEL 8+ node, where authselect links `system-auth`, `password-auth` and
three others into `/etc/pam.d`, that broke authselect's configuration and the next
forced `authselect select` silently discarded the edit. Both now refuse a linked
service, and for authselect's own files say to use the `authselect` module
instead. DIVERGENCE 5.173.

### `dnf_module`: AppStream module streams on EL8 and EL9

SPEC 15.3's RHEL row named `dnf_module` and nothing built it. It now ships
eight functions under dnf's own verbs: `list` (what the repositories offer, from
`dnf module list`), `status` (what this host has chosen, read from
`/etc/dnf/modules.d` without running dnf), and `enable`, `disable`, `reset`,
`switch_to`, `install` and `remove`, which take dnf's `name:stream/profile` specs
and return `{changes, stderr}` — the per-module state before and after, measured
from modules.d. A module that has been reset reads as never touched, as it does to
dnf, although dnf leaves its file behind. Every function was run as root on Rocky
Linux 9.8 (dnf 4.14.0) and AlmaLinux 8.10 (dnf 4.7.0) lab instances; there is no
state, since SPEC 15.5 names none. fleet.yml's Rocky 9 and Alma 8 `rpm` legs run it
(DIVERGENCE 5.178). DIVERGENCE 5.174.

### A `firewalld` module and `firewalld.present`

RHEL-family nodes can now manage firewalld: twenty `firewalld.*` functions under Salt's
own names (zones, services, ports, sources, rich rules, reload), and the
`firewalld.present` state a migrated tree already uses. Both were driven against real
daemons on Rocky Linux 9 (firewalld 1.3.4) and AlmaLinux 8 (0.9.11), and are `Hardware`.
Where it differs from Salt, it says so: a rich rule is found however it was spelled,
because firewalld rewrites the spelling; `default: true` checks that the zone is the
default and never changes it; `prune_rich_rules`, `masquerade`, `interfaces`,
`port_fwd` and `block_icmp` are refused rather than ignored; and a zone name containing
`/`, which firewall-cmd accepts and turns into a subdirectory, is refused. `firewall.*`
does not drive firewalld; on a firewalld node its refusal now says to use `firewalld`.
DIVERGENCE 5.175.

### `pro.enable`/`pro.disable` driven for real; the release gate is green again

`pro`'s mutating functions shipped `Assumed`: nobody had watched `attach`, `detach`,
`enable` or `disable` change a real Ubuntu Pro subscription, and this project's only
Pro-attached host is the one the test suite runs on. Its operator judged that host's
attachment not critical, so `enable` and `disable` were driven for real — toggling
`usg` (an audit tool, not a security control) off and back through the module's own
code, confirmed against the real client's own status each step — and are now
`Hardware`. `attach` and `detach` stay `Assumed`: detaching loses the subscription
until someone reattaches it with a token only the operator holds, which is a cost this
round did not spend. `make release-gate` passes again.

### A bridged `signer` extension for detached job signing

SPEC 25.6 says a job's signer "may be a bridged `signer` extension backed by a KMS,"
and the extension kind existed only as a name in a validation list — nothing could
load one or call it. `halite-hub run` now takes `--sign-extension <path>` alongside
`--sign-key`: it starts the named program as a subprocess speaking the same protocol
every extension does, hands it a digest, and uses the ASN.1 DER signature it returns
exactly as it would one produced by a local key. `cmd/halite-ext-signer-local` ships
as the reference implementation of the bridge — its own key is still a local PEM file,
which is not what SPEC 25.6 is for, but the protocol round trip it proves is the same
one a hardware token or a KMS-backed signer would use.

### A `pro` module: Ubuntu Pro status, attach, and per-service enable/disable

SPEC 15.3's Debian/Ubuntu row named `pro` — "Ubuntu Pro attach, FIPS enablement,
USG" — and nothing answered it: whether a node is Pro-attached, and whether a
service like `fips` or `esm-infra` is entitled and enabled, could only be
inferred from files a Pro-enabled kernel and a Pro-enabled userspace can each
write independently. `pro.status`, `pro.is_attached` and `pro.version` read the
real `pro` client and were run against this project's own Ubuntu Pro-attached
development host; `pro.attach`, `pro.detach`, `pro.enable` and `pro.disable`
are built to the client's documented argument grammar but not yet run against
one, because each changes what a real host is entitled to install and patch.
(`enable` and `disable` have been since; see the entry above.)

### `module.run` dropped its own positional arguments, and refused a bare kwarg Salt allows

`module.run` parsed an `args:` list into a variable and then called the half of
its dispatcher that binds with no positional arguments at all, so `args:` was
accepted and silently dropped before the function it named ever saw it.
Separately, a keyword argument written directly on the state — `- cwd: /tmp`
beside `- name: cmd.run`, which is how Salt's own `module.run` is normally
written, with no `kwargs:` nesting — was refused as "not a parameter of this
function," because the check ran against `module.run`'s own three parameters
rather than the target function's. Both `module.run` and `module.wait` forward
positional and bare-keyword arguments correctly now.

### The audits read different trees, and one read another checkout

Seventeen of halite's own audits walk the repository, and they kept six different
lists of directories to skip. So each one's claim to read "the whole tree" meant
something different: the audit that looks for messages telling an operator to wait
for a delivered phase read 512 files where the repository has 484 — the extra 28
being vendored `golang.org/x/sys`. Two read an untracked, gitignored OpenTofu
provider cache, and so gave different answers on a developer's machine and in CI.

One walked with no skips at all, including no check for a second git checkout
inside the tree: the audit that reports which configuration settings nothing
reads could count a setting as read because another commit's code read it.

They all go through one walker now, and a build-time audit fails on a new one
written the old way. This is internal tooling; no shipped behaviour changes.

### `file.move` could turn an atomic move into a copy on Windows

`file.move` and the `file.moved` state fall back to copying when a rename fails,
because a cross-filesystem rename fails with EXDEV and `mv` does the same. On
Windows a rename also fails while *anybody* has the destination open — including
every `os.ReadFile` in the standard library, which does not ask for
FILE_SHARE_DELETE — so a reader holding it for a microsecond was enough to make an
operator's move into a copy-and-remove: a new inode, hard links lost, and no error
to see.

Every rename in the tree goes through `internal/atomicfile` now, which waits
briefly for that case and reports anything else exactly as before. On unix it is
`os.Rename` and nothing changes.

### Fifty-one places said "only this account" in a way Windows discarded

`os.MkdirAll(dir, 0o700)` and `os.WriteFile(path, data, 0o600)` are how a Go
program says that, and on Windows they say nothing: a directory mode is not an
access control decision there, and a file mode is the read-only attribute. The
job cache and its returns, the relay spool, the returner spools, the event bus,
the node cache, the mine, the orchestration store, the keystore and its tokens,
the API token store, the node evidence log, extension staging and installed
bundles, the git and s3 file-server caches, the log file, `~/.ssh` on a managed
node, `data.write_store`, `file.patch`'s backups, the hub's bootstrap admin token
and a node's inline one-shot files were all affected.

All of them go through `internal/fileperm` now, which carries the intent out on
both platforms, and a build-time audit fails on a fifty-second. **A path that is
already private is left exactly as it is**, tighter or not: a directory an
operator set read-only stays read-only.

### The advice for a private directory would have locked its owner out

When halite refuses to use a file other accounts can reach, it prints the command
to run. For a directory that command was `chmod 600`, which removes the execute
bit — the one that permits traversal — so following it would have made the
directory unreachable by its own owner rather than private. It says `chmod 700`
for a directory now, and on Windows it carries the inheritance flags that a
directory's restriction needs and a file's does not.

### `halite-hub migrate` reports `user.present` with `groups:`

Salt's `remove_groups` defaults to true, so `groups:` there was an account's
complete supplementary set and anything unlisted was removed. Here it defaults to
false, so a membership added by hand survives — which means a tree relying on
Salt's pruning gets a run that prunes nothing and reports success, with no failure
to point at.

The audit used to say nothing, because it looked for what would not work rather
than for what would work differently. There is a category for that now,
`semantics`, at review severity, naming the file and the line. A declaration that
already states `remove_groups` is not reported, either way: that is a decision.

`docs/from-salt.md` item 5 no longer ends by telling the reader to grep their own
tree.

### The CA private key was unrestricted on Windows

`internal/pki` created its key directory with `MkdirAll(dir, 0o700)` and its
private keys with `OpenFile(path, …, 0o600)`. On Windows a file mode is the
read-only attribute and a directory mode is nothing at all, so the enrollment
CA's key — and the directory holding it — were reachable by any account on the
machine, while the package's own documentation said otherwise. Both go through
`internal/fileperm` now, which turns "no group, no other" into an access control
list granting the owner, SYSTEM and Administrators and nobody else.

No hub or node in this estate runs on Windows, so this was not a live exposure.
It also restricts a key directory that already existed, which `MkdirAll` never
did on any platform.

### `pkg.latest` said it had upgraded a package it installed

`pkg.latest` compares the newest available version against the installed one,
and for a package that is not installed the installed one is the empty string —
so the state installs it, which is right, and then reported "The following
packages would be upgraded". The change set was correct throughout, so nothing
reading changes could see the discrepancy.

It now keeps the two apart: "The following packages were installed: tree; and
these were upgraded: curl". Both still go to the package manager in one call.

### `timezone.system` never converged on a FreeBSD node with no `/var/db/zoneinfo`

FreeBSD copies the zone file to `/etc/localtime` instead of linking it, so the
zone's *name* lives only in `/var/db/zoneinfo` — which `tzsetup(8)` calls the
"saved name of the timezone file installed last". halite wrote that file only
where one already existed, on the reasoning that inventing a name record is
inventing a file nothing reads. True of Debian's `/etc/timezone`; false of this
one, which is not a cache of the answer but the answer.

So on any FreeBSD node whose image never ran `tzsetup` — every cloud image that
ships a UTC `/etc/localtime` — the zone was installed and nothing recorded which
one. Reading it back fell through to the abbreviation the process was running in,
`UTC`, which never equals a zone name like `Etc/UTC`: the state reported a change
and reinstalled the zone on every run, for ever. It writes the name record now.

Found by the new `timezone.system` conformance case on the fleet FreeBSD leg. The
hand-written live test passes and always did, because the container it runs in
has an `/etc/timezone`.

### `snap` and `reboot` have watched their mutating paths

`snap`'s install and remove, and `reboot`'s schedule and cancel, had never been
run against the real tools by anything automated — `reboot`'s because the second
gate it asks for was set nowhere. Both are now driven as root on the fleet Linux
leg, and both are `Hardware` rather than `Captured`. `pkg`'s note has also stopped
saying that pkgng "has not been driven at all", which it had been since the
eighty-two-state tranche: all four `pkg` states run against real pkg(8) on
FreeBSD 15.1.

Each note says which machine, which version, and what is still not covered:
snap's `refresh` and `purge`, pkgng's `upgrade`, FreeBSD's genuine `shutdown(8)`,
and macOS releases other than the runner's.

### One hundred and thirty-one state functions are held to the test-mode contract

Up from a hundred and eighteen, with one excused. The last thirteen — the
machine's hostname and time zone, a scheduled reboot, an AppArmor profile's
mode, a netplan document, a debconf answer, an apt repository, a jail,
`pkg.latest`, `pkg.purged` and both `snap` states — now have cases driven
against the real tools on a machine that is thrown away afterwards.

They were excused, all thirteen, by a sentence saying such a state "belongs to
a TestLive case on a disposable host". That sentence was written before the
live conformance suite existed and went on reading as a reason for cases to be
absent for another eighty of them. An excuse that has stopped being true is
worse than a long list.

The one that is left is `win_dacl.owner`: every runner available refused both
`Administrators` and `SYSTEM` as an owner, so no change can be staged for it.

### A conformance case's setup could not tell a refusal from a success

Fifteen live conformance cases apply a state before the case runs — installing
the package that `pkg.purged` then takes away, creating the group that
`group.absent` removes. Each checked the error and not the result, and a state
that runs and refuses returns no error. So a setup step that did not happen was
indistinguishable from one that did, and the harness then reported that the case
had nothing to change: a true sentence pointing at the case rather than at the
refusal. They carry the module's own comment now.

### `reboot`'s mutating tests had never run anywhere

`HALITE_REBOOT_LIVE=1` exists so that a test which schedules a real reboot
cannot be run by accident while running everything else. It worked, and nothing
had ever set it — so the test that schedules a shutdown and reads it back, and
the one that cancels it, had never run on any machine since they were written.

The `linux` fleet leg sets it now: a hosted runner is destroyed minutes later,
the reboot is scheduled two hours out, and on Linux the cancel is `shutdown -c`.
It stays unset on FreeBSD, where cancelling means finding the pid and sending it
TERM and the whole leg is one emulated machine. The leg also fails if a shutdown
is left pending, in both places one can be recorded.

### `firewall.absent` reported a removal on every run

It asked ufw to dry-run the delete and read the answer negatively — a change
happened unless ufw said "Could not delete non-existent rule". A dry run
never says that: it prints the ruleset that would result, and "Rules
updated" only when there is a rule to take out. So a tree carrying
`firewall.absent` reported a removal on every highstate, for ever, against a
rule already gone.

Only the prediction was wrong; every path that acts reads correctly, which
is why nothing had noticed. An operator met it as a highstate that never
settles with no failure to point at. It now asks `ufw show added`, which
answers directly whether ufw holds the rule.

### One hundred and eighteen state functions are held to the test-mode contract

Up from a hundred and fourteen. The four `firewall` states have cases against
a real `ufw`, and three of them never turn the firewall on: ufw edits its
stored rules whether or not it is active, so a rule for an unused high port is
enforced by nothing. The fourth enables it with both defaults set to allow, so
nothing is ever blocked, and puts the defaults back afterwards.

The `pf` provider stays uncovered on purpose, for a reason recorded with it:
its `SetDefault` refuses by design, so a case there would exercise `pfctl -e`
and nothing else, and enabling a packet filter on a host reached only over SSH
is not a trade to make for one line.

Fourteen states were left at that point, each with its own stated reason;
thirteen of them have cases now, above.

### `pip`'s `bin_env` works on Windows

Given a virtualenv directory it built `<env>/bin/pip`, and a Windows
virtualenv keeps its executables in `Scripts` and names them `.exe` — so
the directory form of that argument could not work there at all. It
resolves the platform's own layout now.

### The language managers report what they did in a sentence

`gem`, `npm` and `pip` opened four of their six answers with a bare package
name — "colorize would be installed." — where the converged answers already
said "Gem colorize is already installed." Operator wording only, and it is
also what SPEC 11.6 requires of a state's comment.

### One hundred and fourteen state functions are held to the test-mode contract

Up from a hundred and eight. The six language-manager states have cases, on
CI legs that have a network: `gem` against the system gem path, `npm` in a
project directory of the suite's own, and `pip` in a virtualenv it builds —
which is also how it avoids the refusal a modern Debian or Ubuntu gives to
`pip install` into the system Python.

Eighteen are left: four `firewall.*` and fourteen one-offs, each with its
own stated reason.

### `user` and `group` say which platforms they manage

They declared none, which means every platform, while Windows has no
account tool at all — so a Windows call reached the module and got "no
account management tool was found on this node (windows)" instead of a
refusal naming the platforms that work. They now declare Linux, FreeBSD and
macOS, which is what the code does.

### The Windows and macOS states are held to the test-mode contract

One hundred and eight of the hundred and thirty-two, up from a hundred.
Three of the four `win_dacl` states act on a path rather than on the
machine, so they run in the ordinary Windows job on every change; `win_task`, `win_service` and
`mac_defaults` change the machine and run on CI legs that are thrown away
afterwards — a new `windows` leg, and the `macos` leg, which had been left
without the variable the conformance suite asks for.

Twenty-three are left: six language managers, four `firewall.*`, and
thirteen one-offs each with its own stated reason.

### `acl.wipe` did not work on FreeBSD 14

`getfacl -s` arrived in FreeBSD 15, and on 14 it is not an option at all,
so `acl.wipe` failed on every path with `getfacl: illegal option -- s` —
on the platform that carries most of this estate. The knowledge was
already here: `aclExtendedMark` exists to answer the same question without
that flag, and carries twenty lines explaining why. The fix reached
`acl.is_extended` and not its sibling. It asks the same function now, and
an audit walks all 290 files in the package to make sure nothing passes
`-s` to `getfacl` again.

### Every state's comment reads as a sentence

SPEC 11.6 wants a state's comment to be a human sentence, and sixty-nine of
them opened with a lower-case English word — "the volume group was
removed.", "array md0 was stopped." An audit now walks the package and
holds all of them to it, rather than the conformance harness discovering one
module family at a time. Operator-visible wording only; no behaviour
changed.

### One hundred state functions are held to the test-mode contract

Up from eighty-eight. The twelve storage states have cases now, on storage
they make for themselves: LVM on loop devices, ZFS on a single file vdev,
and `mount` on `tmpfs` with its table pointed at a file of the suite's own,
so `/etc/fstab` is never touched.

Driven in the lab on Debian 13 and FreeBSD 14: 25 and 22 of 34 cases ran.
All six `lvm` cases against real loop devices, all four `zpool`/`zfs`
against a real pool, `mount` on both.

Thirty-two are left: nine Windows and macOS, six language managers, four
`firewall.*`, and thirteen one-offs each with its own stated reason.

### `dnf` could not install a package it had not already downloaded

`pkg.installed` defaults `refresh` to false, and the dnf provider turned
that into `dnf install -C` — `--cacheonly`, which forbids downloading the
packages and not merely refreshing the metadata. So on the RedHat family
the default path could not install anything not already in the local
cache, which on a fresh machine is anything at all. It passes `--refresh`
or nothing now, which is what `apt` has always done in its own vocabulary.

Found by driving `pkg.installed` through the conformance harness on a real
Rocky Linux 9. `dnf upgrade` had it too, and worse — an upgrade exists to
fetch newer packages.

### `nftables.flush` reported a change against an empty table

Flushing a table or a ruleset that already held no rules reported a change
every run, for ever, while the chain branch of the same function counted
first and converged. Both count now and say how many rules they removed.

### The test-mode contract is now checked on a real machine

Eighty-eight of the hundred and thirty-two state functions are held to SPEC
11.6's harness, up from fifty. The thirty-eight added here cannot be checked
anywhere but on a machine that can be broken — the harness applies a state
for real, twice, so a `pkg.installed` case installs a package on whoever ran
it. `TestLiveConformance*` drives them against a real system: accounts,
`/etc/hosts`, cron and at queues, packages, kernel modules, a kernel
parameter, systemd services, FreeBSD's `rc.conf`, and all sixteen
`iptables` and `nftables` functions inside a private network namespace.

Driven in the throwaway lab on Alpine, Debian 13, Rocky 9 and FreeBSD 14:
13, 17, 17 and 16 of 22 cases ran respectively, plus sixteen packet-filter
cases inside a namespace on each Linux row, and every skip says which
subsystem the machine lacks.

It asks for `HALITE_CONFORMANCE_LIVE=1` on top of `HALITE_SYSTEM_LIVE=1`.
The second variable is not ceremony: the first has been set by hand on real
machines to answer a question about one module, and this suite drives
package managers and the account database through four states each. The
throwaway lab and two CI legs set both; anything else gets a skip that says
which variable is missing.

### `grains.present` reported a change it could not make

On a node whose static grains file names the grain, `grains.present` wrote
the new value to `grains.d/99-runtime.yaml` — which `grains.Collect` merges
*before* the static file, per SPEC 14.2's "merged last so it can override".
The grain never changed and the state reported that it had, on every run:

    first:  role was set to web in .../grains.d/99-runtime.yaml.
    second: role was set to web in .../grains.d/99-runtime.yaml.

The first run still writes, having no way to know. The second reads back
its own file, finds what it wrote, sees the node still reporting the old
value, and refuses — naming both files, because which one to edit is the
operator's decision. `grains.absent` does the same for the null it writes.

Six comments in the `grains`, `beacon` and `schedule` states now open with
a capital, matching what their neighbours already did.

### Fifty state functions are held to the test-mode contract

Up from thirty-five. The fifteen that apply to the node's own
configuration have cases now — both `grains`, `environ.setenv`, both
halves of `beacon` and `schedule`, `event.send`, and all seven
`saltutil.sync_*` — and the eighty-two left all change the machine the
suite runs on.

`saltutil.sync_*` cannot tell whether a bundle differs without fetching
it, so its test mode reports a change either way. The harness holds that
claim rather than excusing it: a case saying "this one cannot know" must
show it not knowing, and the signature must declare the unreliability, so
the exemption cannot outlive the reason for it.

Separately, a `--test` guard on `environ.setval` and the `environ.setenv`
execution function turns out to have been held by no test at all. It has
one now; the guard was correct.

### `ssh_auth.present` could have emptied an authorized_keys file

Nothing would have caught it. Every test of `ssh_auth` and
`ssh_known_hosts` started from a file that did not exist, so no test had
another account's key to lose, and the conformance harness cannot see the
difference: a state that destroys the file once is perfectly idempotent
about it afterwards. The states were written to preserve the other entries
and no test held them to it.

No release shipped the bug — it was found by breaking the code on purpose
while writing conformance cases. Four tests now start from a populated
file and assert what survives: the other key, a comment line, a hashed
known_hosts entry, and for `absent`, that only the named entry went.

### Thirty-five state functions are held to the test-mode contract

Up from eighteen. The seventeen that had been listed as reachable and
unwritten now have cases: the five `test.*` fakes, `cmd.run`,
`cmd.script`, `cmd.wait`, `module.run`, `module.wait`,
`archive.extracted`, `x509.certificate_managed`, `git.latest`, and both
halves of `ssh_auth` and `ssh_known_hosts`.

Six of them needed the harness widened rather than a case written.
`cmd.wait` and `module.wait` do nothing unless a watch requisite fires,
and the `test.*` fakes return a fixed answer, so for them the contract is
that the answer does not depend on `--test` — and a `cmd.wait` that ran
its command anyway would run it under `--test` too. Both are now checked
against a path the command would create, so the state's own word for it is
not what is being trusted.

### `file.append` could not converge, and now does

    /etc/motd:
      file.append:
        - text: |
            Managed by halite

A YAML block scalar ends in a newline, and the comparison that decided what
was missing held lines without one, so the requested text was never found in
the file it had just been written to. Every run appended it again:

    after one run:  "first\nManaged by halite\n\n"
    after two runs: "first\nManaged by halite\n\nManaged by halite\n\n"

The file grew on every highstate and nothing reported it — the state said it
had made a change, which was true. Requested text is split into lines now.
The same fix covers `file.prepend` and both execution forms, because the
churn was reachable from `halite-node call` as well as from a state.

### Sixteen file states are now applied twice and checked

The SPEC 11.6 conformance harness applies a state for real, asserts that
`--test` changed nothing and predicted the same thing, and asserts the second
run converges. It covered seven functions of a hundred and thirty-two while
`internal/states` claimed every module passed it. Eighteen now do, including
all sixteen `file` states, and the other hundred and fourteen are listed
one by one with the reason — reachable and unwritten, needing the node's own
roots, or changing the machine the suite runs on. A new state with neither a
case nor a reason fails the build.

### Release archives carry what has and has not been demonstrated

`EVIDENCE.md` is in every archive: each module's evidence level, and for the
ones short of `hardware`, what nobody has watched. It is generated from the
same table `sys.evidence` and `doctor` answer from, so it cannot say
something the node in front of you would contradict — and
`docs/evidence.md` is the same page in the repository.

The release notes point at it instead of repeating a hand-written
disclosure. Nothing held the hand-written one to the code, and the table it
described had been left behind three times in the direction that matters —
arm64 Linux twice, macOS once, each a run that happened while the note
still said nobody had done it.

### Release archives, and a workflow that publishes them

`make dist` now assembles one archive per platform, 17 in all, including
tier 3: `halite-<version>-<os>-<arch>.tar.gz`, or `.zip` for Windows.
Each holds the licence, the three binaries, the example configuration
and the manual pages. Times, owners, modes and entry order are pinned, so the two
release builders produce the same bytes, and the archives are covered
by `SHA256SUMS` and by the build provenance.

On a `v*` tag, `release.yml` publishes a GitHub release with the
archives and `SHA256SUMS`, after the release gate, the two-builder
comparison and the attestation have passed. It first checks that every
file matches the compared manifest. `v0.*` and suffixed tags are marked
pre-release. 0.1.0 is the first it published.

### Builds from a Mac's default `make` now refuse instead of being stamped blank

macOS's `/usr/bin/make` is GNU make 3.81, which silently ignores the
Makefile's `!=` assignments. A Mac build came out with no version,
commit or source date, and `make install` saw empty install paths.
Build, release, dist, FIPS and install targets now stop with an
explanation. Use `bmake` or GNU make 4.0 or later, for example
`brew install make`, then run `gmake`. `make check` is unaffected.

Version stamps now use a fixed 12-character commit abbreviation, so the
same commit is stamped the same way in every clone. DIVERGENCE 5.154
and 5.155.

### Release builds carry verifiable provenance

`release.yml` now signs SLSA build provenance, keyless through Sigstore,
for exactly the binaries its two builders produced identically, and only
after the release gate passes. On a downloaded binary from that run:

    gh attestation verify halite-node-linux-amd64 --repo edlitmus/halite

The binaries are kept for three days as a workflow artifact. (0.1.0 is
the first release published this way, and it carries the detached
signatures of SPEC 4.3 as well; see the signing entry above.)

### `group.present`'s `members` works on FreeBSD and macOS

`members`, the complete list of a group's members, was broken in a
different way on each platform:

- **FreeBSD** refused it, because it looked for `gpasswd`, which
  FreeBSD doesn't have.
- **macOS** ignored it, and reported the list as already in place.
- **Linux** failed on every run for a group that was some account's
  primary group.

It now works on all three. The comparison covers the group's own
member list only; an account's primary group is set with
`user.present`'s `gid`. DIVERGENCE 5.152.

### `service` on macOS manages the console user's LaunchAgents

The launchd provider looked only in the system domain. For a
LaunchAgent running in a logged-in user's session, `service.status`
reported it as not running, `service.dead` would have reported it
already stopped, and `service.start` and `service.stop` failed. A label
the system domain doesn't have is now looked for in the console user's
`gui` domain, and started, stopped, enabled and disabled there.
LaunchDaemons are unaffected. Agents that aren't loaded, and other
users' sessions, are not covered. DIVERGENCE 5.150.

### `group.present` on macOS no longer leaves a broken group behind

On a Mac, asking `group.present` for a gid that another group already
had failed correctly. But it left a directory record for the group
behind, with no gid, and the next run reported that record as an
existing group. A failed create now removes the record it left. An
existing group record with no gid is reported as broken, with the
command that removes it. DIVERGENCE 5.148.

### Three audits no longer read a second checkout of the repository

A git worktree inside the repository — `.claude/worktrees/` is where Claude
Code puts one — is a whole second copy at another commit, and three audits
added this week walked into it. Two reported findings against code that is
not in this tree; a third compared every setting twice and logged a count
twice the real one. They skip it now, through
`internal/repotree.OtherCheckout`.

Nothing an operator runs is affected: these are audits that run in `make
check`.

### The migration guides describe `user.present`'s group change

`user.present` now leaves groups it was not asked about alone, and
`remove_groups: true` makes the list exact — **the opposite of Salt's
default**. That was in the generated module reference and in nothing a
migrating operator reads. Both `docs/from-salt.md` and
`docs/migrating-from-salt.md` now cover it, including why the default is
reversed: with Salt's, the first highstate after a migration strips every
hand-added membership on every host at once.

`halite-hub migrate` does **not** report this, and the guides say so
rather than implying the Step 0 audit catches everything.

`timezone.system`'s parameter documentation now names the macOS
restriction: the accepted zones there are `systemsetup`'s, which have no
`UTC` — use `GMT` — and none of the `backward` aliases such as
`US/Pacific`. `timezone.list_zones` says that its answer as root differs
from its answer unprivileged, and which is the superset.

### `user.present` no longer strips groups it was not asked about

On Linux and FreeBSD, any change to an account, such as a new shell,
also replaced its supplementary groups with the tree's `groups` list.
Every membership added by hand was removed. On macOS, a group was
never removed. On every platform, `groups` now means "the groups the
account must be in", and other memberships are left alone.

The new `remove_groups: true` option makes the list exact: the account
is removed from every group the tree does not name. It is off by
default, unlike Salt's. `remove_groups` with an empty `groups` list is
refused.

`user.info` on macOS no longer reports a group named `)`.
DIVERGENCE 5.138.

### `mac_shadow.set_password` no longer exposes the password in `ps`

The password was passed to `dscl` as a command-line argument, so any
local user could read it with `ps` while the call ran. It now goes to
`passwd(1)` on standard input. Two consequences for operators:

- A password that contains a line break or another control character,
  including a tab, is refused.
- Failures are detected from `passwd`'s output, because `passwd` exits
  0 even when it refuses.

The login keychain is still not updated, as before. DIVERGENCE 5.134.
### Documentation an operator acts on, audited against the code

Six claims in the reference were false. Each is fixed, and each is now
held by a test rather than by care.

- **`job_queue_depth` was documented as `100`.** The node uses `16`.
  `docs/configuration.md` is generated from the key table, so it printed
  the table's number faithfully and nothing compared the table to the
  program. `listen` was wrong the other way: declared `:4510`, which is
  the hub's and not the API's `:4511`.
- **`yaml_bool_11` was documented inverted.** It defaults to **on**, and
  `docs/from-salt.md` said `yes`, `no`, `on` and `off` were strings unless
  you turned it on. The setting you reach for after auditing a tree is
  `yaml_bool_11: false`. The reference also listed `y` and `n`, which the
  resolver deliberately does not match, because PyYAML does not either.
- **The `halite-node` manual page documented `state show`.** There is no
  such subcommand; it is `show_highstate`, `show_lowstate`, `show_top`,
  `show_sls` or `show_states`.
- **Two commands the command reference calls `works` do not run.**
  `halite-hub migrate --cmd-default-shell` is now
  `--no-cmd-default-shell`, and `halite-hub runner reactor.test` takes
  `tag=` and `data=` rather than `--tag` and `--data`.
- **Platform claims from before the macOS live leg.** Three pages still
  said the macOS code had been run on nothing. All seven `mac_*` modules
  are `hardware`, and the pages now point at `sys.evidence` on the node in
  front of you for the per-module answer.

### `sysrc` has been driven against the real `sysrc(8)`

Its evidence note claimed it read a real `rc.conf` through the real
`sysrc` on CI's FreeBSD runner. It did not: the test installs a recording
runner, so on that runner it ran beside a real `sysrc` and never called
it. The level went back to `Assumed`, which is what it always was.

A live test now drives the real tool against an `rc.conf` in a directory
the test owns, on FreeBSD's CI leg: `sysrc.set` writes the setting and
both the real `sysrc -n` and the file on disk are read to confirm it, a
dry run changes nothing, and `sysrc.absent` removes it. The module is
`hardware` on that run.

Nothing about the module changed. Its first run did find a defect, in the
test: the opening assertion expected `sysrc.get` to fail for a setting
that is not there, where it documents an empty string.
### `keys token delete`, and three files written more carefully

- **`halite-hub keys token delete <id>`** is new. Without it no command
  removed a bootstrap token's record, so every token ever minted stayed on
  the hub's disk — and `keys token list` on an autoscaling fleet, which is
  what tokens are for, grew until nobody read it. Prefer
  `keys token revoke`: a revoked token admits nothing and keeps the record
  of what it already admitted, which is what answers "what did this token
  let in". Delete says what it is forgetting.
- **The key store, the PKI store and a node's runtime configuration** each
  had their own copy of the atomic-write helper, and each copy had lost the
  same three things: the Windows access control list for a private mode,
  the Windows rename retry, and the directory sync after the rename. On
  Windows a record written `0600` was not private and a rename could fail
  against a concurrent reader. All three go through `internal/atomicfile`
  now, and a test refuses a fourth copy.
- **The render sandbox** leaked four file descriptors per failed start, on
  a path a typo in `render_sandbox_user` reaches: measured at exactly 4.0
  per attempt over 50 attempts. It leaks none now.
- **The render sandbox child** is ended when the agent stops rather than
  left to notice its input has gone.

Not changed, and recorded in plan.md: `internal/pki` restricts neither the
CA private key nor its directory by access control list on Windows, where
the mode it uses means nothing. No hub in this estate runs on Windows.

### `--root` now moves what it says it moves

`--root <dir>` is documented on all three binaries as the configuration
root. It moved the configuration file and its drop-in directory, and
nothing the configuration file describes: `pki_dir` and `policy`, whose
documented defaults are `<config root>/pki` and
`<config root>/policy.yaml`, were resolved against the root the binary was
built for.

So `halite-hub policy show --root /opt/staging` printed the **production**
policy, naming production's path in a line a reader scans past, and
`halite-hub keys list --root /opt/staging` reached for production's
enrollment CA. Both now resolve against the root the flag names.

`halite-hub ssh`'s roster had a second form of the same fault: it read a
configuration key named `root`, which the key table does not declare and
nothing sets, so it always fell through to the built-in path.

Settings that do not live under the configuration root — `state_dir`,
`cache_dir`, `log_dir`, the socket directory — are unchanged by `--root`,
as documented. Set them explicitly to relocate them.

### `hostname` on macOS keeps the name a Mac boots with

On a Mac, `hostname.system` and `hostname.set_hostname` wrote
`/etc/hostname`, a file macOS does not read, and then reported the node
as converged. The name did not survive a reboot. They now set the
`HostName` preference with `scutil`, which is the name `hostname(1)`
reports, and check that it took. `LocalHostName` and `ComputerName` are
not changed. DIVERGENCE 5.132.

### `apparmor.status` no longer says `tools: true` when no mode can change

`tools` is meant to answer "can a mode be changed on this node". It
said yes on a node where `aa-enforce`, `aa-complain` and `aa-disable`
all failed. On that node, two profiles were attached to one path (the
Edge profile Ubuntu ships and a second Edge profile), and the check
only knew the error messages from the last time this happened. It now
says yes only for the answer a working tool gives, and says no for
anything else.

- `tools_reason` now carries the tool's whole error, which includes
  the file names. Before, it carried only the first line, which does
  not always name them.
- When a mode change fails because the tools cannot read the profile
  tree, the error now says that the fault is not with the profile you
  named.

- `apparmor.enforce`, `apparmor.complain` and `apparmor.disable` now
  fail for a profile name that does not exist. Before, they returned
  success, because the `aa-*` tools exit 0 in that case. The
  `apparmor.mode` state always refused such a name.

halite does not remove the conflicting files. Removing them is the
operator's decision. DIVERGENCE 5.133.

### `timezone` on macOS, run for the first time

The macOS branch had never been run, and running it found four defects:

- `timezone.list_zones` failed on every Mac, because `/usr/share/zoneinfo`
  is a symlink there. Because of that, `timezone.system` passed an
  unknown zone to `systemsetup` instead of refusing it.
- `systemsetup -settimezone` exits before `/etc/localtime` is replaced,
  so for a moment the node has no zone file. The module now waits for
  the new link.
- `systemsetup` accepts fewer names than the tz tree has: no `UTC`, and
  no aliases such as `US/Pacific`. As root, `list_zones` now returns the
  tool's own list, so the state refuses those names itself.
- `set_zone` now includes `systemsetup`'s reason when it refuses.

A Mac cannot be set to `UTC` through `systemsetup`. Use `GMT`.
DIVERGENCE 5.131.
### `timeout: "900"` on cmd.run meant no timeout at all

A quoted number — which is what a template produces, since
`timeout: {{ pillar['deploy_timeout'] }}` is a string however the pillar
spelled it — failed `cmd.run`'s duration parse, and the error was
discarded. The deadline stayed unset, and an unset deadline is no deadline:
a state that asked for a bounded command got an unbounded one. The state
compiler accepted the same word in the same file.

One parser now, shared, accepting both `15m` and `900`, and a timeout that
cannot be read stops the command instead of quietly meaning nothing.

### The redactor did not cover halite's own map type

`ScrubValue` handled Go maps and slices and fell through on the ordered map
of the nine-type model — which is what a state's changes, a pillar
fragment, a grain set and a `--out json` report all are. Callers that
handed one over got it back unscrubbed, having called the right function.
Keys are scrubbed as well as values now.

### `halite-node doctor` printed through no redactor

The hub's has scrubbed since the pillar check learned to quote a
compilation error; the node's did not, and the node compiles its whole tree,
so it reaches more encrypted blocks than the hub. Both output paths are
scrubbed now. `halite-node doctor --out json` printed a pillar file's path
and its decryption error verbatim before this.

While there: `halite-hub doctor --out json` printed the table. The function
for it existed and was called from nowhere, so the flag was accepted and
ignored. It works now.

### `--test` was not read-only in the state layer either

Three more, from the other end of the same question the audit below asked.

**`check_cmd` ran during a dry run — and reported a failure that was not
there.** The generic form runs after the state, to validate what is now on
disk; under `--test` nothing was written, so it validated the state you
were asking to change. A `check_cmd: nginx -t` on the configuration you are
deploying *because* the running one is broken reported the dry run as a
failure, and so did a `visudo -c -f` on a file that does not exist yet. It
is skipped now, and the result says it was skipped rather than leaving a
clean `--test` to read as your check having passed.

**`git.latest` fetched under `--test`.** The comment said a fetch "changes
nothing in the working tree", which is true of the working tree and false
of the repository: measured against the real git, seven files under `.git`,
the remote-tracking ref moved, and a tag created that was not there before.
A dry run now resolves the commit with `git ls-remote`, which asks the same
question over the same network and writes nothing — so the prediction is
unchanged.

**`grains.absent` with `destructive` could not converge.** It deleted this
node's entry, masked the underlying value with a null, and then on the next
run deleted the mask, uncovered the value and masked it again: mask,
delete, mask, delete, for ever, reporting a change every time. It converges
on the second run now, and the null stays — removing it would uncover the
value you asked to be rid of.

### A nodegroup could hide an untrusted grain from the pillar rule

**Security.** A pillar top file may target only on trusted grains — a node
controls its own grains, so targeting pillar on an untrusted one lets a
node ask for another node's secrets. The rule was enforced by reading the
expression's text, and a nodegroup's expansion happens afterwards, inside
the compiler. `G@role:db` was refused; `N@dbservers`, defined as exactly
that, was not.

The negated form is the one to check your trees for. A pillar target
evaluates against the trusted grains alone, so an untrusted term is always
false and its negation is always true: a top file saying "everything
except the database hosts", written as a nodegroup, delivered the secret
**to the database hosts** and to everything else, silently.

The pillar compiler now asks the compiled target what it consults instead
of reading its text, so an expansion is covered by construction. Two
smaller faults went with it: a grain name that ended at `:` or a space, so
`not (G@fips_mode)` was refused as the grain `fips_mode)`; and the audit
record filing a grain-based delivery as a name match.

If you use nodegroups in a pillar top file, a compile will now tell you
which grains they rely on and refuse the ones that are not in
`pillar_trusted_grains`.

### Twenty-one functions that said they honoured `--test` and did not

`--test` must change nothing, and 271 execution functions carried that
promise with nothing checking it. Twenty-one were breaking it, and all of
them ran the real thing under a dry run:

- **Every mutating function in the language-manager modules** — `pip
  install` and `uninstall`, `npm install --global` and `uninstall`, `gem
  install` and `uninstall`, `cargo install` and `uninstall`, `go install`,
  `cpan -i`, `composer install` and `require`, `mvn`, and `virtualenv
  <path>`. A dry run installed the packages.
- **`pkg.purge`** and **`pkg.upgrade`**, which ran `pkg delete -y` and
  `pkg upgrade --yes` while `pkg.install` and `pkg.remove` checked
  properly.
- **`pkg.hold`** and **`pkg.unhold`**.
- **`service.force_reload`**, which reloaded or restarted the service.
- **The seven `saltutil.sync_*` functions**, which fetched extension
  bundles and declared that test mode did not apply to them — a
  combination the state modules have never been allowed.

Each now answers with what it would have done and runs nothing. The seven
`saltutil.sync_*` functions declare `unreliable`, which is what the state
form of the same operation has always said: what a sync would change
depends on what the file server has.

`kmod.load` and `kmod.remove` were the same fault and were found the same
way, on Linux: a dry run loaded or unloaded the kernel module. A FreeBSD
host cannot reach that code, so the audit that caught the other twenty-one
could only catch these two on a machine that runs modprobe. The guard is
in the helpers the states and the execution functions share, along with
the two that write the modules configuration.

An audit holds all 248 of them from now on. It calls every mutating
function twice, with and without `--test`, and compares what each run did
— and separately reads the source for the check — because neither
question answers on its own. It reaches 61 on a FreeBSD host and names the
187 it cannot: a module gated to another platform refuses before it runs
anything, so the audit is as broad as the machine it runs on.

A second guard refuses the combination the `saltutil` functions used: a
function that changes the system cannot declare that test mode does not
apply to it. Either it honours `--test`, or it cannot predict what it
would do, and both of those are answers.

Unchanged and worth knowing: `cmd.run` and its family do run under a dry
run. That is Salt's behaviour and it is what `onlyif`, `unless` and
`creates` are built on — a conditional that did not run during a test
would be answering about a machine nobody looked at.

### `schedule.add` is arbitrary code, and the schedule functions honour `--test`

Two fixes in the scheduling module, both found while asking what stops a
compromised hub scheduling work it may not send directly.

`schedule.add` and `schedule.modify` name the function a job will run, so
they can run anything the caller asks — a minute later. They now declare
`arbitrary_code`, which means SPEC 23.5 no longer grants them through a
`schedule.*` wildcard, and SPEC 25.6's recommended
`require_job_signature: [arbitrary_code, state]` now covers them. Without
that, scheduling `cmd.run` was a way round both controls.

And seven of the module's functions changed a running node's schedule
under `--test` while their signature said they honoured it: `add`,
`modify`, `delete`, and the four enable/disable pairs. They report what
they would do now. `run_job`, `save` and `reload` in the same file always
did check, which is how the claim came to be believed.

### Detached job signing

New: a node can be told to run nothing that an operator key did not sign.
The key is not the hub's — that is the whole mechanism — so a hub that has
been taken over can dispatch nothing such a node will act on. SPEC
section 25.6, and `require_job_signature` and `job_signer_keys` are read
at last rather than accepted and ignored.

```sh
halite-hub keys signer create ops     # prints the line for node.yaml
halite-hub run '*' state.apply --sign-key ~/signer-ops.key
```

`require_job_signature` takes `true`, `false`, or a list of function
classes: `arbitrary_code` (the functions a wildcard never grants, such as
`cmd.run`), `state` (applying a state, not rendering one), and `mutating`.
SPEC 25.6's recommendation, `[arbitrary_code, state]`, leaves read-only
functions unsigned so a node can still be asked what is wrong with it
without a signing step. A value this build cannot parse stops the node,
rather than leaving it quietly requiring nothing.

The signature covers the job's identifier, its target and target kind, the
function, the arguments, the environment and the expiry. **A node also
checks that it matches the signed target**, against its own ID, grains and
pillar: without that, a signature authorising a job for `web*` would be
equally good delivered to a database server. One consequence is a real
constraint — a nodegroup is resolved from the hub's configuration, so a
node cannot check it, and a signed job targeted that way is refused by
name.

It is ECDSA over SHA-256 in ASN.1 DER, the format `openssl dgst -sign`
produces, so a CI signer or a KMS can produce one without this program;
the exact bytes are written down in Operations. Keys are
`<name> <base64 DER>`, the same shape as `extension_trust_keys`.

Not covered, and said here rather than found later: orchestration is not
signed, no hardware token or KMS has produced a signature this build
accepted, and the bridged `signer` extension SPEC 25.6 mentions is not
built.

### A node that reconnects during a hub restart no longer loses pillar

`halite-node` probes its hub once to learn whether the hub compiles
pillar. If that probe failed because the hub was unreachable, the node
kept the error and returned it for every pillar read afterwards — for
ever, because the reconnect that would have retried skips the probe when
one is already attached. The window is the ordinary one: the probe happens
on reconnect, the usual reason to reconnect is that the hub restarted, and
the usual moment to probe is while it is still coming up.

The node looked healthy throughout. The stream reconnected, `test.ping`
answered, `doctor` passed, and only states and functions that read pillar
failed — with a message naming a moment minutes or days in the past.
Restarting the agent was the only cure.

The fetch is retried per read now, so a node recovers by itself and the
error an operator sees is the current one. A hub that turns out to compile
no pillar is also recognised late: the node says so once and compiles its
own tree, instead of reporting an error for ever because the question
could not be asked at startup.

### A node keeps its own record of what it was asked to do

New: an append-only, hash-chained local record on every node, of every
job it accepted, every job it refused, the outcome of each, every
extension bundle that changed, and the configuration in effect at each
start. `halite-node verify-evidence` checks it, `doctor` reports whether
it is being kept, and `evidence: false` turns it off. SPEC section 25.7.

It is the record an investigator has when the hub cannot be trusted. Each
entry carries the hash of the entry before it, so altering an entry, or
removing one from the middle, breaks every entry after it — and it is
written before the job runs, so a job that stopped the node is still in
the record.

**The job message now carries who asked.** A node was required to record
a job's principal and had never been told it: the hub has kept the
submitter on the job record all along and sent the node neither it nor
`on_behalf_of`. Both are on the wire now. The node records them as
*claimed*, because a node authenticates its hub and nothing behind it —
their value is that the hub's job cache holds the same two fields, so a
disagreement between the two records is a finding.

**What it does not do**, said plainly because it would be easy to assume
otherwise. Truncating the end of the chain is not detectable from the
file alone; the head hash in the command's output is what contradicts
that, and keeping it somewhere the node cannot reach is left to the
operator. Anything with root on the node can recompute the whole chain,
so this is evidence about a compromised hub rather than about a
compromised node. Agentless mode keeps no record at all — there is
nowhere durable to write on a machine whose staging directory is
discarded — and the hub's own record is the only one for an
`halite-hub ssh` job.

A failed append never fails the job: a node that would not run work it
could not record is a node whose full disk stops the highstate that
would have cleared the disk. The next record that is written says how
many were lost, `doctor` reports it, and two new metric families count
records written and records lost — one of them alerting on records not
appearing rather than on failures, since a record that has stopped being
written produces no signal of its own.

Three settings: `evidence`, `evidence_dir` and `evidence_max_bytes`. The
current segment is sealed at that size and a new one started; nothing
deletes a sealed segment, because a record the audited system prunes on
its own is not one to rely on.

### `service.enabled` reads the runlevel the machine boots to

On a sysvinit node halite asked `/etc/rc3.d` whether a service starts at
boot. Debian boots to runlevel 2, and `update-rc.d` places links from
the init script's own `Default-Start` header — so a service declaring
`Default-Start: 2` was reported as not starting at boot when it does,
and a `service.enabled` state rewrote its links and reported a change on
every run.

The runlevel is now read from `/etc/inittab`'s `initdefault`, falling
back to the runlevel the machine is in. Nothing changes for a service
whose script declares the usual `2 3 4 5`.

This is the first release in which the sysvinit provider has been run
against a real sysvinit at all; all four of the `service` module's
providers have now been driven on a machine that uses them.

### An extension's process limit bounds the account, and is applied only where it can

`RLIMIT_NPROC` is per account, not per process: the kernel counts every
process — on Linux every thread — that the account already has anywhere
on the machine. The default sandbox's limit of 32, applied to an
extension running as the agent's own identity, therefore bounded the
whole account rather than the extension, and killed extensions
intermittently on a busy node. It is what `internal/extpillar`'s
end-to-end test had been failing on for weeks.

The limit is now applied only to an extension with an account of its own
(`run_as`), where it means what it says. `sys.list_extensions`, and the
hub's `extension run`, report which of the two applies rather than
printing a number that is not in force. On Windows nothing changes: there it is a job
object, set by the host and enforced by the kernel.

### OpenRC is a provider of its own

`service` on Alpine, Gentoo or any other OpenRC machine used to be
driven by the sysvinit provider, because OpenRC keeps its init scripts
in /etc/init.d and that is what the sysvinit provider looks for. Half of
it worked. `start`, `stop` and `status` went through OpenRC's own
`service` shim; the boot state could not work at all, because
`service.enabled` reads `chkconfig` or `/etc/rc3.d` and `service.enable`
runs `update-rc.d`, none of which exist there.

There is an OpenRC provider now, asked before the sysvinit one. It
reads and writes runlevels through `rc-update`, and `service.disabled`
takes a service out of **every** runlevel it is in rather than out of
`default` alone — a service in `boot` starts at boot just as surely.

`pkg` on Alpine gained no features and some confidence: its apk provider
had never been run against a real apk, and now installs, reads back and
removes on a real Alpine.

### A FreeBSD service that rc.conf has not enabled now starts

`service.running` on FreeBSD reported a service started, reported a
change, and started nothing — on every run, for any service whose
`_enable` line rc.conf does not carry. An rc.d script with an rcvar
refuses a plain `start` until rc.conf says YES, and refuses it by
printing an explanation and exiting 0, so halite was told it had
worked. `service.dead` had the same hole in the other direction: it
reported a running service stopped and left it running.

halite now uses rc.subr's own `onestart`, `onestop`, `onerestart` and
`onereload` where `service <name> enabled` says the service is not
enabled. That is what the refusal itself tells an operator to use, and
it makes `service.running` mean on FreeBSD what it already meant
everywhere else: the service is running when the state has run, whatever
rc.conf says about boot. A tree that also wants it to survive a reboot
says `enable: true`, exactly as before.

### A restart on macOS waits for the service to come back

`service.restart` on a Mac reported a service restarted while it was
still down. `launchctl start` returns when the request is queued, and
launchd throttles a respawn — a job asked to start again within ten
seconds of its last spawn is held until that window passes. Measured on
a macOS 15 runner: the call returned in five milliseconds and the job
came back 10.03 seconds later, with `launchctl print` saying `state =
spawn scheduled` throughout.

An operator sees two changes. A restart, reload or `force_reload` of a
launchd job now **takes as long as launchd actually takes** — up to ten
seconds where it used to return at once — and a job that never comes
back is an error naming the throttle instead of a success. Nothing else
changes: the wait needs `launchctl print`, so a node that cannot read
launchd's spawn counter behaves exactly as before.

This is the first time any of the `service` module's launchd provider
has been run. sysvinit and openrc still have not been.

### The stderr an error carries keeps both ends

A dying extension's error carries what the extension wrote to stderr.
It kept the last twelve lines, on the stated grounds that this was
"enough for a Go runtime fatal error, which is the shape most likely to
be worth reading" — and it was the wrong end of exactly that shape. A
Go fatal prints its message and the crashing goroutine **first** and
then dumps every other goroutine, so the last twelve lines of a real
one are an idle `net/http` goroutine parked in `selectgo`: true, and
about nothing.

`internal/extpillar`'s end-to-end test has flaked for weeks with "the
extension exited without answering". It flaked three times after the
tail was added, and each time produced sixty columns of that parked
goroutine and no sign of what died.

The head is now kept whole, the tail rolls, and the lines that fell
between them are counted in the message rather than joined up silently
— two lines printed a thousand apart should not read as consecutive.

### The release gate passes

It refuses a release while any module that changes a machine as root has
never been run against the tool it drives. This morning it named
**eight**. It now names none:

> every module that changes a machine as root has been run against its
> tool

Six of the eight closed by being driven by hand on a real Mac under
`sudo`, and then gained a CI leg so that evidence stops being a run that
happened once on somebody's laptop. One, `mac_assistive`, was taken out
of the build — SIP keeps its writes unreachable without a manual grant
re-given on every rebuild, so it would have held the gate red forever
for no one's benefit.

The last was `mac_softwareupdate`, whose mutating surface is
`--download` alone because installing restarts the machine. It fetched
`Safari27.0SequoiaAuto-27.0` from Apple's real service on macOS 15.7.9,
and the machine reported the same version afterwards — which is the
claim the module is built around, a download not being an install.
DIVERGENCE 5.121.

No install path is demonstrated, on any platform, and none ever will be
here: the refusals say why by name.

### `acl.is_extended` works on FreeBSD 14 again, by not asking for a flag

`getfacl -s` was added in FreeBSD 15, and `acl.is_extended` passed it
unconditionally -- so on every FreeBSD 14 host it answered no path at
all, with `getfacl: illegal option -- s` naming a flag the operator
never wrote. DIVERGENCE 5.113.

`ls` marks a file whose ACL says more than its mode with a `+` after the
mode, from the same `acl_is_trivial_np(3)` the flag uses, on both
releases. Checked against `getfacl -s` on 15.1 across six states and
they agreed on all of them.

Three things came from the machines rather than from reasoning, and each
would have shipped as a defect:

- **Counting the entries does not work**, though it is the obvious
  substitute. A file whose `owner@` permissions were widened has the
  same three canonical entries a trivial file has and is extended.
- **`ls` does not carry the mark across a symlink, even under `-L`** --
  a link to an extended file lists unmarked. Following one resolves
  through `realpath` first, or every symlink would read as trivial.
- **Reading the ACL first for its error handling broke FreeBSD 15**,
  which had been passing: it reintroduced the NFSv4-only refusal into
  the one function that parses no entry and so must answer for either
  family. The lab caught that regression because it runs both releases.

### The macOS row: one module out, the rest under CI, and a limit of sixteen

`mac_assistive` is out of the build. Its writes go to a database System
Integrity Protection keeps readonly to every process without Full Disk
Access, root included, and the only way to demonstrate them is a person
granting that to the compiled test binary and doing it again on every
rebuild. That kept the release gate red on a module nobody intended to
close, which makes a gate a thing to explain rather than a thing to act
on. SPEC still names it and the build says where it went. DIVERGENCE
5.119.

The six modules that *were* driven on a real Mac had a different
problem: they were driven **by hand, once**. `fleet.yml` now has a macOS
leg, so they are driven as root on every change to them — on a hosted
runner, which is a machine whose state nobody depends on afterwards more
completely than any Mac somebody owns.

It found something on its first run. `RunAs` switches a child to another
account with that account's full supplementary group set, and **macOS
refuses more than sixteen**. The refusal arrives as `fork/exec
/usr/bin/defaults: invalid argument` — naming a binary that is present,
executable and innocent, with nothing in it about groups. A personal
Mac's account is in a handful of groups; the runner's was in seventeen,
one over. DIVERGENCE 5.120.

The release gate is down to one module.

### The lab grew a FreeBSD row, and it found something on its first boot

FreeBSD became tier 1 and had exactly two machines: the development host
and a CI leg that is an emulated VM. Neither is a plain FreeBSD machine
somebody else installed, and the development host in particular makes
every FreeBSD leg feel covered. The lab now raises FreeBSD 14 and 15 on
demand alongside its seven Linux rows.

Vultr does not run cloud-init on BSD images, so those rows boot from a
Vultr startup script instead — base64 per the API, which the provider
does not do for you. It fires earlier in boot than cloud-init does, early
enough that `/etc/os-release` has not been written yet. And root's login
shell there is tcsh, which has no leading-assignment syntax, so the
bootstrap moves it to `/bin/sh` rather than teaching the lab's driver to
quote for two shells.

The first boot found **DIVERGENCE 5.113**: `getfacl -s` was added in
FreeBSD 15, and `acl.is_extended` passes it unconditionally. On every
FreeBSD 14 host it answers no path at all — `getfacl: illegal option --
s`, naming a flag the operator never wrote. The comment beside the call
said the behaviour was verified live, and it had been, on a machine
running 15. So did CI. The row that earned its keep was the one running
the version nothing else in this estate runs.

That defect is recorded, not yet fixed.

### A snap state that could never have settled

The snap module had never been run against a real snapd; its test
fixtures were written from the documented output rather than captured
from a machine. Two Ubuntu hosts settled it in an hour, and the
documentation is wrong about the thing that matters.

`snap list` **shortens a long channel**, printing a prefix and an
ellipsis where the channel should be — and the flag that exists to keep
its output plain does not stop it, nor is there any way to ask for the
whole value. On one host the channel read as `5.0/stable/…` where it is
really `5.0/stable/ubuntu-22.04`.

The state that keeps a snap on a channel compares what a tree asks for
against what that table reports. Those could never match for a channel
long enough to be shortened, so the state would have refreshed the snap
on **every run**, reporting a change every time, on a machine already in
exactly the state asked for. A state that cannot settle is worse than
one that fails: the run is green, the change is reported, and the
machine was right before and after.

The channel is now read from a command that prints it whole, for the
snaps that need it and no others. A snap whose channel cannot be
resolved keeps the shortened value rather than gaining an invented one —
a wrong answer that looks complete is worse than one that visibly is not.

The live test checks each channel against what snapd itself reports
rather than against this build's own reader, so the two cannot agree by
sharing a mistake. Installing and removing snaps is still untested and
recorded as such: it pulls from the store, and removal can take data
with it, which is not something to do on an unattended machine.

### A dying extension's reason lost to a race between its own pipes

An extension that fails writes the reason to stderr and exits, and the
host's error now carries that reason rather than only "the extension
exited without answering". It carried it *usually*: stdout and stderr
are two pipes read by two goroutines, with nothing ordering them
against each other, so the EOF on stdout could be seen before the
reason had been scanned. The error was then built from an empty tail —
the same diagnosis-free message the tail was added to replace, arriving
by a race instead of by omission. The FIPS leg caught it the day it
merged.

The error now waits for the stderr drain to finish before it is built,
bounded in case something the extension spawned inherited the pipe.
The test that flaked still passes whenever the scheduler is kind, so it
is not the one guarding this: the extension gained a death that closes
stdout *first* and writes its reason afterwards, which makes the losing
order the only order.


### The estate's tree, from 27 errors to none

Continuing the exercise above. The tree compiles.

The last three were `saltutil.sync_all` written as a state, and they were
recorded as the one thing in the exercise that was a decision rather than
a gap: `sync_all` ships Python to a node for the node to import, and this
build's extensions are signed and pinned, so there was no step for it to
name.

That is true about Salt and was never true here. SPEC 24.5 maps those
names onto fetching signed bundles, and the execution functions have done
exactly that all along; only the state form was missing. The refusal
described the tool being replaced rather than the thing replacing it, and
it survived into three documents and a pull request before anyone asked
whether the error could at least be a warning.

It could have been, and it would still have been wrong. The estate hangs
an `onchanges` on that state, and a state that is accepted and does
nothing reports no change -- so the requisite never fires and a tree
whose extensions are fetched when their definition changes quietly stops
fetching them. The states are built instead, one per kind, each calling
the execution function that was already there.

**`x509` was spelled wrong throughout.** Salt has two x509 modules and
the newer wins by default, so a tree is written against v2: `algo` and
`keysize`, not the `algorithm`, `bits` and `curve` this had invented, and
the extensions in OpenSSL's own one-line form — `basicConstraints:
"critical, CA:false"` and its like. There is no required key argument
either, so a state naming only `signing_private_key` was refused for
missing one it did not need. `pathlen` was being ignored outright: every
CA came out able to sign leaves only, whatever the tree asked for.

The `tls` module keeps `bits`, because Salt's `tls` takes `bits` and is
RSA only. Two modules, two spellings, both Salt's; sharing one parameter
set between them would have fixed one by breaking the other.

**Six state arguments an estate writes were absent**: `git.latest`'s
`fetch_tags`, `archive.extracted`'s `user`, `group` and `keep_source`,
`cmd.run`'s `bg`, and `file.recurse`'s `template`. `file.rename` did not
exist at all. Two are worth naming for the shape of them: `keep_source`
is about the cache rather than the archive, so implementing it the
obvious way would have deleted the tree's own tarball; and
`file.recurse`'s template has to be compared *rendered*, or the state
rewrites the file for ever and never converges.

**A node named itself by the short hostname.** SPEC 7.2 puts the fully
qualified domain name at step 5 and the hostname at step 6, and step 5
was not implemented — so every Linux node halite enrolled took the short
name, where Salt's takes the FQDN. A tree that splits the id on a dot
failed, which had been written off as a lab artefact and was not one.

Three defects were hiding behind that single line, because the file
stopped there and nothing past it had ever compiled: `dnsutil.a` should
have been `dnsutil.A` (and answered with the wrong address family),
sequences could not be compared at all — so `{% if
grains['saltversioninfo'] >= [2016, 3] %}` failed — and `host.present`
took one address where Salt takes a list.

**`kmod` is built**, seven execution functions and both states, for the
CIS controls an estate uses to unload the uncommon network protocols.
SPEC names no such module, which had been the reason not to build one.

**`kmod` is built**, seven execution functions and both states, for the
CIS controls an estate uses to unload the uncommon network protocols.
SPEC names no such module, which had been the reason not to build one.
It reads `/proc/modules` rather than parsing `lsmod`, which is a
formatter over that same file, and unloads with `modprobe -r` rather than
`rmmod`, which refuses a module with dependants and leaves them loaded.
Compared against the Salt on the reference host function for function:
the same 94 loaded modules and the same 1440 available. The one
difference found is Salt's -- it normalises hyphens for loadable modules
and not for built-in ones, so `check_available` disagrees with itself
about a module the kernel treats as one name.

**`dnsutil.hosts_file` was invented.** Salt's three are `parse_hosts`,
`hosts_append` and `hosts_remove`; there has never been a `hosts_file`.
The same defect as the lower-case `dnsutil.a` above -- a name no tree can
call.

**Two diagnostics were wrong rather than missing.** One bad argument
produced two errors, the second of them a false "is required" that sent
the reader after an argument already present — in a binder every module
shares. And a planned ownership change reported one shape for a file that
existed and another for one that did not.

The lesson, recorded in DIVERGENCE 5.94: **a fixed error is not a closed
error until the line after it has compiled.** The count went up once, 5
to 8, and that was the exercise working.

### Compiling the estate's own tree, and the three defects it found

Working through the inventory 5.84 left — the estate's real 603-file
tree, compiling with 33 errors — turned three of its rows into defects.

**`slspath` was the SLS name, not the directory.** Salt's is "the
directory containing the current sls"; this gave the SLS name with dots
turned to slashes, which is the directory only for an `init.sls`. The
tree's own `{% from slspath ~ "/map.jinja" import users %}` therefore
looked for `base/users/sudo/map.jinja` rather than
`base/users/map.jinja`. That is the `init.sls` distinction of the
relative include in a second place, which is the finding rather than the
fix. Six variables were wrong or missing, including `tpldir` and
`tplfile` being absolute paths where Salt's are relative to the file
root — a tree interpolating either wrote a path no other node would
have.

**`import_yaml` did not exist**, and being a tag its absence is a parse
error: the whole file fails, and with it everything importing that file.
Three report errors were one missing tag. It parses rather than renders,
so a `{%` inside a YAML value stays text, and `import_json` decodes with
`UseNumber` so a formula's `port: 443` does not become `443.0`.

**`user.present` had none of the password-ageing arguments** —
`mindays`, `maxdays`, `warndays`, `inactdays`, `expire` — which are how
a hardened estate states its password policy per account. Eleven errors
were those names. They read from the shadow file rather than `chage -l`,
whose dates are locale-dependent; they are held as pointers, because
chage reads 0 as "immediately" and -1 as "never" and a plain integer
cannot tell either from "unmentioned"; and FreeBSD refuses them by name
rather than accepting and applying nothing, since its policy lives in
login.conf keyed by login class. `unique` and `enforce_password` came
with them.

Four more arguments came out of the same pass: `file.replace`'s
`ignore_if_missing`, `group.present`'s `system` and `members`,
`pkg.installed`'s `allow_updates`, and `file.managed`'s `skip_verify`
and `keep_source`. Two of those have a sharp edge worth naming —
`members` is the *whole* list rather than an addition, so getting it
wrong leaves an account in a privileged group the tree had just been
edited to empty; and `allow_updates` treats a version it cannot order as
*not* satisfying the pin, since answering otherwise leaves a pinned
package uninstalled.

One error was not a defect. The node had no static grains: the estate
keeps forty in `/etc/salt/grains` and halite reads `/etc/halite/grains`.
Copying it across is the migration step — worth recording because the
failure surfaced as `first.split is undefined` inside a `map.jinja`,
four frames from the absent grain.

`defaults.merge` is in place, which is the whole of it: every formula's
map.jinja does `{% do salt['defaults.merge'](defaults, lookup) %}` and
discards the return, so a copy-returning merge leaves the defaults
unmerged with no error anywhere.

The tuple unpack was not a defect: this node's id is `ref-salt1` where
Salt's is the fully-qualified name, so `id.split('.', 1)` yields one
element and the tree assumes an FQDN. The message now names the count it
got rather than only the count it wanted.

A bare requisite naming an ID that several modules declare now depends
on all of them, as Salt's does. Writing several states under one ID is
ordinary Salt — an archive fetched by `cmd.run` and unpacked by
`archive.extracted` under one name — and this refused it as ambiguous.
The reasoning was sound and the conclusion was not: the answer is not one
of them, it is all of them. Confirmed by applying the same declaration
under Salt with only the second chunk failing, which blocked the
dependent.

The tree went from 42 errors to 7, then to 29 — because `defaults.merge`
let `shared/salt/*.sls` compile past its map.jinja for the first time
and reach its own — and now to 27. Each layer that starts compiling
exposes the next.

### `pillar items` printed every secret in clear

The cloud grains and the AWS Secrets Manager pillar were both written
against APIs that only answer from inside EC2, and neither had been run
there. A node that is an EC2 instance settled both.

**The credential exclusion is real, and so is what it excludes.** On this
instance, with a live instance role, Salt's metadata grain carries 24
keys including `identity-credentials`, and its `iam` subtree holds
`security-credentials` — the instance's own access key, secret key and
session token, as grains. halite excludes exactly those two paths; the
other 22 keys are byte-identical.

**The secrets pillar works end to end as a signed extension**, reading
six real secrets over SigV4 with the instance role and producing an
`aws_secrets` tree whose 27 paths match Salt's own Python module.

**But the values differed, and that is the defect.** Salt returned
`**********` for every secret — `REDACT_PLACEHOLDER`, applied at exactly
the `pillar.items`, `pillar.item` and `pillar.get` boundaries — and
halite printed them all in clear, to the terminal and to whatever
scrollback or CI log the output reached afterwards.

The machinery was already there: the redactor exists, already learns
every pillar value, already uses the identical placeholder, and a test
already asserts `state apply` redacts a decrypted pillar. It was wired to
the log sink and not to the one command whose purpose is to print the
pillar.

The rule is Salt's and it is narrower than "mask everything": every
non-empty string leaf is replaced; numbers, booleans, nulls and empty
strings pass through; keys are never touched. That keeps what the command
is mostly for — a state that cannot find `foxpass:api_key` is debugged by
seeing the key exist, not by reading it. Leaf by leaf against the Salt on
the same host, the two agree on all 81 leaves they share.

`--reveal` prints values, and Salt has no equivalent. The reason to have
one is that an operator who cannot check a value will reach for something
worse; having to ask is the point, since it makes the disclosure
deliberate and the safe path the default.
### The one extension this project ships ran unbounded

Found while it was being run against real AWS for the first time, by
reading it rather than by anything failing.

`cmd/halite-ext-aws-secrets` did not call `ext.Confine()`. The resource
limits of SPEC 24.3 are applied by the child to itself -- `setrlimit`
bounds the calling process, so a host cannot set a child's without
setting its own, and names them in the environment instead. An extension
that does not apply them runs with none, while `sys.list_extensions`
reports cpu, open-file and process limits as being in force. A limit
reported and not applied is worse than one nobody claimed, because
somebody reads it and stops worrying.

The two test extensions call it and the generated skeleton emits it. The
one actually shipped was the only one nobody had cause to read, and
nothing checked -- a host cannot check it, which is the nature of the
arrangement. There is a source audit for it now.

Two things came with the fix. The extension refuses to start when the
network was not granted, naming the manifest declaration, rather than
failing later as a connection that timed out against a link-local
address. And the Python example applies the limits too: it is the
reference for an author working outside Go, and one that skipped the
child's half of the sandbox would teach that the half does not exist.

### The protocol, as a published interface

The last change closed the conformance gap and left one item: `protocol:
1` had no compatibility policy. Nothing said what could change inside
version 1, what forced a version 2, or what a host did with a version it
did not speak. That was a private matter for exactly as long as this
project was the only implementer -- which, after four changes whose
purpose was to stop being that, it is not.

SPEC 24.7 is the policy. SPEC 24.2 now carries the framing it always
described in prose: four bytes of unsigned big-endian length, one JSON
object, 16 MiB, stdout is the protocol, exactly one `result` per `call`,
and a table of which side sends which frame.

**The property it rests on was true by accident.** Every implementation
here ignores a field it does not recognise -- which is what makes a
field addable at all -- and it is true because `encoding/json` ignores
unknown fields by default, not because anybody decided it. This
project's habits run the other way, and somebody reaching for
`DisallowUnknownFields` in the frame decoder would be following the
house style. It would make every additive change a breaking one,
silently, for every extension already written. There are tests on it
now, saying why.

The asymmetry is deliberate: an unknown *field* is ignored, an unknown
*frame kind* is refused. A receiver that skipped a kind it did not know
would also skip a misspelt one, leaving the sender waiting for an answer
to a frame that was silently dropped.

`extensions verify` gained a fourteenth rule for it, both shipped
extensions pass, and there is a fixture that fails it.

### A conformance harness for extensions

The last two changes left the same thing open: an extension written in
another language was checked against a page of documentation and against
whatever the host happened to complain about. Neither is being checked.
A host is written to run extensions rather than diagnose them, and its
complaints surface a long way from their cause -- a parameter type sent
as a number is refused at the decoder, reported as an extension with no
functions, and noticed as a pillar source that does not provide
`ext_pillar`.

`halite-hub extensions verify <path>` drives a candidate through the
protocol: a good call, a call that cannot succeed, a version it should
refuse, a shutdown it should honour. Thirteen rules, each reported by
name with what happened and why the rule is there. It exits non-zero on
a failure, so it belongs in whatever builds the extension.

It speaks the wire directly rather than through the host's pool, because
it has to send frames a host never would and has to read a malformed
answer well enough to describe it. And a skip is never a quiet pass:
every rule it could not establish says so, and the summary says out loud
that a skip is not a pass.

A fixture breaks one rule at a time and there is a test per rule against
the extension that breaks it -- a harness only ever run against
conforming extensions establishes nothing, because every check would
pass with its body deleted. Both extensions in this tree are held to it
by a test, since an example that has stopped conforming teaches the
wrong thing to everyone who copies it.

Two defects of its own. `verify` inherited the development loop's
sixty-second timeout, which made a run against an extension that hangs
take over two minutes instead of twenty seconds. And a read that timed
out left a goroutine holding the stream, so a second read would have
raced it -- unreachable today, and a latent race that is unreachable by
inspection is one the next check reintroduces.

A third turned up in the ledger itself. This entry and the grains
differential were written at the same time on different branches and
both claimed the same section number; the files do not touch, so the
merge was clean, and the citation check reads headings into a map, so
the duplicate was invisible. The whole suite passed with two sections
numbered 5.82. That is the ledger's own failure mode -- it is
append-only, so two changes in flight always want the same number -- and
the numbers are checked for being unique and ascending now.

### A relative include in an `init.sls` resolved one level too high

A hub and a node, both `-fips` artifacts on arm64, compiling this
estate's real 603-file tree — the round trip SPEC 27.1's Linux arm64 row
had never had. It found a compiler defect no test had reached.

`base/cleanup/init.sls` opens `include: [.filebeat, .sophos, .datadog]`,
and Salt resolves a leading dot against the **package**. Two files share
the SLS name `base.cleanup`: `base/cleanup.sls`, where `.datadog` is a
sibling, and `base/cleanup/init.sls`, where it is a child — because an
`init.sls` is its directory rather than a file inside one. Salt appends
an implicit `init` component before counting the dots back.

`resolveRelative` knew only the sibling rule, in `internal/state` and
again in `internal/pillar`, so every relative include in every
`init.sls` resolved one level too high. Here that surfaced as eleven
`sls "base.datadog" was not found` errors — and "not found" is the lucky
outcome. Where a file of that name also exists at the parent level, and
in a tree carrying both `base/init.sls` and `base/cleanup/init.sls` that
is ordinary, the wrong file is included, it compiles, and nothing says
so.

Every test used flat `.sls` files, where the two rules agree. The
fixtures were not wrong; they never contained the arrangement that tells
the rules apart. Climbing above the root is now an error rather than a
silent top-level name.

With it fixed the tree compiles 42 errors down to 33, and those are an
inventory rather than a defect: 13 unimplemented state arguments, 4
template imports the environment does not serve, 2 unbuilt state modules
(`kmod`, `saltutil`), 2 template gaps (`import_yaml`, sequence
unpacking), one pillar key from an `ext_pillar` the lab hub does not
configure.

Three more refusals in that inventory are now built, and they were three
different problems rather than one: `user.present`'s `gid` takes a group
name and resolves it as Salt's does; `mount.mounted`'s `opts` takes a
list as well as a comma-separated string; and `cmd.run`'s `shell` takes
both spellings, since they do not overlap — a boolean is SPEC 15.2's
opt-in and a path is Salt's `shell: /bin/bash`, which opts in and names
the interpreter. The named shell is the one that runs the line, not
merely an accepted argument. The tree now compiles 30 errors, from 42.

**And the default now follows Salt as well**, which answers SPEC 33's
third open question. `cmd.run` with no `shell` argument runs through a
shell; `cmd_default_shell: false` takes an argument vector and is the
hardened setting.

The security argument for the old inversion is not withdrawn — Salt's
shell default is the root of most of its injection findings, and an
argument vector cannot be reinterpreted because there is no shell to
re-read it. What the inversion cost was a migration that could not
start: every `cmd.run` in an existing tree is a shell line, and reading
them all as program names fails loudly at best and, where a program of
that name exists, quietly runs the wrong one. This estate had already
set `cmd_default_shell: true` fleet-wide, which is a default carrying
its own override.

So the order is reversed, not the reasoning: migrate on Salt's default,
convert the call sites, then take `cmd_default_shell: false`. The audit
flag is now `--no-cmd-default-shell`, and it still counts the shell
lines it does not list.

### The grains were never compared to Salt, and thirteen were wrong

SPEC 31 makes the Salt differential the primary correctness gate, and it
compares the **low state** a tree compiles to. It has never compared a
**grain** — which is the other half of what a tree reads, because every
`{% if grains[...] %}` in an estate is a branch the differential cannot
see.

A host with both installed settled it. Of the 53 grains Salt 3007.1 and
this build have in common, **17 disagreed and 13 were defects here**:

- **`osarch` was the CPU's name, not the package architecture.** These
  are two grains because they are two questions, and Debian answers
  `arm64` where uname answers `aarch64`, `amd64` where uname says
  `x86_64`. So this was wrong on the x86 estate too, and always had
  been: `pkg.installed` against a tree that pins an architecture was
  comparing with a string dpkg never prints.
- **`systemd:version` was the process name.** It read `/proc/1/comm`,
  which holds `systemd` because that is what the program is called, so
  the grain answered `"systemd"` when asked its version — on every Linux
  host, for as long as it has existed — and `features` was always empty.
- **`dns` read the stub resolver.** On a host running systemd-resolved,
  `/etc/resolv.conf` names one nameserver: `127.0.0.53`, the resolver
  itself. Every host in such a fleet reported the same loopback address
  and none reported a server anybody configured. The real upstreams are
  in `/run/systemd/resolve/resolv.conf`, which is now preferred.
- **`kernelparams` could not hold a command line.** It was a mapping,
  and parameters repeat — `console=tty1 console=ttyS0` is how a cloud
  image asks for both consoles. Keyed by name the second replaced the
  first, so a host booting with twelve parameters reported ten. It is a
  sequence of pairs now, which is also the shape a tree carried over
  from Salt is written against.
- **`osmajorrelease` was a string**, which is the wrong type for
  `{% if grains['osmajorrelease'] >= 22 %}`; **`osfinger`** said
  `Ubuntu-22` where a tree matches `Ubuntu-22.04`; **`locale_info`**
  reported the codeset as part of the language; **`ipv4`** and `ipv6`
  came out in interface order rather than sorted; **`disks`** repeated
  every device that was also in `ssds`; **`virtual`** called AWS Nitro
  `kvm`; and `cpu_model` and `hwaddr_interfaces['lo']` were empty where
  Salt names them.

Every one of these was covered by a test that passed. The tests assert
that a key *exists*, or that `systemd` is a *mapping* — none looks at a
value. That is the same lesson as the `pf` fixture, one level up, with
the reference implementation in place of the tool. The new tests assert
values, and each was checked by reintroducing the defect it covers and
watching it fail. One did not fail: the first `systemd` test called the
parser directly, and the parser had never been the broken half.

Two differences are deliberate and remain. Salt splits each parameter on
every `=` and keeps the value only when there are exactly two fields, so
it reports `root=UUID=…` as `root` with no value; copying that would
mean losing the root filesystem's identity to reproduce a defect. And
`ssds` is ordered here and arbitrary there.

### What a FIPS kernel, an arm64 CPU and a `noexec` mount established

One host answered five claims this project had made about machines of a
different shape: Ubuntu 22.04 on arm64, a kernel in FIPS mode, `/tmp`
and `/var/tmp` mounted `noexec` on their own partitions, and systemd,
netplan and apparmor-utils each one major line older than anything the
evidence notes had been captured on.

**The `-fips` artifacts ran for the first time anywhere.** They build,
report their module, pass their self-tests, and `doctor`'s FIPS
consistency check reached the branch that had never had a kernel saying
yes — a compliant kernel under a build that is not one, which reads as
compliant and is not. It was right, and needed no change; what it
lacked was a witness.

**The agentless `noexec` refusal was demonstrated.** A hardened host
mounts `/var/tmp` `noexec`, which is where the pushed binary is cached,
and the probe that refuses such a target had only ever been tested
against a stand-in told to exit 126. Against a real one it is refused
with a real 126, and the message names the directory, `noexec` and
`thin_dir`. The test does not stay on that host: a tmpfs mounted
`noexec` inside an unprivileged mount namespace reproduces it exactly,
with a control case on the identical directory mounted without it.

**PKCS#12 does not work on a FIPS host, in either direction**, and that
one is in a module rather than a test. Its MAC is keyed by PKCS12KDF,
which is not an approved derivation and is absent from OpenSSL 3's FIPS
provider, so such a host can neither build the MAC nor verify one — not
even on a bundle it wrote itself. Underneath it is a second refusal:
PBKDF2 there enforces a minimum key length, so a short passphrase comes
back as an `invalid key length`, which reads like the caller's fault.
Neither message says FIPS, which was the whole problem. Adding `-nomac`
behind the operator's back is not the answer — the MAC is what detects
an altered bundle — so both functions refuse and explain, and name the
option that proceeds anyway: `mac: false` when writing,
`verify_mac: false` when reading, both defaulting to on.

**GnuPG cannot encrypt on a FIPS host.** libgcrypt refuses the cipher
GnuPG picks from a recipient key's preferences and gpg aborts. That is
not halite's defect and not in halite's path — SPEC 12.6's renderer only
*decrypts* — but it was in four test fixtures, which now force an
approved cipher and so prove the renderer works there instead of
skipping. Underneath it was a real defect: `internal/render` generated a
fresh OpenPGP key per test, two minutes each on this machine, and ran
past Go's ten-minute package timeout — failing the suite with a timeout
that says nothing about gpg. One keyring per package now, under a
deadline, so a machine where gpg cannot be driven skips with a reason.
### A loop for writing an extension

The previous change made an extension writable from outside this
repository. It did not make one pleasant to write: seeing whether a
change worked meant building, bundling, signing, publishing under
`_ext/`, syncing, and restarting the hub. Six steps for a one-line
change is where an author stops iterating and starts guessing.

`halite-hub extensions run <path> [<function>]` starts the file where it
lies. No bundle, no signature, no cache, no restart. The result goes to
stdout so it pipes; the handshake, the `log`, `progress` and `event`
frames, and whatever the extension wrote to stderr go to stderr so you
can watch it. It is deliberately not a path to production — it verifies
nothing about where the file came from, and says so every time.

It reports what the handshake got wrong, which is where the mistakes
that surface furthest from their cause live: a version nobody set, a
kind this build does not have, a parameter with no type. And
`--sandbox` applies the confinement a node would, with `--declare`
saying what it grants — because an extension that has only ever been run
without a sandbox is an extension nobody has tested, and one that
declares more than was granted is told so by name.

Using it turned up two things. A bare path was looked up on `PATH`, so
`extensions run myext` went hunting through `/usr/bin` for a file in the
working directory; it is a path now, checked for existing, for not being
a directory, and for carrying the execute bit a checked-out bundle may
not have. And the flag audit was reading two usage texts out of a
hand-written list, so a flag documented in any other subcommand's text
was reported as undocumented — a failure in the check rather than the
program. It reads the same map the program itself uses now.

### Anyone can write an extension now

The previous change made the AWS Secrets Manager pillar an extension
rather than a built-in, and left one thing undone that undercut most of
the point: the helper it was written against was `internal/bridge`, so
an extension outside this repository had to implement the protocol by
hand. SPEC 24.1's whole argument is that a site adds what it needs
without rebuilding anything, and a model only its maintainers can use is
a model with one user.

`github.com/edlitmus/halite/ext` is the half of the protocol an author
needs, and the first package here that is not `internal`. The host keeps
the process pool, the sandbox and the store, because none of that is an
author's business. An extension's module graph is halite and nothing
else, and one package of it links.

**The bridge skeleton generator was emitting code nobody could
compile.** `migrate --bridge-skeleton` is what a formula carrying custom
Python is offered: it reads each module and writes a Go bridge with the
signatures filled in. Every one imported `internal/bridge`, so the tool
whose entire purpose is to bootstrap a port produced a file that builds
only inside this repository — where nobody porting a formula is working.
Nobody chose that; the generator's tests check the text it writes, and
nothing had ever built one from outside. Something does now.

**And a Python extension, because the claim needed testing.** "The
protocol is JSON over stdio and needs no Go" is easy to say and easy to
be wrong about. `contrib/extensions/python/example_pillar.py` implements
it in about a hundred and fifty lines with nothing but a standard
library, and the suite starts it with the real host and asks it for
pillar. It is not there to be used. It is there so that the claim is run
rather than asserted — and it turned up the one real limit of packaging
a script, which is that a bundle runs it by its shebang and Windows has
none.

Two things are deliberately still open, and `docs/extensions.md` says so
under its own heading: there is no conformance harness, so an extension
in another language is checked against a page rather than against the
protocol; and `protocol: 1` has no compatibility policy, which was a
private matter for exactly as long as this project was the only
implementer.

### The two custom Salt modules an estate cannot migrate without

A tree being migrated here carries two files this build had nowhere to
put: `_grains/metadata.py` and `_pillar/aws_secrets_manager.py`. Between
them they supply the instance facts every state branches on and the
secrets every state reads, so a migration that cannot carry them is not
a migration. Both are compiled in now, in Go, against the SigV4 and the
IMDSv2 client this project already had.

**`cloud_grains` was a setting that read itself.** The key was declared,
the node read it at startup, and it was handed to the grain collector —
which never looked at it. An operator who set `cloud_grains: true` got
no warning, no grains, and no way to tell the two apart. The unread-key
audit could not see it, because the audit asks whether a service reads
the setting and this one was read, carried across a package boundary,
and dropped there.

It collects two things now. The nested `meta-data` and `dynamic` trees
are what Salt's metadata grain produced, rule for rule, because an
existing tree indexes into them — `grains.get('meta-data:local-ipv4')`
names an autoscaled host, and `meta-data:services:partition` is how a
state knows it is in GovCloud. The flat set SPEC 14.1 names — `cloud`,
`instance_id`, `region`, `account_id`, `tags` and the rest — comes out
of the same walk rather than a second round of requests.

**Salt's metadata grain publishes the instance's credentials.** The walk
it describes descends into the IAM security-credentials path, which
answers with the instance role's live access key, secret key and session
token; as grains, all three then leave the machine, land in the grain
cache, and appear in `grains.items` output. That path and
`identity-credentials` beside it are excluded here, and the exclusion is
not a setting that can be turned off — `cloud_grains_exclude` adds paths
and cannot remove these. The test asserts the request is never made,
rather than that the value is absent: a walk that fetches and discards
has still put the credential in a process that logs.

**External pillar is a framework, and one source that is not in the
binary.** `ext_pillar` keeps Salt's own shape, and the compiler runs the
sources after the top file, in order, each seeing what the ones before
it produced. The difference is the loader: Salt imports whatever Python
file is on the file server, and this takes a signed, pinned extension of
kind `pillar` — delivered under `_ext/`, verified on every load, run out
of process in a sandbox with `network` declared and nothing else.

One ships, and it is the worked example rather than a built-in:
`cmd/halite-ext-aws-secrets`, the same job
`_pillar/aws_secrets_manager.py` does in a Salt tree, with the same
`aws_secrets` root key, the same dotted-key nesting, the same automatic
JSON parsing and the same five-minute cache — so
`pillar.get('aws_secrets:database:password')` resolves in an existing
tree unchanged. Its configuration is the `ext_pillar` block, handed over
untouched: a host that kept an extension's schema would be a second
place for it to drift, so there are no `aws_secrets_*` settings.
[docs/extensions.md](docs/extensions.md) walks the whole path, from
`go build` to a hub that will run it.

What differs from Salt is the failure. The Python module logged a failed
fetch and returned the secrets it did get, so a state applied with an
empty password and nothing said so. Here a failed source fails the
compilation, and `fail: ignore` inside a source's block is how a
genuinely optional source opts out. `ext_pillar_fail` is no longer an
inert setting, and a source naming an extension nobody installed stops
the hub at startup.

A node's secrets need not all be listed on the hub. `pillar_list` in the
block reads them from the tree, which is what the Python module read out
of the pillar; `node_grain` reads them from a grain, which is what some
trees use and which means a node's own grains decide what the hub
fetches. `node_grain_allow` bounds that by pattern.

**Making it an extension found four things, none in the part that was
rewritten.** The hub had no extension runtime at all — it declared all
eight `extension_*` settings and read none — so a `pillar` extension had
nowhere to run, and `halite-hub extensions list` and `sync` are the
hub's half of that. SPEC 15.6's signature wire format had a reader and
no writer, so the first extension written against the obvious type sent
a handshake the host refused and reported no functions. `extbundle
-declares` split on the platform's path separator despite its own help
saying comma. And `halite-hub extensions` insisted on an enrollment CA,
so the command that fetches a hub's extensions could not run before that
hub's first `serve`. The first two were found by running it, not by a
test.

### Running the same seven machines until they were all quiet

Fixing the first round of platform problems uncovered a second, and each
fix had exposed the layer beneath it. It took three passes over the test
lab before every machine was silent; all seven pass now, and the count
that matters is not that they do but that they did not.

**Alpine's process listing tool shortens numbers it cannot fit.** The
first round taught the module which columns that tool offers; it did not
ask what it writes in them. A large figure arrives as `1.1g` rather than
as digits, so a running process was reported as holding no memory at all.
It is read now, and the reading is honestly approximate — the tool
rounds to two figures, and there is no way to recover the exact number
from it — which the tests record rather than gloss over.

**The reboot module was reading the process table itself**, with its own
copy of a command the process module already owns. So Alpine broke a
second time after the first fix, and on that platform the module reported
no reboot pending no matter what was. It asks the process module now.
That is the broader lesson of this whole change: the commonest fault in
this codebase is two pieces of code that must agree and do not, and it
applies to *running a program* as much as to reading its output.

**A process can be running under a name that is not its program's**, and
Alpine's tool says so plainly where others hide it. The module read that
notation literally and reported the punctuation as part of the name.
Anything started through a symlink — which is to say a great many
daemons — would have been mis-named.

**Temporary directories cannot hold swap on three of the seven**, which
mount them in memory. The test that exercises swap now puts its file
somewhere that survives a reboot, as the filesystem standard requires.

Two faults in the harness itself, both worth naming. Its report
truncated, so a machine could be declared failed with nothing shown to
say why — worse than no report, because it sends the reader to the
machine to learn what the run already knew. And a test that reads the
system's shutdown program guarded on the file existing rather than on
being allowed to run it; that program is deliberately restricted to a
group, so it worked for a developer who is in that group and failed on a
build machine that is not. Present is not runnable, which this project
had already written down about directories and then did not apply to a
program.

### Seven machines, four wrong assumptions

The first run of the suite across the whole test lab rather than one
machine of it. Three of the seven passed. Each of the other four
disproved something different the build had taken for granted.

**Alpine's process listing tool is a different program.** It is
BusyBox's, and the options every other Linux accepts are simply not
there — the command failed outright, taking nine checks with it. It also
cannot report the two percentage figures at all. The module now
recognises it and reads what it does offer, and those percentages come
back as *absent* rather than as zero: zero would be a claim that a
process is idle, which is a different and wrong answer. Asking for the
busiest processes by processor time is refused by name on such a
machine, rather than returning an arbitrary few and calling them the
busiest; by memory still works, because that figure is available.

**Ubuntu 26.04 ships a different sudo.** It installs the Rust rewrite
alongside the original and puts the rewrite first, and the rewrite
reports its version in one line where the original prints a block. The
version reader knew only the original's wording, so it failed on a
machine with a perfectly good sudo. Both are read now, and which
implementation answered stays visible to the caller, because the two
projects' version numbers mean nothing to each other.

**Netplan belongs to Ubuntu, not to the Debian family.** Debian 13 does
not ship it, and the checks added last time grouped the two together, so
four of them failed on a machine behaving normally.

**AppArmor can be built into a kernel and switched off.** openSUSE does
exactly that, defaulting to SELinux instead, so three checks failed
against a module that had correctly reported it as present and not
enabled.

Two of the test harness's own faults surfaced too, both the same
mistake: assuming where a program lives, and assuming a program can be
renamed. On Alpine and Ubuntu 26.04 the basic command-line tools are a
single binary that decides what to do from the name it was called by, so
a copy under a new name refuses to run at all.

### Destroying a RAID array, and a test lab that tested one machine

`mdadm.destroy` stops an array and wipes the identifying marks from its
member disks, so they stop looking like part of an array and do not
quietly rejoin one at the next boot. It is the one function in that
module whose purpose is to lose data, and it behaves accordingly: it
reads which disks belong to the array before stopping it, because
afterwards nothing can say, and it wipes them **only if the stop
actually worked**. A stop fails when the array is in use, which is
precisely when wiping its disks would destroy a filesystem out from
under whatever is using it. It also removes the array from the boot-time
configuration, found by identity rather than by device name — the name
in that file is often not the one an operator would type.

Salt is where the function comes from, and comparing the two settled a
question about its neighbour. Writing the array list to the boot
configuration records a count of spare disks that changes while an array
is still rebuilding, so calling it twice during a rebuild writes two
different files. That is left as it is. Filtering the field would make
this build's configuration file disagree with the tool that reads it,
over a difference that exists only for a few seconds. Salt writes the
same thing unfiltered, and avoids the churn the same way this build
does: by never calling it from anything that runs repeatedly.

**The test lab was only ever testing one machine.** `make lab-test`
reported on the first host alphabetically and silently skipped the other
six. The cause is an old trap: the remote-shell command reads standard
input whether or not it needs any, and the loop was feeding it the list
of remaining hosts. The first connection swallowed the rest of the list
and the loop ended. Fixed twice over — the command is told not to read
input, and the list is read on a channel it cannot reach.

Two claims in the divergence ledger pointed at sections that did not
exist, one of them shipped in the previous change. There is now a check
that every such reference resolves, which found a third: a reference to
the specification written in the same shorthand the ledger uses for
itself.

### What a RHEL machine found in an hour

The first run of the suite on AlmaLinux — a platform the specification
has always listed and no machine here had ever run — found six real
defects. None of them could have been found by a test on the machines
this project already had.

**Reading the list of boots did not work on two supported platforms.**
The module asked systemd for that list as JSON. Versions before 250
accept the request, ignore it, and print a human table instead, so the
answer was a parse error rather than a list. That is every RHEL 8 and
every Ubuntu 22.04 node. Both shapes are read now, and the request is
made in UTC — without that, the older format carries a local timezone
abbreviation that would have been read as UTC and placed every boot
several hours from where it happened, with nothing reporting an error.

**Scheduling a job said it had failed when it had worked.** The `at`
module recognised one wording of the tool's confirmation. RHEL's `at`
uses another, in lower case, after a warning line. So the job was
queued, the module reported failure, and the job stayed queued with the
caller told it did not exist.

**Listing that queue could not work on Linux at all.** `atq` prints the
job number in the first column on Linux and the last on FreeBSD. The
module knew only FreeBSD's layout, so on Linux it read the owner's name
where it expected a number and every read failed — which also broke
scheduling and removing a job by name, since both find it by listing.

**Cancelling a reboot on a quiet machine reported success.** On systemd
the cancel command exits successfully whether or not anything was
pending, and that status was being trusted. A state built on it would
have reported work on every run, forever. Both platforms now check
whether anything is pending before acting, and say so plainly when
nothing is.

**RHEL's package manager had no name an operator could call.** The
specification names `dnfpkg` and `yumpkg`; both were listed as not
built, on the strength of a note saying the provider behind them did not
handle packages. It does, and has been the provider every RHEL node
uses. The note outlived the gap it described.

Alongside those, the live tests themselves were Ubuntu-shaped: eleven of
them failed on RHEL for having no AppArmor, no netplan and no dpkg,
which is not a fault but a different operating system. They now say
which platforms a tool belongs to and skip elsewhere, with the reason,
while still failing on a machine that ought to have it. A test asserting
that saving a RAID configuration twice changes nothing was asserting it
while the array was still building, and one creating a swap file was
making a sparse one, which Linux refuses.

The suite now passes on AlmaLinux: thirty-nine live checks run, forty-six
skip for platforms they do not apply to, none fail.

### Seven Linux distributions this project could not previously run on

The specification names the platforms halite supports. Between the
hosted runners and the two development machines, the ones actually
covered were Ubuntu 24.04, Windows, macOS, FreeBSD and a single arm64
Linux. Everything else was a claim with no machine behind it, and two of
those claims were worse than untested: the package providers for `dnf`
and `apk` are written and had never once been run against the real tool.
The SELinux module was absent from the build entirely, because there was
nothing to write it against.

`contrib/tofu` raises the missing machines on a cloud provider and
destroys them again: the RHEL family, Alpine, openSUSE, and the Debian
and Ubuntu releases a single runner does not cover. `make lab-up`,
`make lab-test`, `make lab-down`. They are deliberately short-lived, so
a full sweep across seven distributions costs a few cents and nothing is
left running to drift or to bill.

Two things it does not do, stated because a test lab that overstates its
coverage is worse than none. There is **no arm64 machine**, because the
provider sells none, so half of what the specification asks for at the
top tier still rests on one host elsewhere. And **Amazon Linux is not
offered off its own cloud**, so that platform remains untested anywhere.

The machines report what they are rather than what they were expected to
be. Package names differ between distributions in ways nobody here has
verified by hand — the quota tools are one package name on Debian and
another on Alpine — so the bootstrap installs them one at a time and
records any name that did not resolve, instead of failing the boot. It
records the operating system's own account of its version too, because
one row of the table is an assumption about how the provider names its
images. A machine that did not finish provisioning is refused rather
than tested.

All seven have now been raised once. Every machine bootstrapped, every
package name guessed from documentation turned out to be right on its
own distribution, and the pinned Go toolchain verified its checksum
everywhere. The suite itself has not yet been run across them.

That first run also found the one rough edge worth knowing about. The
provider asks the cloud API about an instance's backup schedule the
instant it has created it, and the API sometimes answers that no such
instance exists. The machine is fine — the one that failed was answering
logins minutes later — but the run stops, the instance is recorded as
suspect, and the addresses of all seven go unwritten, which leaves
machines running with no convenient way to reach them. `make lab-repair`
sorts it out without destroying anything, and the reasoning is written
down beside it.

### Rebooting a machine, and the flag that rebooted the wrong one

`system` and `reboot` now ship, the last two core execution modules this
project's own FreeBSD host could be asked to demonstrate. They are two
halves of one idea. `system` holds the verbs that act now — `halt`,
`poweroff`, `shutdown`, `reboot` — plus the clock writers and the
computer description. `reboot` sits above them, for a tree that wants a
reboot scheduled far enough ahead that a person can countermand it, and
it answers the questions worth asking first: does this node need one, is
one already pending, when did it last boot.

"Does this node need a reboot" has a different answer on every platform
and this says which one it used. FreeBSD compares the installed kernel
with the running one. Debian and Ubuntu read the file their package
scripts write. Anywhere else it reports that it cannot tell, rather than
reporting no — a tree would act on a no.

**The development host was power cycled mid-session while this was being
written, and that is the only reason a defect here was found before a
release.** `reboot`'s cancel was built as `shutdown -c` on both
platforms, because that is the cancel on Linux and the same flag appears
in FreeBSD's usage line. On FreeBSD `-c` is not a cancel: it power cycles
the machine, and on any host with the right BMC it is obeyed. FreeBSD cancels a pending shutdown by sending SIGTERM to the
shutdown process, which is what it does now; it refuses to build a cancel
command at all without a pid, rather than reaching for anything
flag-shaped.

Three checks came out of that and outlast it. A test now reads FreeBSD's
own manual page for what `-c` *means*, not merely whether it is listed —
the older check asked only that the flag exist, and it passed that
evening. A second refuses any FreeBSD command containing `-c`, for any
input. And the unit test that had asserted both platforms were the same
is gone; it had been named for the belief rather than the behaviour, and
it passed for exactly the reason the defect existed.

Asking whether a reboot is already pending was broken on FreeBSD too, and
silently. The module asked `ps` for a pid and a command in the spelling
Linux uses; FreeBSD's `ps` read it as a request for one column with an
odd title, printed a list of bare process ids, and exited successfully.
Every line looked plausible and none of them ever carried a command, so
the answer was always "nothing is pending" no matter what was. A live
test that drives the cancel against a harmless stand-in process found it
on the first run, and that test now covers the whole FreeBSD cancel:
reading the real process table, finding the process, and signalling it.

Separately, `reboot.scheduled` could not see a shutdown that systemd was
holding either, because under systemd a scheduled shutdown is not a
process sitting on a timer. It reads systemd's own record as well now.
That half has not been run against a real systemd host.

`system` never reached any build at all: it was complete, its tests
passed, and the one line registering it with the rest was never written.
Nothing failed — an uncalled function is not an error, and the module's
tests built their own registry. Every module in the package is now
checked to be registered by something that ships, and the check was
confirmed by removing the line again and watching it fail.

### Seven more of the modules the specification names

`acl`, `at`, `data`, `sudo`, `swap`, `tls` and `tmpfs` now ship. They
were taken together because they are the ones this project's own FreeBSD
machine can prove rather than merely run, so each was driven against the
real tool on a real host.

`sudo` is worth a word because it is not what Salt's module of that name
does. It checks a sudoers file with sudo's own checker *before* the file
is installed. A broken sudoers does not degrade gracefully: sudo stops
working for everyone, and the account that could repair it is the one
that just stopped working. It also reports which sudoers file this
machine actually reads, which removes the need for a tree to guess at the
path per operating system.

Three of the seven are deliberately smaller than their Salt equivalents,
in each case because the missing functions already exist elsewhere under
better names. Those omissions are listed with their reasons rather than
left to be discovered.

### `state.apply` was already there

It was recorded as a missing module. It is not: it has always been
reachable, by three separate routes, and adding a module for it would
have meant a second copy of the machinery that actually runs it.

### A guard on an optional module now answers correctly

`{% if salt['foo.bar'] is defined %}` used to take the true branch on
every node, whether or not the node had the module, and then fail at the
call. Salt answers false there. A tree that guards an optional module was
therefore running the guarded branch everywhere, which is the wrong
answer rather than merely a missing feature.

A subscript whose key names a module -- one with a dot in it -- is now
checked against what the node actually has. A bare `salt['pkg']` used as
a prefix is not, because half a name cannot be checked, and it keeps
working as before.

### The template engine has no known gaps against Jinja's own tests

Six real disagreements with Jinja closed: calling the result of a filter,
`indent` with a string width, `groupby` on a numeric attribute,
`{{ self.foo() }}`, a macro whose parameter is named `caller`, and the
`is in` test -- which turned out to be the lexer mistaking a dictionary's
closing brace for the end of the tag.

Of 198 cases extracted from Jinja's own suite, 164 now agree and 25 are
outside the subset the specification defines. The 9 that remain need
something the corpus extractor cannot carry across from Python, so none
of them is a gap in this engine.

### A regular expression is no longer refused for what is inside a class

Patterns were scanned for constructs that cannot be translated, and the
scan did not know about character classes, so `[(?=]` -- three ordinary
characters -- was refused as a lookahead. Nothing in the estate's tree
had tripped it.

### Jails: restart, what a jail is configured as, and what starts at boot

`jail.restart` is new. So is `jail.show_config`, which returns the
settings a jail would actually be created with, inheritance included,
rather than what the configuration file literally says.

`jail.get_enabled` answers a question that had no answer before: which
jails start at boot. A jail does not start because it is defined. It
starts because the boot configuration names it, so a jail can be defined,
startable by hand, and still absent after a reboot.

Every one of these commands can now be pointed at a configuration file
other than the default. Previously only the listing could, so a system
keeping its jails in its own file could list them and could not start
one.

### A jail state that could never start a jail

`jail.running` reported that a jail was "not defined in jail.conf" for
every jail that was defined, and so could not start any of them. It read
the list of configured jails from a command that prints each jail's
settings rather than its name, and matched against the settings.

Starting and stopping jails, and the state that does it, are now driven
against a real jail on a real host rather than reasoned about.

### A jail's state was always blank

`jail.list` reported a state read from a field that `jls` has never
printed, so it was empty on every host. The test agreed with it because
the fixture invented the same field. State now comes from the flag the
kernel really has, and every field this build reads is checked against
the list `jls` itself publishes.

### `quota` works on FreeBSD, where it had two defects nobody could see

Reading FreeBSD's quota tools rather than running them left two faults,
on the platform that is four of this fleet's five hosts.

Asking whether quotas are switched on used a flag that only Linux has, so
the question could not be answered on a BSD at all. It is read from the
kernel's own mount flag now, which reports one state for the whole
filesystem rather than one per kind, and says so.

Worse, `repquota` asked about a filesystem missing from `/etc/fstab`
reports the problem and then exits successfully. That was read as a
filesystem with no quotas on it -- a believable answer, and the wrong
one. A report that was never produced is now told apart from a report
with nothing in it.

Both are now driven against a real filesystem with real quotas rather
than reasoned about. One thing that came out of doing so is worth knowing
before relying on it: FreeBSD records "this filesystem has quotas" as a
single fact covering both users and groups, so switching off only one of
the two leaves the answer unchanged. Asking whether quotas are on cannot
confirm that switching one kind off took effect.

### A tab where Salt refuses one is now refused here too

Five of the twenty documents halite read that Salt would not load were
tabs, and taking them turned out to be a choice between two references
rather than a defect to fix.

The YAML test suite has a subtle rule: a tab after a `-` is fine before
a plain value and wrong before a nested list. PyYAML has a simple one:
no tab there at all, and none almost anywhere outside a quoted string.
The specification says halite reads what Salt reads, so the simple rule
wins, and it is the rule an operator already gets from their old tool.

Four documents that used to load now do not. One more was never a
defect: a tab inside a quoted string, which the suite refuses and Salt
reads, and which halite had been treating as its own fault.

Two of the suite's own specification examples now fail here, because
they contain a tab Salt refuses. That is the trade, and it is recorded
rather than papered over: the score on one reference falls while
agreement with the one that decides what a tree means rises.

### Six more `file` functions, and one of them was undoing your work

`patch`, `sed`, `seek_read`, `seek_write`, `list_backups` and
`restore_backup`.

The first is the one to know about. `patch`, given no terminal and a
patch that has already been applied, asks whether it should reverse it,
answers its own question, and exits reporting success. A state run's
second pass is exactly that situation, so a tree that applied a patch
would have had it quietly undone on the next highstate. The question is
now never asked, and an already-applied patch is reported rather than
reversed. It also no longer leaves a reject file beside a file the tree
is managing.

`sed` does the work in Go rather than running an editor over a file as
root, and its line limit is a real filter rather than an argument that
is accepted and ignored.

Backups can now be listed and put back. `backup: node` in a state keeps
a timestamped copy in the cache, where the file's own path is mirrored
so two files with the same name do not share a history. Restoring keeps
the current contents first, so choosing the wrong one is also undoable.

Two things SPEC names are still missing, and both are named in the
ledger: the SELinux context pair, which will be written on a machine
that has SELinux rather than from its documentation, and
`file.accumulated`, which is a state rather than a file operation.

### A node can watch a process, and watch what it is eating

Two beacons that were declared and unbuilt now work. One fires when a
process appears or disappears, which is the question about a thing that
should be running. The other fires when a matched process crosses a
resource threshold, which is the question about a thing that is running
and taking the machine with it.

Both take a pattern rather than a name, because a daemon is usually
several processes and watching only one of them answers a different
question. Thresholds are written the way the load beacon's already are,
and they compare the process table's own numbers, so a threshold means
what the table said. A threshold on a field that does not exist is
refused with the fields that do, rather than being a beacon that never
fires and never says why.

### `ps`, so a node can be asked what is running on it

Seven functions over the process table: the list, one process by ID,
pattern matching by name or by whole command line, the heaviest
processes by processor share or by resident memory, and signalling one
process or every match. Salt's names, so a tree that uses them keeps
working.

It reads through the system's own `ps`, and through FreeBSD's libxo JSON
where there is one, because parsing a table meant for a person when a
structured interface exists is how this project has been bitten before.
The alternatives were a C library or a dependency the specification
rules out.

Two refusals worth knowing about. Asking about a process that is not
there is an error rather than an empty answer, because a tree acting on
an ID it read somewhere else needs to tell "gone" from "here with
nothing to say". And killing by a pattern that matches nothing is
refused, because that is a misspelling far more often than a tidy
machine.

The whole module, signalling included, is demonstrated against real
processes. They are processes the tests start and mark, so no root is
involved and nothing else on the machine is touched.

It also unblocks two beacons that were waiting for a portable way to
read the process table: one that fires when a process appears or
disappears, and one that fires when a process crosses a resource
threshold.

### An agentless run says when the target will not execute its cache

A hardened host mounts `/var/tmp` with `noexec`, and that is where the
pushed binary is cached and run from. Every step of the run succeeded on
such a host, right up to the last one: the directory was made, the
binary copied, its digest verified, and then it would not run. What came
back was "Permission denied" about a file installed successfully a
moment earlier.

The staging directory is now proved rather than assumed. The script that
creates it writes a probe, runs it, and removes it, and a target that
will not execute is refused by name, with the directory and the likely
cause in the message. It costs no extra round trip.

### A node that has never connected no longer panics the hub

`halite-hub runner pillar.show_pillar node=x` crashed the hub's handler
for any node that had been accepted and had not yet connected. So did
`cache.grains`, and so did `manage.versions` for a fleet with one such
node in it.

The node cache reported "I hold nothing about this node" as success with
no data. Three of its four callers checked the error, found none, and
dereferenced the nothing. Absence is now an error that names the node
and says what is missing, which makes the three correct without
touching them and leaves nothing for the next caller to remember.

Five other stores in the tree already reported absence that way. The
node cache was the one outside the convention.

### The tree is parsed where there is nothing to take

`render_sandbox: true` moves YAML parsing and template rendering into a
child process. A node runs as root because package and service
management require it; a state tree arrives from a file server or a git
repository; and between those two facts sit the lexer, the template
parser, the evaluator and the YAML reader, which are the largest
attacker-adjacent code the node runs and need no privilege at all. So
they now run somewhere that has none.

The child gets data and returns data. Module dispatch, template loading
and gpg decryption stay in the parent, which is the division the
specification asks for: the sandbox returns a value, never something to
run. The pipeline is split at its serializer so that decrypted pillar
never enters the unprivileged process at all.

What it actually enforces differs by platform, so the node says which,
once, when it starts a child. On Linux as root the network is denied by
the kernel: the child has a network namespace of its own with loopback
down. Everywhere else that line reads "not denied", because a jail,
`pledge` and Capsicum all need a C library this project does not have.
An account that cannot be dropped to is a warning rather than a silent
pass, and an account that does not exist fails the render on any
machine.

It is off by default. On the 500-state tree the performance benchmarks
compile, it costs 217 ms against 96 ms in process, which is an order of
magnitude inside the target either way.

Running it found two things no test had. Every render error named the
file twice, because the sandbox wrapped the child's message and the
compiler adds the file unless the message already carries it. And a
misspelled render account was accepted and ignored on any node that was
not root, which is a setting that reports itself as configured and does
nothing.

### A block scalar that ends the file no longer gains a newline

`contents: |` over a file whose last line has no line break wrote a file
with one. The document has no final newline; the string halite built had
one, under both the default chomping and `|+`. That is a file that
differs from the one the state describes, on every run, in the direction
nothing notices, and it is what a `file.managed` reports a change for
forever.

It was found by measuring rather than by reading: block scalar chomping
now has a 126-document matrix — two styles, three chomping indicators,
an explicit indentation indicator, and the trailing shapes each of them
behaves differently on — checked against PyYAML, which is the dialect
the specification asks for because it is the one every existing Salt
tree was written against. The matrix runs in the PyYAML differential
where Python is installed and against a captured table everywhere else,
so it holds on a machine with no reference to compare against.

The conformance table had carried a chomping gap for as long as it had
existed, with a note calling it the most damaging entry in the table.
That entry was something else entirely: a binary value the comparison
could not represent. The real defect was next to it and nothing had ever
looked.

### The performance targets are measured rather than asserted

SPEC section 30 gives thirteen targets "with the measurement method, so
they can be tested rather than asserted", and until now none had been
measured. The two that name a benchmark as their own method now are, and
both are met: a highstate of 500 states over 50 SLS files compiles in
96 ms against a 2 s target, and 200 pillar SLS compile cold in 154 ms
against 500 ms.

`make perf` runs them and fails if either is over. The other eleven rows
need a simulated fleet, a soak, or an integration matrix; each is now
tracked with what it waits on, which is a smaller thing than being
measured and a larger thing than a number nobody has checked. One of
them is a half-row: the pillar target states a cached number too, and
there is no pillar cache in this build to measure.

### A node can be asked what authenticates a login on it

`pam` reads and manages the PAM configuration, on Linux, the BSDs and
macOS. The useful part is that it follows includes: a PAM service is
almost never one file, and the two halves of a real estate pull in the
others differently. FreeBSD's `su` is four rules and an `auth include
system`; Debian's `sshd` is mostly `@include` of the four `common-*`
files. Those are two mechanisms rather than two spellings — the typed
one contributes a single chain, the untyped one contributes all four —
so a reader that knows only one reports a chain shorter than the one
that runs.

`pam.rules` resolves both and says which file and line every rule came
from, so the answer names the file to edit rather than the file that was
asked about. `pam.services_using` asks it in reverse and sweeps every
service for a module, which is how "is pam_faillock actually enforced
here" gets answered; grepping the directory misses a rule that arrives
through an include and counts the commented-out ones every stock file
carries.

The two functions that change a file are deliberately narrow. A wrong
line in /etc/pam.d locks every account out of the node, including the one
that would repair it, so a new rule goes into its own chain rather than
at the end of the file, the write is atomic, the result is read back
through the same parser before the call returns, and removing the last
rule of a chain is refused outright — PAM denies a request whose chain
has no rules.

There is no `pam` state, on purpose. What a tree usually wants to assert
about PAM is the whole file, and `file.managed` already does that.

### Two quota tools that take the same limits in a different order

`quota` reports and sets filesystem quotas. Linux spells the setter
`setquota -u alice 1024 2048 100 200 /home`; FreeBSD has no `setquota`
at all and spells it `edquota -u -e /home:1024:2048:100:200 alice`. A
different tool, a different order, a different separator — and both
accept a transposed vector without complaint, so getting it wrong sets
an inode limit as a block limit and nothing says so. The argument vector
is a table keyed by platform now, and every row is checked from any
host.

**Linux's own report is refused rather than guessed at.** quota-tools
leaves a grace column blank when nothing is over its soft limit, so a
row carries six to eight numbers depending on the state of the
filesystem — and a grace period under an hour prints as a bare number,
so there is no rule that recovers which column is missing. Reading it
anyway would file one account's inode count as another's block limit.
Linux is read through `repquota -O csv`, and a node whose tools are too
old to have it is told that rather than given a report assembled from a
guess. The BSD report needs none of this and is read directly, against
the `printf` calls in FreeBSD's own repquota rather than against
remembered output.

**A ZFS filesystem is not a filesystem without quotas.** ZFS quotas are
dataset properties and `repquota` on one reports nothing at all, which
would read as "no quotas here" on a fleet where every filesystem may
have a quota on every account. It says so by name and points at
`zfs.get` instead.

This is now driven against a real ext4 filesystem with quotas switched
on: limits set through the real `setquota` and read back through the
real `repquota`, four distinct numbers in four positions, so a
transposed pair would show as a wrong value rather than as two that
match. What is still unverified is the BSD half — this project's fleet
is entirely ZFS and has no filesystem to exercise it on — so
`edquota -e` is checked as an argument vector and nothing more.

### The four certificate things the standard library will not do

`openssl_cert` drives `openssl(1)`, and it does not duplicate `x509` —
which stays the module for making and reading certificates, uses no
external program, and works on a node with no openssl at all. What it
adds is the four things Go cannot do: verify a chain against the
machine's own trust store, which is how an internal CA is found to be
expiring; read and write PKCS#12, which every Windows and macOS tool
speaks and Go reads only through a third-party package; read a
revocation list closely enough to say when it was issued and what is on
it; and report which openssl the node actually has, because LibreSSL is
a different program with the same name and no `-show_chain`.

**A passphrase never reaches the command line.** Every account on a node
can read another's arguments, so `-passin pass:secret` publishes the
passphrase of the bundle it is opening for as long as the process runs.
Both password paths write down a pipe instead.

**An unreadable trust file is no longer reported as an untrusted
certificate.** An empty `-CAfile` makes openssl exit before verifying
anything, and reporting that as "not trusted" would send an operator to
renew a certificate that is fine. That was a defect, and the live test
against a real openssl found it on its first run.

### `migrate` read every branch of a conditional at once

A grain-gated pillar file defines the same key once per branch:

    {% if grains['os_family'] == 'Debian' %}
    apache:
      pkg: apache2
    {% else %}
    apache:
      pkg: httpd
    {% endif %}

The audit strips templating before it reads the YAML, so that a tree
whose pillar is not available is still checked. Stripping left the body
of every branch in place, and the file above was reported as two
blocking duplicate keys — a report that says a working tree cannot be
applied, which is the way for this tool to be useless. Only one branch
is ever live, so the file has one definition of `apache`.

The YAML, declaration, and pillar-top passes now read one rendering of a
file per arm of its longest conditional, with the other arms blanked in
place so that every position still matches the file on disk. A duplicate
inside a single arm, or outside every arm, is still reported — once,
rather than once per rendering.

The pillar top file lost more than a false finding. A top file that
opens `base:` in each arm read as a duplicate key, the parse failed, and
`auditPillarTop` returned without reporting anything: a gated top file
targeting untrusted grains was called clean, and the first run would not
have compiled pillar at all.

### Every module now says what has been demonstrated about it

21 modules in this build change a machine as root. Almost all of them
work by running another program and reading what it says back, and that
is the half a unit test cannot establish: the test supplies the output,
so what it checks is that the parser reads what the test author believed
the program prints. That belief has been wrong three times, and once on
a firewall — `pf` matched no rule at all on a real host while its
idempotence test passed, because the fixture was written in the module's
own spelling.

So the claim is now explicit and per module. `internal/builtin/evidence.go`
declares one of three levels — run against the real tool on a real
machine, run against the real tool but only reading, or written from
documentation — with a note naming the tool and the doubt. `assumed` is
the zero value, so a module nobody classified reads as undemonstrated
rather than as absent, and a guard requires an explicit declaration from
every root-mutating module.

Four places carry it, in the order an operator meets them:

- **`sys.evidence`** answers per module, before anything is run.
- **`doctor` gains a module verification check**, which names the
  root-mutating modules that have never been run against the tool they
  drive. It warns and never fails: nothing is wrong with the node. What
  it means is that if one of those modules does the wrong thing, halite
  is not ruled out as the cause.
- **A failing mutation appends the note to its error** — only a failing
  one, and only a mutating one. It never appears on success, because a
  warning nobody can act on is a warning people learn to skip.
- **`make release-gate`** refuses a build in which any root-mutating
  module is still an assumption, and it is the release workflow's first
  job. The gate has exactly one failure mode — a release does not
  happen — and a release that does not happen breaks nothing. It is
  behind a build tag so that ordinary development is not blocked by it.

As it stands the gate is red on three modules — `apparmor`, `netplan`
and `snap`. It was nine; the six that closed did so by being driven
against their real tools, below. None of the three is known to be wrong;
none is known to be right. DIVERGENCE 5.33 has the table and the
argument.

### `apparmor`: what running it found

Ranked next of the three modules blocking the release gate, on the
grounds that a GitHub runner's kernel has AppArmor and the only question
was whether a job can load a profile. It can. The finding is the answer
to a question nobody had asked.

**The reading half is now demonstrated.** `securityfs` parses correctly
against 123 real profiles on Ubuntu 24.04 — 91 unconfined, 28 enforce,
4 complain — with the count checked against the file directly rather
than through the module. That format was taken from documentation and
was one of the three things recorded as a guess.

**The writing half cannot run there at all, and it is not halite's
fault.** The `aa-*` tools are Python and parse every profile under
`/etc/apparmor.d` with their own parser before doing anything.
apparmor-utils 4.0.1 cannot read the profile set Ubuntu itself ships —
a mount rule in `abstractions/passt`, from Ubuntu's own `passt`
package — so `aa-enforce`, `aa-complain` and `aa-disable` all fail on
every profile, including `/usr/bin/man`. Every mutating function this
module has goes through those tools.

Two workarounds were tried and neither was kept: moving the abstraction
aside produced `Include file not found`, because other profiles include
it; commenting out the offending rule produced the next unparseable one.
At that point the workaround is the story.

**One field was quietly wrong and is fixed.** `apparmor.status` reported
`tools: true` whenever `aa-enforce` was on `PATH` — answering "is the
binary installed" while appearing to answer "can a mode be changed
here". It asks now, by running the tool against a profile no machine
has, and a node where they cannot run reports `tools: false` with the
reason. That field was wrong on the commonest Linux this project
targets, and only running it found that.

`apparmor` stays blocking the gate, and the note is now a fact with a
reproduction rather than "nobody has run it". DIVERGENCE 5.37 has what
would close it, including the one route that needs a decision: dropping
the `aa-*` tools for `apparmor_parser` would make the module work there
and would cost either the persistence `aa-complain` gets by editing the
profile file, or this project owning an AppArmor profile parser.

### `hostname` and `sysctl` on real machines

The two the container could not reach. `sysctl` is the kernel and a
container shares the host's — `/proc/sys` is read-only there, and
remounting it would write to the kernel of whoever ran the test.
`hostname` gets closer, since a container has its own UTS namespace, but
Docker bind-mounts `/etc/hostname` so the atomic replace fails, and
`hostnamectl` is not running, which is the branch a systemd node takes.

The machines were already there: a GitHub runner is a fresh virtual
machine per job, and CI already boots a FreeBSD one for every change.
Both are destroyed minutes later. No nested virtualisation, no
privileged container, no new infrastructure — which is what this was
about to reach for.

The two legs exercise different branches rather than the same code
twice: `hostnamectl` and a sysctl drop-in on Linux; `sysrc`, rc.conf and
`/etc/sysctl.conf` on FreeBSD. **`hostname`'s `sysrc` branch had no test
at all behind a fixture that looked like one** — the finding that made
this project audit its platform branching — and it is now driven on a
real FreeBSD.

Everything is captured and put back, and a separate CI step asserts
afterwards that the machine got its name back.

**Two breaks were pushed to find out whether the tests bite. One was
caught twice; the other was invisible to every test in the file.**
Replacing `get_persistent` with the *running* name broke nothing,
because `set_hostname` sets both halves — so after it runs the two names
are legitimately equal and a module confusing them agrees with one that
does not. Reading `/etc/hostname` directly did not help either, for the
same reason.

The two have to be pulled apart to be told apart. There is now a test
that renames the machine with `hostname(1)` alone, leaving the boot-time
record untouched, and asserts the module reports them differently. That
is the case `hostname` exists for in its own comment — the node somebody
renamed by hand, which would go back at the next reboot — and nothing
had tested it.

The release gate is red on three modules rather than five. DIVERGENCE
5.36, including the one deliberate step away from realism: `sysctl`'s
persist target is redirected to a temporary file, because editing an
operator's hand-maintained `sysctl.conf` and putting it back can cost
them more than the coverage is worth.

### Four of the nine gate-blocking modules have now met their tools

`make fleetcheck` drives `dpkg`, `debconf`, `pkgrepo` and `timezone`
against a real Debian in a container, and the run is destructive on
purpose: it holds a package through `dpkg --set-selections`, writes an
answer into the debconf database, adds and removes a **signed** apt
repository that a real `apt-get update` reads, and relinks
`/etc/localtime`. Reading is not enough — these are the mutating
modules, and a parser that reads correctly says nothing about whether
the write took.

A container is not a stand-in here, and that distinction is the point.
`sysctl` in a container is not the real kernel, so it is not covered.
But `dpkg` in a container is Debian's own `dpkg` reading Debian's own
package database — the machine is disposable and the tool is not
synthetic.

It has no network — `--network none`, and the run refuses if it finds an
interface beside loopback. Everything it needs is baked into the image
and asserted before it starts, because this build compiles with
`GOPROXY=off` from a vendored tree and a check that depends on somebody
else's mirror becomes a check people ignore. The first version of that
assertion used `unshare -n`, which needs a capability the container does
not have, so it never applied — noticed by reading a green log rather
than by anything failing.

**On the first run against the real tools, six of the ten tests
failed** — every one a wrong assumption about halite's own interfaces,
made by somebody who had just read them. `debconf.set` takes
`question`/`type`/`value`, `pkgrepo.mod_repo` takes `baseurl` not `uri`,
`dpkg.search` is keyed by owning package rather than by path. That is a
fixture written in the module's own spelling, pointed the other way.

Then every assertion was broken on purpose. Six bit; one did not, and
the one that did not was the more useful: `the version is not empty`
passes with the architecture and version columns swapped, because an
architecture is a non-empty string. Each field is compared against what
`dpkg-query` says about the same package now.

The same weakness turned up in the repository check, and measuring it
was what showed it: `apt-get update` exits 0 with a source it could not
reach, so asserting the exit code proves apt did not *reject* the
repository rather than that it read it. Writing the repository to a
directory apt never looks at demonstrated the gap. The test now asks
`apt-cache policy` whether the index actually holds a package from it.

The four move from `assumed` to `hardware`, each note naming the
distribution and version and what it does **not** cover — one
distribution, no init system, a `file://` repository, and `dpkg.verify`
undriven. The release gate is red on five modules rather than nine.

It runs nightly and on demand rather than gating pull requests, on the
precedent `zfscheck` set: a module's dealings with `dpkg` do not change
because somebody edited the YAML parser. DIVERGENCE 5.35, including
what each of the remaining five would actually take.

### Tracing

SPEC 26.3, complete: W3C Trace Context propagation, a span per job, per
state and per file transfer, exported in OTLP over HTTP with JSON
encoding. Off by default and sampled when on.

Three settings. `tracing` is `off` or `otlp`, `tracing_endpoint` is the
collector's URL, and `tracing_sample_rate` is the fraction of traces
recorded. A hub dispatching a job starts the trace and puts it on the
job message; the node continues it, hangs a span on each state that
*executed*, and hangs a span on each file it fetches; the hub picks the
trace up again on its side of the transfer. One highstate is one trace
from the operator's submission to the last file the last state pulled.

**It shipped in two halves and the first half was a mistake.** The
machinery landed with nothing starting a span, which was recorded in the
ledger and was not sufficient: a package carrying a specification
section's name reads as a feature whatever a document says. This is the
other half.

Some decisions worth naming:

- **Off is a nil pointer** — no goroutine, no buffer, no allocation per
  job — and every method tolerates a nil receiver so no call site
  guards. The one hole in that is field access, and the wiring found it:
  a hub with tracing off panicked in an HTTP handler on the first test
  that ran one.
- **A misconfiguration is logged, never fatal.** A bad collector URL
  turns tracing off and says so at error level. A node that will not
  start because of a typo in a telemetry setting takes a machine's
  management with it.
- **`tracing_sample_rate: 0` is refused**, because it is `tracing: off`
  written in a way that looks like it is on. An absent rate is the
  default instead, and the default is a tenth rather than the
  conventional hundredth — at 1% a five-host fleet records about one
  trace a day, which is a feature that appears not to work.
- **A state's span covers the states that ran**, not the ones a
  requisite skipped, and carries whether the state changed anything.
  A converged run is nearly every run, and without that every span in
  one looks the same.
- **The `traceparent` goes on the job message, not in a header**,
  because a job crosses the subscribe stream and a header belongs to
  the stream. It is not written to the job record, so a rollback cannot
  silently truncate one.

Two defects came out of the wiring. `Tracer.Stop` panicked when called
twice, on the shutdown path, where two callers meeting is the normal
case. And a file transfer ignored its caller's context, so a job
cancelled by `jobs kill` while fetching a large file kept fetching —
worth more than the tracing that found it.

It has been run for real, once: `halite-node state apply --local` with
`tracing: otlp` against a listening endpoint, and the JSON that arrived
was read — one trace, a root and two state children, correct parentage,
hex identifiers, string timestamps. What that does **not** establish is
that a real collector interprets it as intended, which is the failure
mode the format notes above are about. DIVERGENCE 5.34 says what is
open, including why every timestamp in that run was identical and why
the obvious fix for it was written and then reverted.


### Manual pages

`halite-node(8)`, `halite-hub(8)` and `halite-api(8)`, in mdoc — what a
FreeBSD port expects and what groff reads on Linux. Section 8 because
each command administers a machine and most need root.

`make install` puts them in `/usr/local/share/man/man8`, and does not
fail the install when it cannot: a machine with no man hierarchy should
still get working binaries, and it says so rather than stopping.

They are a deliverable in their own right rather than only a package's
contents, which is the point of them here. This project's own fleet is
built from source and installed with `make install`; `docs/` does not
travel with the binary, so on four hosts of five the manual page is the
documentation that exists. A test holds every subcommand of every binary
to the page for that binary, and to the command reference, so a command
cannot ship without both.

### Every platform SPEC 27.1 promises now compiles

`TARGETS` listed the eight tier 1 and tier 2 platforms, so `build-all`
enforced the tiers somebody already ran on and left the one tier whose
entire content is a compilation promise. Compiled for the first time,
**four of the nine tier 3 targets failed** — OpenBSD has no `RLIMIT_AS`,
and Solaris and illumos have no `RLIMIT_NPROC` at all. All seventeen
build and vet now, `cross` publishes them, and `internal/buildpolicy`
fails if the Makefile and SPEC 27.1's table ever disagree again, in
either direction.

It has since caught a defect within a working day, in `doctor`'s
free-space code: `Statfs` is spelled differently on OpenBSD and does not
exist on NetBSD.

### `doctor`, and the FIPS check that needed a real fleet to design

`halite-node doctor` and `halite-hub doctor` are SPEC 26.4: ten checks,
each with a remediation line, which a guard makes mandatory for anything
that is not a pass. A check that says a certificate expires in three days
and stops has moved the problem rather than answered it.

Four statuses rather than two. A check that cannot run says `skip` and
says what would make it apply, because one that could not run and
reported a pass would be answering a question it did not ask. A check
outside the role is not run at all. A warning does not fail the command,
so it is usable in a cron job and in a state's `onlyif`.

It carries SPEC 27.4's FIPS mismatch warning, which had nowhere to live
before: a FIPS binary on a host whose kernel is not in FIPS mode reads as
compliant and is not, and an ordinary build on a host that *is* in FIPS
mode makes halite the non-compliant component. Both warn, differently. On
the BSDs and macOS there is no kernel FIPS mode at all and the check
skips rather than warning about a switch the platform does not have.

### The chaos layer of SPEC 31

`grep -i chaos` over the tree returned nothing. Nine scenarios now, each
with a behaviour written down, a test that names it, and a statement of
what the test does not establish — the last being what stops the layer
becoming the reassurance its absence already was. Three guards hold the
registry to SPEC's own list and to the tests.

The ninth is not in SPEC. `concurrent-bookkeeping` is the shape three of
this project's worst defects had, and not one of SPEC's eight would have
caught any of them.

It found two things on its first run, and one of them is below.

### A follower that falls behind the event bus is told

SPEC 17.2 names a `subscriber_lag` error and argues that the whole point
of a durable log is that Salt's bus is lossy. This build advanced such a
reader to the oldest surviving segment and returned events from there
with no indication anything had been missed — the chaos scenario measured
**380 events silently skipped**. It read as done because `subscriber_lag`
had shipped as a *metric* and not as the error.

A pruned offset is now refused by name, carrying how far behind it fell
and where to resume. An operator streaming events gets a 410 with the
code **before** the success header, because after a 200 there is nowhere
left to put an error and a reader handed fewer events than it asked for
cannot tell that from a quiet hub. The reactor resumes at the oldest
surviving event rather than the end, and records the loss in a warning,
an event and a counter.

### A queued job could be delivered twice

Found as an intermittent CI failure that had been written off as a flake.
The hub's job record was read, changed and written back by several
goroutines and the write replaces the whole file, so a queued job's spool
entry came back from the dead and the node would be sent the job again on
its next connection — a second run of an instruction issued once.

`job.Cache.Update` does read-change-write under a per-job lock and hands
the mutator what is on disk. Removing the lock makes the test report **1
of 40** writes surviving.

### An older hub cannot truncate a newer one's job records

A record round-trips through `job.Job`, and `encoding/json` drops every
field the struct does not have. The record carried no version marker, so
a hub could not tell a record a newer hub had written from one of its own
— eleven keys in, nine out, silently. That is the rollback case, one
`git checkout` and one `make install` away on a fleet built from source.

Records carry `halite.job/1` now. A schema this build does not know is
readable and not writable: `jobs list` on a rolled-back hub keeps
working, and both writers refuse rather than truncate.

Checking what SPEC 31's Upgrade row asks about also settled a question
worth stating: **halite does not share Salt's requirement that the server
be upgraded first.** An unknown message type reaches the node's default
branch and the stream stays open; nothing calls `DisallowUnknownFields`,
so unknown request fields are ignored. Neither order is forced. That
tolerance was accidental, and it is a guarantee now with a test on each
direction. The ALPN is the one place skew is fatal, and it is frozen.

### `apparmor`, `snap`, `dpkg`, `debconf`, `netplan` and `pf`

Six platform modules, and `apparmor` closed three of SPEC section 15's
rows at once — it is named in 15.2, 15.5 and 15.3's Debian row. It reads
securityfs directly rather than shelling to `aa-status`, which lives in
`apparmor-utils` and is not installed by a default Ubuntu, so a node can
be enforcing thirty profiles with no way to run the tool that reports
them.

`snap` exists because snapd keeps its own database and a snap is
invisible to `pkg.list_pkgs`. It refuses a `version`, because snapd
refreshes snaps four times a day and cannot be stopped from doing so, and
declines to infer `--classic` from the store's say-so.

`pf` is the `firewall` module's second provider and the first to reshape
that interface: it refuses a default policy, because pf has none. It
manages an anchor rather than `pf.conf`, and refuses to load rules into
an anchor `pf.conf` does not reference — which pf would accept, list
back, and never evaluate.

### `jail`, and SPEC 15.3's FreeBSD row complete

`jail` lists, inspects, starts and stops FreeBSD jails, with a
`jail.running` state for the ones `jail.conf` defines. It does not write
`jail.conf`: a module that did would own every jail on the host including
the ones somebody else defined, and a file is `file.managed`'s to own.

It reads `jls --libxo=json` rather than the table, and that is a decision
rather than a preference. `pf` had just cost a real defect by comparing
its own rendered text against another program's output on an assumption
nobody had checked; where a platform offers a structured interface,
parsing the human one is choosing the surface that bit us. More to the
point, a test runs the **real** `jls` on CI's FreeBSD runner and feeds
its output to the same parser — the test `pf` did not have. A host with
no jails still proves the envelope, which is the part this build had to
guess at.

What is still assumed is marked as assumed: the field names inside a
jail entry need a host with a jail running.

With it, **SPEC 15.3's FreeBSD row ships entirely** — the first row to.

### What a real pf found

`pf` ran on a FreeBSD host the evening it shipped and found a defect in
itself. pf does not print back the text it is given: it reprints from its
parsed form, writing `port = 9999` and appending a pass rule's default
flags and state tracking. So no rule ever matched itself — both of the
host's rules were reported as added on every run and `firewall.absent`
could remove neither.

The module's own comment had asserted the opposite and nothing had
checked it, and the idempotence test passed because its fixture was
written in the module's own spelling: this build's text compared against
this build's text, agreeing. Both sides are normalized now, and the
fixture is what the host returned.

### CI installs the toolchain go.mod pins

Every job said `go-version-file: go.mod`, and `setup-go` reads the `go`
directive from that file — a floor, `1.26.0` — rather than the
`toolchain` directive, which is the pin. So a runner installed the floor
from the action's own cached source and then fetched `1.26.6` from
`proxy.golang.org` through `GOTOOLCHAIN=auto`: over the network,
uncached, before a line of this repository compiled.

Twelve jobs a push each carried that. One of them died in `setup-go`'s
own `go env GOPATH` when the fetch failed, which is how it was noticed.

The workflows name the pin now, so the toolchain arrives from the same
place the floor did and `GOTOOLCHAIN=auto` has nothing to download. That
puts the same version in two files, so a test holds them together in
both directions: a `toolchain` bump that forgets a workflow fails, and a
workflow naming a version go.mod does not pin fails.

### CI runs every leg on four platforms

`ci.yml` runs `fmt-check`, `vet`, `policy`, `build-all` across all
seventeen targets, the suite and the race detector on Linux, Windows and
macOS, the suite on FreeBSD in an emulated virtual machine, `fips-test`,
the Salt differential, and the reproducibility check — on every push and
every pull request.

FreeBSD runs in QEMU through `cross-platform-actions/action` in **1m44s**,
faster than the Windows leg. It has since found two defects no other
runner did.

The Windows suite runs as a standard local account rather than as the
runner's administrator, because an administrator's DENY entry does not
deny and a permission test reported the code under test for a condition
the environment never created.

### A node manages its own tree

`halite-node state apply --local` compiles and applies a tree with no hub:
top file, includes, extend, exclude, every requisite including `prereq`
and the `_in` and `_any` forms, ordering with `order` and `order: last`,
and the return schema of SPEC section 11.8. Errors from the whole
compilation are reported together rather than one at a time.

Verified against a real tree on a real machine, not only in tests: a
grain-matched top file with an include, a templated pillar loop, a
`salt://` source, `require` and `onchanges`, converging and then
reporting nothing to do on the second run and reconverging after a
hand-edit.

### A fleet is enrolled and driven from a hub

`halite-hub serve` is the control plane of SPEC section 6: one mutual-TLS
port, an enrollment CA of its own, and NDJSON over a stream the node
opens outward. A node generates its key, asks to enrol, and waits; an
operator compares the fingerprint out of band and accepts. `halite-node
enroll`, `renew`, and `connect` are the other half. There is no
pre-shared secret and no key an operator has to copy.

`halite-hub run '<target>' <fun>` resolves the target against the grains
each node reported, records the job with its expected respondents
*before* delivering it, and gathers the returns from the job cache. A
missing return is therefore detectable rather than invisible, which is
the difference between "it said no" and "it said nothing" — and the
command exits 1 and 3 for those two things.

An operator edits the tree on the hub and the fleet converges to it,
which is the exit criterion SPEC section 32 names for the phase. A node
compiles against the hub's tree, caches what it fetched, and asks
conditionally afterwards, so redeploying an identical tree costs a round
trip and no transfer. Pillar is compiled on the hub, per node, from the
identity on the certificate — so a node holds no other node's secrets
and has no way to ask for them.

`--batch` belongs to the hub rather than to the terminal. In Salt it
lives in the CLI, so closing the terminal abandons the run with half the
estate updated and no record of where it stopped; here the group has its
own record, `jobs active` says what is in flight, `jobs resume` picks up
a batch a hub restart interrupted, and a safe limit stops the rest of the
estate getting the same broken change.

Every submission is authorized against one policy file that denies by
default — including when the file is absent, which the hub says at
startup rather than treating as permission. A wildcard never grants a
function that runs arbitrary code, and the set of those comes from the
signatures the build ships rather than from a list, so a function marked
in a later build is covered without anyone remembering.

The event bus is a durable segmented log, not Salt's in-memory one. A
subscriber resumes from an offset, so a restart is lossless and an
incident can be reconstructed afterwards — which is exactly what a Salt
estate discovers it cannot do during one. A node's events are namespaced
under its own ID whatever tag it asks for: in Salt a minion can fire any
tag onto the master's bus, and a reactor listening on that tag turns that
into fleet-wide execution. <!-- lexicon:allow -->

Verified with real processes rather than only in tests: a hub and two
nodes, a highstate driven across both, applied, and run again to
convergence. [DIVERGENCE 5.11](docs/DIVERGENCE.md) says what that
established, what it did not, and the defects it found that the tests had
not.

### Values keep their type across the wire

An ordered mapping is a mapping wherever it goes, and a 64-bit integer
is still that integer when it arrives. Neither was true: the standard
JSON encoder cannot see the ordered model, so every structured argument
an operator typed reached the hub as a position record —
`run '*' state.apply pillar='{"a":1}'` among them — and three decoders
turned every number in a payload into a float64, which SPEC 6.4 says
they must not.

`event.send` and `pillar.refresh` work on a node with a hub. Both had
been registered as stubs telling the caller they needed a phase that was
already delivered, so a tree using either failed on every node. An audit
now reads the stubs out of the source and fails on any that names a
phase that has landed.

### Functions that run on the hub

`halite-hub runner <module.function>` is the old `salt-run`, and the
start of phase 3. It is a request to the hub even when it is typed on the
hub, because an operator authenticates with a certificate and being
logged in is not one.

A runner is granted by the `runners:` list of a role rather than by
`functions:`. Permission to ask the hub a question and permission to run
a command on every node are different permissions, and Salt's
`external_auth` conflating them is how a `@runner` grant turns out wider
than it looked. A runner that then reaches the fleet —
`saltutil.refresh_pillar` does — is authorized a second time as the job
it dispatches, so the narrower grant cannot become the wider one.

Forty-two functions across `jobs`, `manage`, `key`, `nodegroups`,
`pillar`, `cache`, `fileserver`, `event`, `saltutil`, `survey`, and
`error`. Every call gets a jid, is filed in the job cache with the
principal that asked for it, and puts `halite/run/<jid>/new` and its
return on the bus — so "who asked the hub to accept that key, and when"
has an answer on disk.

The other forty names in SPEC 19.2's inventory are registered and answer
with the phase they arrive in, and `halite-hub runner list` prints the
whole inventory either way. Leaving a name out of the registry would make
"orchestration is not written yet" and "you have mistyped
`state.orchestrate`" the same message at the terminal, and an operator
cannot tell those apart.

### Orchestration, with a timeline and a resume

`halite-hub orch run <sls>` compiles an orchestration on the hub and
drives it across the fleet. The SLS syntax is Salt's, and so is the
meaning: an orchestration here *is* a state run whose modules act on the
fleet, compiled and executed by the same compiler and runner a node
uses. `require`, `onfail`, `prereq`, and ordering therefore mean exactly
what they mean in a highstate, and a rollback step is expressible
because `onfail` is the real thing rather than a second implementation
of it.

A run is a first-class record with its own jid, kept on disk: every step
in the order it ran, the job each dispatched, and the per-node returns.
`orch show` prints it, and `orch resume <jid> --from <step>` runs again
from a named step, carrying the earlier ones forward as they finished so
the requisites pointing back at them are satisfied. Salt cannot resume,
and that is what makes a long deployment orchestration usable after one
step fails. A resumed run is judged by the steps it ran, not by the
failure that made someone resume it.

Every step is authorized twice — once as the orchestration, again as the
job it dispatches — so permission to run an orchestration is not
permission to run whatever it happens to name. `--test` sends state
steps out with `test` set, because a state honours test mode by
contract; it does not dispatch an execution function at all, because
finding out what a test run would do by running it is how a test run
becomes a deployment.

### The fleet, over HTTP

`/v1/run`, `/v1/jobs`, `/v1/nodes`, `/v1/keys`, `/v1/orch`, and
`/v1/pillar/{id}`, with Salt's netapi client types preserved so an
existing CI job posts the shape it always did.

Every request is authorized twice, against the same policy file. The
operator behind the token is authorized at the API — without that,
logging in would hand out the service's whole authority. The service
then forwards under its own certificate and the hub authorizes that,
which is what makes it a client rather than a component: compromising it
yields one grant, not the control plane.

The roles a token was issued with are what decide. A role granted after
the token was handed out does not widen it, and one taken away is a
reason to revoke rather than a change that applies mid-session.

A job records both identities: the certificate the hub authorized, and
the operator it was submitted for. The second is recorded and never
trusted — the hub reads identity from the connection and nothing from
the body — but "who really asked for this" now has an answer that is not
a service account.

Reading a node's pillar needs the role to name it. A wildcard never
carries it, because a role written to let someone restart a service
should not read the estate's secrets.

### An API that knows who is asking

`halite-api serve` runs. It is a client of the hub, not a component of
it: it holds its own operator certificate, and its worst case is bounded
by the policy that certificate is bound to. In Salt the API process
loads the control plane's configuration and calls into its internals, so
a flaw in the API is a flaw in the control plane. <!-- lexicon:allow -->

Local accounts are PBKDF2-HMAC-SHA-512 through the standard library.
Each hash carries its own cost, so the floor can be raised without
invalidating what is already stored — and a hash below the floor is
refused rather than quietly re-hashed, because accepting it silently is
how it stays. TOTP is there for a second factor.

A login that fails says one thing however it failed, and an account that
does not exist is verified anyway so the answer does not come back
faster for a name nobody has. Which of the three it was is in the log:
the difference between "no such account" and "wrong password" is the
difference between a guess and a confirmed name.

A token is 256 bits from crypto/rand stored as a SHA-256 digest, so a
token file that is read is not a set of working credentials. Both
expiries, an optional source network, roles frozen at issue, and
revocation individually or by principal. The secret is returned once and
appears in no log, no event, no error, and no URL.

### The bus, out and in

`GET /v1/events` streams the event bus as SSE. The `id:` of each message
is the bus offset, so a client that reconnects with `Last-Event-ID`
resumes at the event after the last one it saw rather than at "now" — a
stream that silently restarts at the present is the difference between
an audit trail and a sample. `GET /v1/ws/events` carries the same events
over a WebSocket, hand-rolled against the standard library because SPEC
4.2 allows no third-party code: masked client frames required,
fragments reassembled, a length claim refused before anything is
allocated for it, and a ping every thirty seconds so an intermediary
does not close a quiet stream.

Both transports share one filter rather than implementing it twice. A
tag naming a node reaches only a caller whose policy targets that node;
an event about no node in particular reaches any caller the policy
grants something; a principal bound to nothing sees nothing. Two
authorization paths over the same events would be two chances to leak,
and the one that leaks is the one nobody tested.

`POST /v1/hook/{path}` takes deliveries the other way. It is
authenticated by construction: there is no setting that produces an
unauthenticated hook, and one configured without a credential is refused
when the file loads rather than served. HMAC-SHA-256 over the timestamp
and the raw bytes together, a replay window, a nonce cache, a
content-type allowlist, and a body limit.

A delivery becomes an event under `halite/hook/<path>` carrying the
principal it authenticated as, so a reaction decides on that identity
and never on the payload — which was written by whoever sent it. The
hook's principal is an ordinary RBAC identity with an ordinary binding,
so a hook that may cause a deployment says so in the policy file.

The nonce is recorded once the delivery has landed on the bus, not when
the signature verifies. Recording it earlier is strictly safer against a
replay and costs more than it saves: a delivery that fails downstream is
one the sender will retry carrying the same signature, and refusing that
as a replay turns a transient fault into the lost event a webhook exists
to prevent.

### Metrics, on all three components

Prometheus text exposition, written directly. SPEC 26.2 says the format
is documented and stable and needs no client library; SPEC 4.2 says a
dependency in the supply chain of a control plane needs a better reason
than saving a hundred lines of formatting.

`GET /v1/metrics` on the API is the estate's scrape target, and it is
the only part of the control plane a scraper can reach — the hub speaks
its own ALPN protocol over mutual TLS. It answers with both expositions,
its own and the hub's, fetched under its own certificate and merged.
Merged, not concatenated: both components expose `halite_build_info`,
which is what its `component` label is for, and the format allows one
`# HELP` per metric name in a document. Concatenating them produces a
body a scraper rejects entirely, so the failure arrives as "no metrics
at all" rather than as one duplicated family.

A hub that cannot be reached does not fail the scrape. The reason comes
back as a comment, which a scraper ignores and a person reading the body
sees, and the service's own numbers survive — one of which counts how
often this happens.

The hub has the same endpoint behind its ordinary operator certificate,
granted as the runner `metrics.show`, and `halite-hub metrics` to read
it. An unauthenticated scrape endpoint on a control plane tells anyone
who asks how many nodes it has, what the estate runs, and when a
deployment went out.

Two decisions the format does not require. A family is declared before
anything has been observed, so that SPEC 26.2's rule — every bounded
queue and every drop path has a counter — can be checked by a scraper
rather than by reading the source. And a family holds at most 512
series, the excess counted under `__overflow__`: every label the
specification names is written by something outside the program, and an
estate with a thousand distinct states would otherwise turn one family
into a thousand series.

A node dials the hub and is dialled by nothing, and `metrics_listen` is
the one deliberate exception: set, the agent serves `/v1/metrics` on
that address and nothing else, and an unrouted path gets a 404 rather
than a description of what might be there. Unset, which is the default,
a node opens no port at all. DIVERGENCE 1.13 records it.

There is no plaintext mode. A node's exposition says which functions
ran, which extensions, and when a deployment went out, which is the
argument that put the hub's endpoint behind a certificate and the API's
behind a token; it does not weaken because the subject is one machine.
The node's own `node.crt` is deliberately not reused — it is issued
with `ExtKeyUsage: ClientAuth` and carries no DNS or IP name, so Go
refuses it as a serving certificate and a scraper would have nothing to
verify it against. `metrics_tls_cert` and `metrics_tls_key` are ones
the operator supplies, exactly as `halite-api` takes `tls_cert`, and
`x509.certificate_managed` can keep them renewed from the tree.
`metrics_client_ca` goes further and refuses a scraper that presents no
certificate of its own.

Neither a missing certificate nor an address already in use is fatal.
Both are warned about, naming the setting and the address, and the node
goes on running jobs: a node that refused to start over its metrics
certificate would be one no highstate could reach to fix the
certificate.

Only the agent serves it. A one-shot `halite-node call` is a fresh
process whose counters start at zero and whose lifetime is a second;
there is nothing for a scraper to reach.

Two certificates face opposite ways here, and confusing them is the
commonest way to get a target that will not come up: the node's serving
certificate proves the scraper reached the node it meant to, and the
scraper's client certificate proves the thing scraping is allowed to.
`docs/metrics.md` works both through with commands that were run rather
than composed — the hub route, where `x509.create_certificate` signs
from the enrollment CA whose key is already there and the pair is
copied out, and the tree route, where `x509.certificate_managed` renews
from a metrics CA of its own. Never the enrollment CA for the second:
its key would have to be on every node, and it signs every identity in
the estate.

`ext_key_usage: serverAuth` and a SAN covering the scraped address are
both required, and neither failure names the setting that caused it —
which is the same reason the node's own `node.crt` cannot be reused, as
it has `clientAuth` and no SAN. `keys operator create` takes
`--lifetime`, and the documentation now says to pass it: the default is
thirty days and a scraper cannot notice its own certificate expiring,
so the scrape stops a month after it was set up at whatever hour the
command was run.

That is what closed the gap this entry used to describe. Two things a
node knows and the hub cannot: what its bounded queues discarded, which
never reaches the hub by definition, and where a state run's time went
— the hub sees one duration per job, and
`halite_state_compile_duration_seconds` against
`halite_state_run_duration_seconds` is the tree getting slower against
the machine getting slower, which are different problems.

Twenty-one families became seventy-seven, and the count is checked
rather than counted by hand. SPEC 26.2 names thirty-two and this build
registered twenty-one of them; it now registers thirty, and the two
that are left — `halite_pillar_cache_hits_total` and
`halite_pillar_ext_failures_total` — wait on a pillar cache and on
external pillar rather than on a counter. A test reads the
specification's own table, counts what the source registers, and fails
if [DIVERGENCE 5.23](docs/DIVERGENCE.md)'s arithmetic disagrees, so the
ledger cannot claim a gap that has been filled.

What arrived with them, beyond SPEC's list:

- **The hub's own service metrics.** `halite_hub_requests_total` and
  `halite_hub_request_duration_seconds`, by route. The API had these
  from the start and the hub had none, so "the API is slow" and "the
  hub the API is waiting on is slow" were the same graph. Both services
  now also time their own half of the conversation with the hub, from
  the client rather than at each call site.
- **Certificate expiry.** `halite_hub_ca_expiry_seconds` is the one
  number whose reaching zero takes the estate with it, and it is the
  one certificate nothing renews on a timer.
  `halite_hub_keys_expiring` and `halite_hub_keys_expired` are the same
  question about the nodes, counted apart so a fixed problem does not
  look like a growing one — `halite_hub_keys_accepted` does not fall
  for an expired record, because the record is still there.
- **Drop paths that had no counter.** A node's job queue, its queue of
  returns waiting for the hub, and each beacon's queue.
  `halite_beacon_dropped_total` is counted on both sides: the node
  counts its own, and the hub reads the count out of the overflow event
  the node already sends, so an estate that scrapes no nodes still gets
  the number. SPEC 26.2's rule — every bounded queue and every
  drop path has a counter — now holds across the build.
- **Where a request went.** `halite_event_subscriber_lag_seconds`,
  `halite_gitfs_fetch_duration_seconds` and
  `halite_gitfs_signature_failures_total` — a ref refused for an
  untrusted signature was a log line and nothing an alert could watch,
  against a control SPEC 13.3 makes the difference between serving a
  tree and not.

A route label carries the route and not the identifier in it, on all
three: `/v1/jobs/{jid}` is one series and a job identifier is not, and
under `/v1/files/` the whole tail is collapsed because there the tail is
the file being fetched. Writing the test for that found the first cut
keeping the tail, which would have been a series per file in the tree.

### Returns go somewhere durable

The six returners SPEC 20.3 marks Full: `local` and `file` (append-only
NDJSON, the second with rotation), `local_cache`, `syslog`, `webhook`,
and `smtp`. The seventeen it marks Bridged are named as bridged rather
than omitted — an operator who writes `returner: postgres` has made a
reasonable request, and "postgres is not a returner" would be a lie.

The webhook returner is the one SPEC 20.3 describes in three parts, and
the third is what makes the other two worth having: HMAC-SHA-256 over
the timestamp and the raw body, retry with bounded backoff, and a
durable spool. Without the spool the returns lost are exactly the ones
from the incident that took the receiver down. The backlog goes out
ahead of new returns so the order survives; a 4xx is not retried,
because a request the receiver will never accept would otherwise fill a
disk; and a full spool refuses rather than making room, because a spool
that silently discards is the failure it exists to prevent.

`event_return` ships the whole event stream, which SPEC 20.3 calls the
recommended path to a SIEM. It resumes from a bus offset, so a receiver
that was unreachable for an hour catches up rather than leaving an
hour-shaped hole in the audit trail, and a delivery failure does not
advance the offset.

Syslog is RFC 5424 written directly rather than through `log/syslog`,
which speaks the older RFC 3164 and does not exist on Windows — a
tier-1 platform in SPEC 27.1.

TLS is required wherever a return leaves the machine. The webhook
returner refuses an `http://` url and takes a CA file so an internal
receiver works without anyone reaching for a way to skip verification;
SMTP refuses to send credentials without STARTTLS.

### An operator logs in through the estate's identity provider

SPEC 23.4's two paths: Authorization Code with PKCE for a person, and a
token presented directly for automation that has no browser.

Written against `crypto/rsa`, `crypto/ecdsa`, and `encoding/json`
because SPEC 4.2 allows no third-party code — and because a JWT library
is a place where the accepted algorithm list is somebody else's default.
Here it is ours: the nine SPEC 23.4 names, with `none` absent and every
`HS*` absent. That closes the algorithm confusion attack, where a token
is signed with the provider's own public key as an HMAC secret and a
verifier that trusts the header's `alg` accepts it. The algorithm's key
type is checked against the key that was found, so a header claiming
RSA cannot be verified against an EC key.

Issuer, audience, expiry, not-before, and nonce are all verified. A
token with no `exp` is refused: one that never expires is a password
with a longer name. Clock skew is capped at five minutes however it is
configured, because it is an allowance for drift rather than a grace
period.

The key set respects the provider's `Cache-Control`, bounded at five
minutes and a day, and an unknown `kid` causes one rate-limited refresh.
A rotation is therefore invisible here, and a stream of invented key
identifiers is not a way to make this service hammer the provider on
somebody else's behalf. A token with no `kid` verifies against a set of
one and is refused against a set of several: trying each key and
accepting if any verifies turns key rotation into an attack surface.

Groups map to roles through a table the estate writes. A group with no
entry grants nothing — the provider's directory is not this estate's
authorization model — and an operator whose groups all map to nothing is
told which groups they had, because that is actionable where "access
denied" is not. A session never outlives the assertion it was made on.

### An operator logs in against the estate's directory

A bind-only LDAP client, written against `encoding/asn1` as SPEC 23.3
asks. The surface is the six operations it names, and every LDAP feature
left out is one that cannot go wrong here. Referrals are not chased:
following one means authenticating against a server the estate did not
configure.

There is no plaintext mode. A simple bind puts an operator's password on
the wire, and a client that can be configured without TLS will be, on
the day somebody is debugging something. A StartTLS the directory
refuses ends the login rather than continuing in the clear.

Anonymous bind is refused in both directions. The service account is
required, and an empty operator password is refused before the directory
is asked — RFC 4513 makes an empty password an anonymous bind, which a
directory answers success to, so a client that passes one through
authenticates anybody who leaves the password field blank.

The username never becomes part of a DN. It goes into a filter, escaped
per RFC 4515, and the filter is parsed into BER rather than concatenated
as text: `*)(objectClass=*` in `(uid=%s)` would otherwise turn a lookup
for one account into a match for every account. A filter that matches
two entries is refused, because binding as whichever the directory
listed first authenticates one operator as another.

Groups come from `memberOf`, from a group search with `member` matching,
or both, with nested groups followed to a configured depth for Active
Directory and a membership cycle terminating rather than hanging.

Every failure gives the operator one message, and the log says which it
was. Not as a boolean: "was the directory reachable" gets the commonest
case wrong, because a blank password field is refused here without the
directory being asked and is not an outage.

Checked against `ldapsearch`. A real OpenLDAP client binds over LDAPS to
this build's test directory, sends a compound filter, and parses the
responses, so both halves of the BER are validated by an implementation
this project did not write.

### Extensions run out of process, signed and pinned

SPEC 24.1 names the problem: Salt's extensibility is a Python file
dropped in `_modules/` on the file server, which the agent imports and
runs in process, as root, with no signature requirement. That is a code
distribution channel, and it is load-bearing, so it needed replacing
rather than removing.

An extension is a separate executable speaking length-prefixed JSON over
stdio. Length-prefixed rather than newline-delimited, because a frame
boundary must not depend on an extension never emitting a newline inside
a string. Concurrency is a process pool, so an extension never has to be
thread-safe. A hung one is killed and replaced, so it cannot hang the
agent. A protocol violation kills the process rather than failing the
call: an extension that sent something unreadable has lost its place in
the stream, and its next frame answers a question nobody asked.

A bundle is signed with Ed25519 over a Merkle root of its contents and
verified on every load, not once at fetch — the cache is a directory on
a managed node. Verification runs in both directions: a listed file
whose digest is wrong is tampering, and an unlisted file that is present
is one nobody signed, sitting somewhere the extension can load from. The
root covers paths as well as contents, so a bundle cannot swap which
file is the executable without changing what it is signed as, and the
signed message carries a domain separator so a bundle signature can
never be replayed as a signature over anything else.

It is pinned by version and digest. The version is a label the publisher
controls; the digest is not.

`sys.list_extensions` reports what actually confines an extension on the
machine in front of you — the process boundary, the dropped identity,
the resource limits — and names what does not: Landlock, seccomp,
`pledge`, `unveil`, and Windows job objects are SPEC 24.3 and are not
built. An operator should not have to read the specification to find out
which rows of its table are real here.

An extension's functions are marked `arbitrary_code`, so a wildcard in
the RBAC policy never grants one. A name that collides with a built-in
is refused rather than overriding it: in Salt, a file on the file server
can change what `service.running` does.

Bundles are delivered by the file server under `_ext/` and fetched with
`saltutil.sync_all`, whose Salt name is kept and whose meaning is
stated: synchronizing fetches, it does not load, and what is running
does not change until the node restarts. A bundle is verified in a
staging directory and moved into the cache only if it verifies, so a
node running a good version does not lose it because somebody published
a bad one.

SPEC 20.3's seventeen bridged returners — postgres, redis, kafka, and
the rest, each needing a driver a control plane does not link — are
extensions of kind `returner`, found by name. Configuring one no longer
deadlocks the node: a returner extension arrives through
`saltutil.sync_returners`, which needs a running node, so a name this
build does not have fails every return with the reason rather than
stopping the node from starting.

For a formula that carries custom Python, `halite-hub migrate
--bridge-skeleton <dir>` writes one Go command per module with the
function names, parameters, and defaults read from the source. The
porting job does not go away — SPEC 24.6 says so plainly — but it stops
being unbounded. Every generated function returns an error, so a bridge
that was generated and forgotten fails loudly rather than answering
nothing and looking as though it worked.

### The state tree can come from git

SPEC 13.3's git file server, through the system `git` binary. That
replaces pygit2 and libgit2 — together a large C dependency with its own
CVE history — and means an estate gets its operating system's git
patching cadence rather than this project's.

A bare mirror is fetched and verified; the ref that is served is
materialised into a directory that becomes a `roots` search path. The
manifest, the hashing, the ignore globs, the conditional requests and
ranges are all the existing code. A gitfs that served blobs through its
own path would be a second implementation of file serving, and the
second one is the one with the traversal bug in it.

A branch becomes an environment. Tags do not unless the estate asks:
every tag becoming one turns a release history into a file server.
Roots come first, so a local directory still shadows a repository for
the same path.

`gitfs_verify_signatures` is a control rather than a log line. A ref
whose tip commit or tag is not signed by a key in `gitfs_keyring` is not
served. Verification with no keyring is refused, because checking
against the hub user's own GnuPG home would pass for whatever that user
happens to trust — which is not a decision anybody made.

A repository that goes unreachable does not empty the file server, and
neither does one whose refs are all refused: the last tree that verified
stays, because a network blip or a withdrawn signing key must not take
the estate's state tree away. A branch deleted upstream does stop being
served, because an estate that keeps applying a tree nobody maintains is
the other failure.

`git://` and `http://` remotes are refused unless the remote says
`insecure: true`. A state tree fetched over an unauthenticated transport
is whatever the network says it is.

### The state tree can come from S3

SPEC 13.4's S3 backend, with SigV4 signing written directly. The whole
of what is needed is a canonical request, a string to sign, a key
derived over four HMAC-SHA-256 rounds, and an Authorization header;
importing the AWS SDK would add hundreds of packages to satisfy it.

A signing algorithm's failure mode is a signature that does not verify,
so an implementation agreeing with itself proves nothing. This one is
checked against AWS's published derivation of the signing key for its
documented example credentials, and against an S3 that recomputes the
signature with its own implementation.

The details that are easy to get wrong: the path is not re-encoded,
because a key holding a literal `%2F` and a key holding `/` are
different objects; a space in a query value is `%20` and never the `+`
that Go's `QueryEscape` produces; every header is signed, because one
left out is one a proxy can add; and the session token is set before the
canonical headers are built, because a token added after signing can be
stripped in flight.

Credentials resolve in SPEC 13.4's order — configuration, environment,
container endpoint, instance metadata — with **IMDSv2 only**. IMDSv1 is
a plain GET on a link-local address that any process on the instance can
make, including a server-side request forgery in an application running
there, and falling back when v2 refuses would give the hardening away
for a convenience nobody asked for. IRSA is tried first when configured,
because a pod holding a web identity token has it instead of the node's
role.

Endpoints and the STS host are built from a partition value rather than
hardcoded to `aws`: one built for the commercial partition is wrong in
GovCloud and in China.

### A machine with no agent can still be driven

`halite-hub ssh`, SPEC section 21, replacing `salt-ssh`. It is simpler
than the original for one reason: it has a static binary to push. Salt
ships a Python "thin" tarball and then has to find or bootstrap a
compatible Python on the target, which is where most `salt-ssh` failures
come from.

The connection is the system `ssh` binary rather than a linked library.
That is what makes an estate's `ssh_config`, `ProxyJump`,
`ProxyCommand`, certificate authentication, agent policy, and
`known_hosts` handling work without any of it being written again here —
and it means `paramiko`, the largest dependency in `salt-ssh` and the
source of its most persistent bugs, is not replaced by anything.

The binary is pushed once, verified by digest after transfer, and cached
under `<thin_dir>/<digest>`, so a second run skips the transfer. It
takes its cached name only after verifying, so a concurrent run never
finds a half-written binary, and a target with no digest tool at all is
a refusal rather than an unverified executable.

Pillar and the state tree are compiled on the hub and sent with the job.
A target therefore holds no tree, no pillar, and no other target's
secrets — the same property an enrolled node has. It uses what the hub
sent and only that: a local fallback would compile against whatever a
previous configuration system left on the machine.

ssh hands its command to the target's *login* shell, and a login shell
is not always POSIX. Every setup script goes over stdin to `sh -s`,
where no quoting is involved at all; the one command that cannot — the
job invocation, whose stdin carries the job — takes values that are
validated rather than escaped, because the POSIX escape for a quote does
not survive every shell.

The return is framed, because a login banner, a motd, a sudo lecture,
and a `.bashrc` that echoes something all arrive on the same stream.

Rosters are `flat`, `sshconfig`, `cache`, and `ansible` — the last
because many estates have an inventory already, and asking them to write
the same list of machines again to try this is asking them not to try
it. Targeting is the ordinary grammar against the roster's grains.

SPEC 21.3's limitations are stated rather than worked around: with no
persistent connection there are no beacons, no scheduler, no mine, no
presence, and no node-initiated events for an agentless target.

### A running node can be changed without restarting it

The nineteen management functions of SPEC 16.1 and 20.1 act on the
running engines. A watcher or a schedule that can only be changed by
restarting the node is one nobody changes during an incident, which is
when the reason to change it usually arrives.

Disabling holds without forgetting, so enabling afterwards restores
exactly what was there. Modifying keeps what the change did not mention:
a beacon turned off during an incident stays off when someone fixes its
threshold, and a job keeps its last run so an interval does not restart
every time it is adjusted. `schedule.run_job` runs one job now, out of
its turn and without splay, and leaves the schedule alone.

A change lives in memory until `save` writes it to a file of the node's
own under `beacons.d` or `schedule.d` — numbered last, so a runtime
change beats the file it was made against, and never over what a package
manager put there. What it writes parses back into the same beacons and
jobs, and a person can edit it.

### The mine

`mine_functions` on a node computes values and publishes them; a state
on another node reads them. That is how a load balancer's configuration
learns its backend list, and the backends are what said it.

The store is on the hub rather than passed between nodes: a node asking
another node directly would be a second authorization surface and a
connection in the wrong direction. A node publishes under the identity
on its certificate and no other, which is what makes the answer worth
believing.

Reading is the peer interface, and it is deny-by-default in the one RBAC
policy rather than in Salt's separate `peer` dialect. A grant names the
functions and the targets and nothing wider. `allow_tgt` sits on top of
that as the publisher's own restriction — a node publishing something
sensitive decides who may see it without trusting every reader's policy
to be right.

### A scheduler that gets the clock right

`schedule:` runs jobs on a node with no hub involved, which is how a
node keeps itself converged and matters most exactly when the hub cannot
be reached.

The cron parser is written directly. It implements standard cron's
surprising rule — both day fields restricted means *either* matches — so
a crontab moved here keeps meaning what it meant, and it refuses `L`,
`W`, `#`, `?`, and a seconds field by name, because a `0 0 L * *` that
quietly runs on the first of the month is worse than one that will not
load.

Time handling is where missed runs come from, and SPEC 20.1 spells it
out. Schedules evaluate on the wall clock out of Go's embedded time zone
database, so the node needs no tzdata package. An hour that repeats runs
a job in it once rather than twice. An hour that is skipped runs it once
at the transition — computed, because Go resolves a nonexistent local
time to one side of the gap without saying which.

`splay` comes from crypto/rand: a fleet whose splay is predictable has
arrival times anyone who knows the schedule can predict.

A scheduled job's return goes to the `local` returner — append-only
NDJSON on the node — which is what SPEC 20.3 makes the default. Sending
it to the hub is `local_cache`, and the hub refuses a return for a job
it never dispatched.

### Beacons, and the loop closes

`beacons:` on a node starts the watchers of SPEC section 16, and what
they see goes to the hub's bus where the reactor is waiting. A file
edited by hand, and the estate does something about it.

A beacon is a function over the node's own execution modules rather than
a second reader of the system: `diskusage` asks `disk.usage`, `service`
asks `service.status`. It is portable wherever its module is, and a
beacon and the state that manages the same thing cannot disagree about
what the thing is.

Seven are built — diskusage, load, memusage, service, filechanges,
cert_info, status — and the other seventeen names in the inventory say
when they arrive. A configuration naming one that is not built stops the
node rather than leaving the watcher silently absent, which is the worst
available outcome for a watcher.

The controls are the design rather than a refinement, because beacon
events are the classic self-inflicted denial of service: a token bucket
per instance, identical events collapsed into one carrying a count, a
bounded queue that reports what it dropped, and
`disable_during_state_run`, which is how a state run is stopped from
firing the beacon that triggers the state run.

`inotify` is not built: it needs raw syscalls through a module SPEC 4.2
leaves as an open question. `filechanges` polls on digest and metadata,
which is what the specification names for platforms without a notifier.

### Reactors, authorized and unserialized

`reactor:` maps an event tag glob to the reaction SLS the hub runs when
a matching event arrives. The four reaction types and the SLS syntax are
Salt's, so an existing reaction translates unchanged. Two things are
not.

A reaction runs as a named principal and is authorized by the policy
exactly like a human caller. Salt's reactor runs with the control
plane's full privilege, so a node that can fire the right event can
cause arbitrary fleet-wide execution; an entry here that names no
principal gets a restricted default bound to nothing, and stays refused
until someone writes what it may do.

And it does not serialize. Salt's reactor is single-threaded, so a burst
becomes a backlog and the backlog becomes an outage — the most common
scaling failure in a Salt estate. This is a worker pool with same-chain
events hashed to a fixed worker, a bounded queue that drops the oldest
and reports the count rather than blocking the bus reader, and per-glob
debounce, deduplication, and rate limiting. A reaction that fails to
render or dispatch says so on the bus; Salt fails that silently, and the
event does not come again.

`runner reactor.test` renders what a tag would fire and prints what it
would dispatch — including what the policy would decide — without
dispatching any.

### The dialects, held to their own specifications

The **YAML 1.1 subset** parser of SPEC section 10.1, with ordered
mappings, anchors, aliases, merge keys, block scalars with correct
folding, and a node budget that stops an alias bomb. It runs the YAML
Test Suite on every `go test`: 331 of 402 cases agree, 34 disagree by
design under section 10.1.2, and 37 are recorded gaps. The dialect SPEC
10.1 actually asks for is PyYAML's rather than the standard's, so 114
documents also go to PyYAML itself and the *resolved type* is compared
as well as the value — the two agree on every character of `mode: 0644`
and can still disagree on whether it is a string or the integer 420.
That found SPEC 10.1.3 stating PyYAML's behaviour incorrectly twice
more, for `0o17` and `1e3`.

The **Jinja-compatible template engine** of section 10.2, with the
statements, filters, and tests that section names, strict undefined by
default, and deterministic seeding so a `--test` run and the run after it
agree. It runs two corpora: 198 cases extracted from Jinja's own test
suite, of which 157 agree and 26 are outside the subset by design, and
123 written here for the surface those cannot reach.

Both corpora are enforced in both directions — an unrecorded disagreement
fails, and so does a recorded one that has been fixed — so neither can
quietly go stale.

### 44 execution modules, 20 state modules

240 execution functions and 56 state functions, against a specification
naming roughly 90 modules and 46. Every one is listed, with its
parameters, in [docs/modules.md](docs/modules.md); every gap is listed in
[docs/DIVERGENCE.md](docs/DIVERGENCE.md).

`x509` is worth calling out. Salt's needs M2Crypto or `cryptography`
compiled against OpenSSL headers, which is the most common reason a Salt
install fails; this one is `crypto/x509` and needs nothing. Its
`certificate_managed` also converges, where Salt's re-issues on every
highstate — a re-issued certificate has a new serial and a new expiry, so
it never matches what the last run left.

An existing `#!yaml|gpg` pillar works. SPEC 12.6 fixes the shape and this
follows it: shell out to the system gpg, link no OpenPGP library, take
the binary, home directory, and timeout from configuration, and pass the
ciphertext on standard input and never on a command line. Salt's
`gpg_keydir` maps onto `gpg_home` through the compatibility shim.

### The departures from Salt, each with a switch

Undefined template names are an error naming the file, line, and
identifier. `cmd.run` takes an argument vector and a shell is explicit
and logged. Command line arguments are strings unless the signature says
otherwise. Duplicate YAML keys are an error naming both lines. A
regular expression RE2 cannot express is refused by name rather than
quietly failing to match. `--test` is a contract enforced by a shared
harness every state module passes.

Each is described in the table in [README.md](README.md) with the
specification section that defines it, and each has a setting that
restores Salt's behaviour for a transition.

### Documentation

[Getting started](docs/getting-started.md), [writing
states](docs/states.md), [operations](docs/operations.md), [coming from
Salt](docs/from-salt.md) as a step-by-step migration, [migrating from
Salt](docs/migrating-from-salt.md) as the reference for what differs,
and a [command reference](docs/command-reference.md) giving every Salt
command and what to type instead — plus a module reference and a
configuration reference generated from the code and checked against it
by a test.

The configuration reference explains each of the 255 settings in the
topic it belongs to, saying which of the three programs reads it, when
to change it, and what it interacts with. A test requires every setting
to carry that explanation, so one cannot be added without it.

The prose is checked too, as far as prose can be. A test runs every
command the matrix presents as working and confirms that every command
it promises in a later phase is one the binary already knows the name
of; another reads any sentence stating how many functions ship and
compares it with the registries.

Example configurations live in `contrib/examples/`, and a test loads
each as the program it is written for and fails on any warning —
commented settings included, because most of what an example teaches is
commented out and a typo in one would otherwise ship as documentation of
a setting that does not exist. A worked `policy.yaml` and `accounts.yaml`
go through their own parsers with the decisions their comments describe
asserted, and the account file's hashes are proven unusable so it cannot
quietly acquire a working login.

Service files for FreeBSD `rc.d` and systemd are in `contrib/`, with
FIPS drop-ins beside them. Three checks hold them to the tooling: no
unit may offer a reload while `SIGHUP` terminates the process, no rc.d
script may use the variable names `rc.subr` reserves, and one that
supervises with `daemon(8)` must name the process it supervises. The
rc.d family has been exercised against the real `rc.subr`, and
`halite-node.service` by an Ubuntu node that enrols and applies a
highstate under it. The hub and API units have not been run.

### The tests the specification asks for

Of SPEC section 31's fourteen layers: unit coverage on every package, the
YAML conformance suite, the template corpus, the state-module conformance
harness (stronger than specified — it also checks that test mode changed
nothing), all five named property tests, fuzzing of the YAML parser, the
template engine, and the target parser, the dependency-graph assertion,
and the FreeBSD half of the version-comparison differential.

The **differential against Salt** — SPEC 31's primary correctness gate —
runs, against Salt 3006.25 and 3008.2. It compiles a corpus of trees
with both implementations and compares all three things the section asks
for: the low state, the pillar, and the state results, the last as
test-mode predictions rather than as an apply, since applying needs
somewhere to apply. `HALITE_SALTDIFF_TREES` points it at a real estate's
tree, and doing that to one found ten defects in an hour — among them a
`names:` entry whose own arguments were dropped, which on
`file.managed` meant seven scripts would have been overwritten with
empty files.

Absent, and recorded as such: the comparison of what an apply actually
does, which needs the containerised harness; the integration and scale
suites; and `govulncheck`. The chaos and upgrade layers have since been
built and have their own sections above, and reproducible-build
verification runs on every tag.

### A relay serves a segment and answers upstream as one client

`relay: true` makes a hub a relay of SPEC 5.3. It serves its own nodes —
issues their certificates, dispatches to them, files their returns — and
presents itself to its upstream as a single connected client. Nodes
behind it enrol with it, not with the upstream, and the upstream holds
no key for them: what it holds is the relay's assertion, accepted only
from a certificate its policy grants `relay.proxy`, and refused for any
node that relay has not claimed or that is connected to the upstream
directly.

From upstream the segment is ordinary. `manage.up` lists the relayed
nodes, targeting matches them, a job goes down the relay's stream naming
the node it is for, and the return is filed against the node that ran
it. Depth is capped at two, because unbounded nesting is how a syndic
estate becomes undebuggable.

Two things the syndic does not do. Returns are spooled durably while the
upstream is unreachable and drained oldest-first when it returns, so an
outage delays returns rather than losing them; and event forwarding is
by tag glob — `relay_event_tags` — so a busy segment can send its job
returns upstream and keep its beacon chatter local. Empty forwards
nothing, which is the default.

Verified as three processes on one machine, and
[DIVERGENCE 5.14](docs/DIVERGENCE.md) records the six defects that
found, all of which the tests had passed: a relay that panicked before
it connected, relayed nodes that no job could target, returns refused
because the relay never recorded the job it forwarded, a spool discarded
wholesale on every reconnection, one refused entry blocking every return
behind it, and relayed returns tagged with the relay instead of the node
— which made a reactor upstream watching for its own node fire never.
DIVERGENCE 1.8 and 1.9 record what a relay deliberately does not
forward, and what the upstream is trusting it for.

### A FIPS artifact set, and what it refuses

`make fips` builds `halite-hub-fips`, `halite-node-fips`, and
`halite-api-fips` against the certified Go Cryptographic Module of SPEC
27.4, and `make fips-cross` is the release set for the tier 1 platforms.
The build asks each artifact what module it carries and refuses to
finish if the answer is wrong — `GOFIPS140` is an environment variable,
and a build that loses it produces a working binary with the right name
and the wrong cryptography.

What a binary is, is read from the module at runtime rather than stamped
at link time, so `version` reports what the process is doing rather than
what its builder intended:

```
halite-node v1.0.0+abc123def456 (fips v1.0.0)
fips mode on, module v1.0.0, self-tests passed
```

In FIPS mode Ed25519 is refused by name, TLS key exchange is P-256 or
P-384, and TOTP is refused because RFC 6238 is HMAC-SHA-1. The TOTP
refusal fails closed — the account still declares it needs a second
factor, so a password alone is never enough — and `halite-api` names the
accounts it locks out at startup rather than leaving it to be found at a
login prompt.

`make check` now runs the whole suite twice, once as an ordinary build
and once as a FIPS one. Running it that way the first time found three
tests that assumed SHA-1 and Ed25519 were always available, which is the
assumption any caller would have made.

[DIVERGENCE 5.15](docs/DIVERGENCE.md) records what the lab established,
including the key exchange measured from outside with OpenSSL rather
than read back from the configuration this build sets. 1.10 records the
substantive divergence: `GODEBUG=fips140=on`, which SPEC 27.4 has the
service unit set, does not enforce anything — HMAC-SHA-1 computes
happily under it — so the restrictions are this build's own rather than
the setting's. Under `fips140=only` the module panics instead of
returning an error, which is why the TOTP refusal is load-bearing: an
unguarded second factor took the login handler down.

### A worked authorization policy, and three functions a wildcard was granting

`contrib/examples/policy.yaml` is a commented policy covering the shapes
an estate actually needs: a role scoped to a target pattern with
argument constraints, a read-only role, a runner-only deployer, an
administrator, a break-glass role nothing is bound to, and a relay. It
is loaded by the policy parser in a test with the decisions its comments
describe asserted, so it cannot teach a grant that does not exist.

Writing it found that `cmd.shell`, `file.write`, and `file.replace` were
not declaring `arbitrary_code`, so `functions: ['*']` granted all three
— three of the six functions SPEC 23.5 names as never granted by a
wildcard. `cmd.shell` is the one that mattered: an estate that
deliberately withheld `cmd.run` from a role had handed over a shell
anyway, while the log and `policy show` both reported the control as
enforced.

Found by asking `halite-hub policy test` what it decided rather than by
reading the policy. [DIVERGENCE 5.16](docs/DIVERGENCE.md) has the
detail, and the list is now checked against SPEC's own names.

### A worked account file, and four messages naming a phase that had landed

`contrib/examples/accounts.yaml` covers the shapes a local account file
needs: an operator, an automation identity with no second factor and
narrow roles, an account with TOTP, and a disabled one kept for the
audit. It is loaded by the account parser in a test with its claims
asserted, including that every role it names exists in the example
policy.

Its hashes cannot be logged into — each was made from 32 random bytes
that were never recorded — and two tests keep it that way: one tries
guessable passwords, the other pins the digest of every shipped hash so
a replacement fails whether the new password is guessable or not.

Writing it found `halite-api` still telling operators that OIDC, LDAP,
returners, and the bridge protocol were "still to come in phase 4". All
four ship. `TestNothingClaimsADeliveredPhase` exists to catch precisely
this and had never been told phase 4 was delivered; adding it surfaced
three more — an orchestration step's `ret`, the `saltutil.sync_all`
runner, and the `smtp`, `slack`, and `http` runners. Each named a
delivered phase as the reason it was unavailable, and each now names the
subsystem that is actually missing.

[DIVERGENCE 5.17](docs/DIVERGENCE.md) has the detail.

### Windows gets its own paths, and two settings stop lying

Windows had no case in the filesystem layout, so it fell through to the
FHS branch — and `filepath.Join("/etc", "halite")` is `\etc\halite`
there. A Windows node would have kept its configuration, its enrollment
key, and its cache off the root of whichever drive it started in, none
of them the `%PROGRAMDATA%\Halite` that SPEC 27.3 specifies. The test
asserting the default asserted `/etc/halite` for everything that was not
a BSD, so it would have failed on the first Windows run. The layout is
now computed from the target rather than from `runtime.GOOS` alone, so
all four platforms are checked from one host.

`pillar_roots` was marked hub-only while every masterless node reads it,
which the generated reference then taught. `fileserver_backend` warned
that this build does not serve `s3` and then started the S3 file server
on the next line.

### The migration audit reads pillar as pillar

`halite-hub migrate` is the first command anyone coming from Salt runs.
A single-repository estate keeps pillar in `pillar/` beside its states,
and the state walk recursed into it and read every pillar file as a
state — so a mapping of hostname to values came back as "beastie.example
is not a state function this build ships", marked BLOCKING. Separately,
the pillar-targeting check looked only for a `G@` sigil, so the
`- match: grain` spelling a real Salt tree uses was invisible and the
audit called a tree clean that the compiler refuses.

Against a real estate: before, two blocking findings that did not exist
and none of the four real ones; after, no blocking findings and the four
that predict what a run does.

### The service files do what they say

Reviewed against FreeBSD's `daemon(8)` and `/etc/rc.subr` rather than by
reading them, which found that `rc.subr` reserves `${name}_program` and
assigns it over `command`: the FIPS switch added earlier in this series
used that name, silently replaced `/usr/sbin/daemon` with the halite
binary, and stopped all three services from starting at all.

`stop` and `restart` had never worked on FreeBSD — daemon's `-p` records
the child's pid and `rc.subr` matches it against `procname`, which
defaults to `command`, so rc looked for `daemon` at a pid belonging to
`halite-hub` and reported a running service as stopped.

And `systemctl reload` was an outage: nothing handles `SIGHUP`, so Go's
default disposition terminates the process, and all three long-running
units advertised `ExecReload`. There is no reload; changing
configuration is a restart.

[DIVERGENCE 5.18](docs/DIVERGENCE.md) through 5.21 record all of these,
including what the service-file review could not establish without root
and without a Linux host.

### A directory owned by root no longer breaks things quietly

Running a hub by hand as root and then starting it as a service leaves
directories the service account cannot use, and both places that
happened failed in ways that pointed somewhere else.

`MkdirAll` is satisfied by a directory that already exists, whoever owns
it, so the hub opened a root-owned node cache without complaint and
could read nothing in it. A node whose cached data cannot be read is
skipped during targeting, so every target matched nothing —
`no node matched "*"` immediately after `keys list` showed the node
accepted. Opening a node cache this process cannot write is now a
startup failure that names the directory, and a target that could
consider no node at all reports which nodes and why rather than
returning an empty match.

The rc.d prestart had the same shape: it created the log directory only
when missing, so an existing root-owned one left daemon(8) — already
dropped to the service account — unable to create the log file, and its
message names no file at all.

### `exec_path`: the search path a state actually gets

SPEC 25.4 asks that a spawned process receive an explicit `PATH`, and it
was receiving whatever started the program instead. rc.d, systemd, and
an operator's shell each hand over a different one, so a state that
resolves its binary when run by hand fails under the service — and says
only `executable file not found in $PATH`, which names neither the path
nor the reason it differs.

`exec_path` names it. It replaces rather than extends, and applies to
the program as well as to what it spawns, so `cmd.run`, the package
providers, and the hub's `git`, `gpg`, and `ssh` all resolve binaries the
same way. The hub reads it for exactly those. Left empty the old
behaviour stands.

### A node enrols with a fingerprint and nothing else

A new node needs one thing from the hub, by a route an attacker cannot
tamper with: the fingerprint of its CA. It fetches the certificate from
the hub and trusts it only if it matches, so there is no file to
distribute — one line in `node.yaml` beside the hub address.

`hub_fingerprint` is now **required** to enrol. It was optional, so a
node could take a CA on the strength of however it arrived and check
nothing; and the refusal for a node without a CA told the operator to
pass "the certificate from `halite-hub keys fingerprint`", which prints
a fingerprint — there was no certificate to be had from it, so the
instruction could not be followed as written. Only a CA already pinned
in `pki_dir` is exempt, which is why `connect` and `renew` on an
enrolled node need no fingerprint.

The fetch is the one place in the build that disables certificate
verification, and it replaces the default check with a stricter one
inside the handshake: find a certificate in the presented chain matching
the pinned fingerprint, then verify the hub's own certificate against
that one alone. Both steps are load-bearing. The CA is public, so an
attacker can put the real one in a chain beside their own certificate —
without the second step the node would pin the right CA and still be
talking to the wrong hub. There is a test for exactly that case, and it
fails when the verification is removed.

The hub now presents its CA in the chain it serves, so there is
something to check. It was already returned by `/v1/enroll` and held by
every enrolled node; the private key stays where it was.

`hub_ca_file` remains for a CA you deliver yourself, and does not remove
the need for the fingerprint.

### A file root that is a symlink serves its tree

An estate that keeps its tree elsewhere and links it into the
configuration root — `file_roots` pointing at a symlink — was served an
empty tree. Reading a named file resolved the link; listing the tree did
not, because `filepath.WalkDir` does not follow symlinks and so visited
the link itself and stopped.

The two paths disagreeing is what made it hard to place: the hub
answered every file request correctly and reported nothing in the tree,
so a node compiled nothing and said `no top file was found in any
environment`, which is true and explains none of it. Both paths now
resolve the root through one helper.

### A hub whose pillar is broken no longer becomes an empty one

A node whose hub could not compile its pillar fell back to compiling its
own. The intent was for a hub that does no pillar at all — an estate
migrating one piece at a time should not lose its pillar the moment a
node enrols — but the node could not tell that case from a hub whose
pillar had simply failed, and treated both the same.

The consequence was quiet and bad. With no local pillar tree the
fallback produced an empty one, every state that reads pillar rendered
against nothing, and the run reported success: a file written with no
users in it, an `authorized_keys` with no keys, recorded as a
convergence. Reproduced end to end, and it wrote `admins=NONE` with
`Result: True`.

The hub already distinguished the two — 503 for "compiles no pillar",
500 for "did not compile" — but a 5xx dropped its code before the node
saw it, so the two could only be told apart by their wording. Server
failures now carry their code, `no_pillar` names the first case, and
only that case falls back. The other carries the error, so `test.ping`
still answers and anything reading pillar fails saying why.

### `make install`

Puts the binaries, the service files, and the directories in place for
the platform it is run on: `/usr/local/etc/halite` and rc.d on a BSD,
`/etc/halite` and systemd elsewhere. The binaries go to
`/usr/local/bin` on both, because that is the path written into the
service files.

It writes no configuration and starts nothing. The directories are
created owned by the account the hub and the API run as, which is the
whole point of doing it in one place: a directory created by running a
command as root is one the service account cannot use afterwards, and
the symptoms name neither. If the account is missing it says so and
names the command to create it; if a `chown` does not take it stops,
because `install` reports that on standard error and still exits zero.

Every path is overridable, so the target can be exercised without root.
A test holds the Makefile's paths to the ones the binaries actually
read, since a Makefile installing where the binary does not look
produces a service that starts and finds nothing.

It does not build. Building as root leaves root-owned binaries in `bin/`
and a root-owned Go build cache, both of which obstruct the next
ordinary build, and depending on how `sudo` is set up it can trip git's
dubious-ownership check on a work tree owned by someone else. Build as
yourself, install as root; the target names the missing binary if you
have not, and warns when `bin/` is older than the source.

`make install-service` reinstalls only the service files, and
`make install-fips` adds the SPEC 27.4 artifacts beside the ordinary
ones.

### Linux runs a node for real

An Ubuntu host enrolled with a hub and applied a highstate through it,
from the shipped systemd unit. Three things were exercised for the first
time anywhere: the Linux node path end to end — enrollment, the
subscribe stream, the file server, hub-compiled pillar, a state run, and
its return in the job cache; a package provider on a real Linux
userland, where the compat layer this project develops on has no `apt`
at all and so chose nothing; and the systemd units, every claim about
which until now had been read off the file.

The platform matrix in [DIVERGENCE 4](docs/DIVERGENCE.md) says Linux
amd64 rather than "grains only" now, and 4.5 says what one Ubuntu host
does and does not settle — one distribution, one architecture, the node
and not the hub or the API, and one run rather than a week of them.

### macOS compiles

It never did. The width of `syscall.Rlimit`'s fields was declared by
build tag with macOS grouped among the BSDs — `int64` there, `uint64` on
Linux, macOS, and OpenBSD — so `internal/bridge` failed to build and
took the tree with it. The platform matrix has claimed "macOS: compiles"
the whole time, and nothing checked it until somebody ran `make` on one.

The type is not declared anywhere now. The Rlimit field is taken by
pointer and the compiler supplies its width, which removes the class of
mistake rather than this instance of it.

`make build-all` compiles every shipped target and is part of
`make check`. `make build` builds for the host alone, and `make cross`
is a release step nobody runs while working, so a break on another
platform was invisible between the two.

### An unknown flag is refused rather than ignored

Every flag the three programs did not recognise was accepted and
dropped. `halite-hub policy test --policy other.yaml` read as a request
to evaluate that file and evaluated the configured one instead, exiting
0 — so a policy check written that way in CI passes while checking
nothing. Any misspelling behaved the same way, silently doing something
other than what was asked.

The flags a command takes are now read out of the usage text that
documents them, so the help and the check cannot drift apart: a flag is
accepted because it is described. An unknown one is refused, with the
nearest documented flag offered when the name is close enough to be a
typo. A test parses each command's source and holds every flag it reads
to being documented somewhere, which is what keeps the two in step — it
found `halite-api token revoke --principal`, a working feature named in
no usage text, which the check would otherwise have made unusable.

### A Grafana dashboard to start from

`contrib/examples/grafana-dashboard.json` imports into Grafana over the
metrics halite exposes: fleet health, certificates and enrollment,
jobs, states and orchestration, pillar, events and reactions, the file
server, authentication and policy, the hub's own service metrics, the
API's, and two collapsed rows for the node agents and for relays. It
asks only for a data source. Four variables pick the job name and which
halite-api to read, and — separately — the job that scrapes
the nodes and which of them to cover, because a node is its own scrape
target with its own certificate.

Two panels are the ones worth having. **Where the time goes** puts how
long the API took to answer against how long the hub took to answer the
API: where the lines move together the hub is the slow half, and
without the second line the only question the dashboard could answer
was whether it was slow. **Where a state run's time goes**, in the node
row, is the same trick one level down — compiling the tree against
applying it.

A test also holds the documentation to the exposition in both
directions. One direction was already checked: a document naming a
metric that does not exist produces an alert that stays silent. The
other is quieter — a family registered, exposed on every scrape, and
named in no document, so an operator meets it first as an unfamiliar
series on a graph. Nine families arrived in one change and what was
documented was counted by hand; a hand is what that replaces.

Four tests hold the dashboard to being importable and to being about
this build: every query names a family this build registers, every panel has
its own identifier, no panel overlaps another or runs past the
twenty-four columns the grid has, and every panel carries a
description. A panel written against a metric that does not exist draws
an empty graph rather than an error, which is indistinguishable from a
fleet with nothing happening in it; two panels sharing an identifier
import without complaint and misbehave afterwards, which is the worse
of the two. A fifth check holds the node panels to the node scrape job,
because a node family filtered by the API's job draws an empty graph on
every estate — and it caught one, on a family that is recorded by both
the hub and a node.

The alerting rules in [metrics.md](docs/metrics.md) grew with the
families: the CA and the node certificates, beacon events lost to a
full queue, a git ref refused for its signature, subscribers falling
behind the bus, an orchestration that would not compile, and three that
read the nodes' own job — returns a node threw away, jobs it refused,
and extensions that ran out of time. Twenty-two rules, all accepted by
`promtool check rules`.

### A histogram nothing has observed reads as a histogram

An unlabelled family is exposed at zero before its first observation, so
that a scraper can see the counter exists rather than having to wait for
the thing it counts. A histogram took that path too and wrote a bare
`halite_pillar_compile_duration_seconds 0` under a `# TYPE ...
histogram` declaration, which is what a counter writes: the series a
histogram has are `_bucket`, `_sum` and `_count`. On a hub that had not
yet compiled pillar, nothing could query it and `histogram_quantile`
had no buckets to read. It now writes every bucket at zero.

`promtool check metrics` accepts the old line, so a test pins the shape.

### `migrate` stops calling orchestration a gap

An orchestration SLS is a state file by every syntactic measure, and the
audit judged every declaration against the node-side state registry —
which does not hold the `salt.*` steps or a reaction, because those run
on the hub. Against a large third-party tree that produced twenty-three
blocking findings for `salt.state`, `salt.function`,
`runner.state.orchestrate` and `local.saltutil.sync_grains`, every one
of which this build ships. Worse than a missed finding: it sends an
operator to rewrite what already works and inflates the estimate that
decides whether to start.

The orchestration and runner registries are consulted now. Such a
declaration is reported for review, saying which kind of file it belongs
in and naming what the build has, rather than as a gap; a reaction
calling something genuinely absent still blocks and says what is
missing. Nothing in a file marks which of the three kinds it is — Salt
does not mark them either — so the reader, who knows, is told what they
are looking at instead of being guessed at.

### A migrate report says which build produced it

Two copies of a report sat side by side, one from before a fix to the
audit and one from after, and nothing in either said which was which.
Establishing that the second was stale took longer than the fix had. The
header now carries the build, on the line under the tree it audited.

### What is not built

The rest of phase 5, and most of phase 6. No detached job signing, no
signed state trees, no backtracking regex engine, no tracing, and none
of SPEC 27.2's artifacts. Windows and macOS parity, and `doctor`, have
since been built and have their own sections above.

Two things inside phase 2 are still absent: `halite-hub files`, the push
in the other direction from `salt-cp`, and external pillar. Phase 3's
gaps are listed in [DIVERGENCE 6.1](docs/DIVERGENCE.md): beacons and
schedules delivered through pillar, node-initiated execution on another
node, `inotify`, most of the beacon inventory, and a node's own local
reactor.

A subcommand whose phase has not landed reports that by name, which is
deliberate: the alternative is a program that appears to work.

FreeBSD is the platform this is verified on. `make test-linux`
cross-compiles the suite and runs it under this host's Linux compat
layer — 23 of 25 packages pass, and the `/proc` grain collector returns
the same 63 keys as the FreeBSD one with every hardware fact agreeing —
but that layer has no apt, dnf, systemctl, or useradd, so the providers
that need them, 60 of the 62 platform modules of SPEC section 15.3, and
macOS and Windows entirely, remain compiled and unexercised.

The filesystem layout follows the platform rather than SPEC 27.3's FHS
paths: a BSD keeps configuration under `/usr/local/etc` and durable
state in `/var/db`, and following the text literally put files in three
places no BSD administrator looks. DIVERGENCE 1.5 records it.

[docs/DIVERGENCE.md](docs/DIVERGENCE.md) is the full accounting, and it
is checked against the code by `internal/specaudit` rather than
maintained by hand.
