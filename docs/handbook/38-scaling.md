# Runbook: sizing, scaling and relays

<!-- abstract: How big a hub needs to be, what has and has not been measured, the knobs that matter, and how to add a relay for a distant or isolated segment. -->
<!-- kind: runbook -->
<!-- index: scaling; sizing; capacity; performance; performance targets; relay; halostat-hub serve --relay; accept_relays; relay.proxy; relay_upstream; relay_pki_dir; relay_spool_dir; relay_event_tags; relay_max_depth; relay_subordinates; reactor_workers; job_queue_depth; splay; simfleet; make perf; thundering herd; hub high availability -->

**Use this runbook to** size a hub, spread a fleet's load, and add a **relay**
for a segment that cannot reach the main hub or whose returns must survive a
link going down.

**You will end with** a hub sized with evidence, an idea of where it will
saturate, and, if you need one, a working relay.

## Before you start

Be honest about what is known. The design sets **targets**, and this build has
measured only some of them:

| SPEC 30 target | Status |
|---|---|
| Highstate compile, 500 states over 50 SLS files, heavy Jinja: under 2 s | **Measured.** `make perf` on the FreeBSD development host, `main` at `f926c1fa`: **79 ms** (14 runs). An earlier workstation gave 26 ms |
| Pillar compile, 200 pillar SLS: under 500 ms cold | **Measured: 130 ms** (8 runs, same host and commit). An earlier workstation gave 45 ms |
| Pillar compile, cached: under 5 ms | Not measured: the hub has no pillar cache; it compiles on each request |
| 20,000 connected nodes per hub (25,000 hard limit); 100,000 with relays | **Measured at 20,000 on Linux, and at the 25,000 limit.** 20,000 simulated nodes (`tools/simfleet`) connected to a 16-core hub, answered twelve 20,000-node jobs, and came back within 3 to 27 s of a clean restart (ledger 5.279). Its memory is the 4 GiB row below. On FreeBSD 15.1 the same 20,000 connected and answered every job, on UFS and on ZFS, and came back within 46 s of a restart on ZFS (134 s on UFS). **The 25,000 limit holds.** On a 16-core Linux hub with ledger 5.766 to 5.768, the 25,000 answered the first job at p95 2.71 to 2.81 s and later ones at 2.11 to 2.23 s; node 25,001 was refused while the 25,000 stayed connected; and all 25,000 were back 2.7 s after a clean restart. On a 16-core FreeBSD 15.1 hub on ZFS, with ledger 5.766 to 5.770, the 25,000 answered every job at p95 0.44 to 3.95 s, under 1 s once warm and on the first job after a restart; node 25,001 was refused; all 25,000 were back 3 to 5 s after a clean restart; and the hub peaked at 3,173 to 3,386 MiB. On a FreeBSD development host, before those changes, the 1,000 nodes past the limit were refused and the first job took p95 11.3 s (ledger 5.279). **50,000 through one tier of two relays was measured on AWS:** once the upstream knew every node, 3 min 14 s after they first connected, four pings each reached all 50,000 and returned at p95 1.0 to 2.1 s (ledger 5.778.1). **100,000 through two relay tiers was measured on AWS:** two middle relays with two leaf relays of 25,000 each behind each; once the upstream knew every node, 6 min 29 s after they first connected, three pings each reached all 100,000 and returned at p95 0.74 to 2.56 s, with each leaf relay at about 3 GiB resident (ledger 5.779.1). One run, `test.ping` only |
| `test.ping` to 10,000 nodes: 95% of returns in 10 s | **Measured: met on Linux and on FreeBSD with ZFS.** 10,000 of 10,000 returned, p95 3.86 s, on a 16-core Linux hub with simulated nodes; at 20,000, p95 1.75 s for a warm job and 2.2 s for the first job after a start, on a 16,000-IOPS volume with ledger 5.766 to 5.768, and 6.26 s for a warm job on a default 3,000-IOPS gp3 volume, where the disk's IOPS is the limit. On a 16-core FreeBSD hub with ZFS, p95 1.50 s warm and 3.96 s first at 20,000 on a default volume (ledger 5.279). **On FreeBSD with UFS, met since ledger 5.770, except where every node must be written.** A warm job came back at p95 0.29 to 0.75 s at 20,000 (33.5 to 40.3 s before ledger 5.769), and the first job after a restart at 0.55 to 0.57 s (1 m 23 s before 5.770). A connect that must write is as slow as before: the first job after every node's first connection waited 71 s. An empty `cache_dir`, or a hub down for more than half of `grain_stale_after`, writes for the same reason and has not been measured. Keep a FreeBSD hub's `state_dir` and `cache_dir` on ZFS (ledger 5.279, 5.660.1, 5.769, 5.770) |
| Dispatch of `state.apply` to 10,000 nodes in 30 s | **Measured: met.** Every one of 10,000 simulated nodes had it within 769 ms on a 16-core Linux hub, and every one of 20,000 within 183 to 783 ms; on a 16-core FreeBSD hub, within 685 ms on UFS and 882 ms on ZFS (ledger 5.279) |
| Hub memory at 20,000 nodes: under 4 GiB | **Measured: met on Linux and on FreeBSD with ZFS and with UFS.** Since each node's outbound queue holds pointers (ledger 5.661), a Linux hub held 20,000 idle in 1.97 GiB and peaked at 3.71 GiB over five jobs to all of them; a FreeBSD 15.1 hub peaked at 3.72 GiB on ZFS and 3.80 GiB on UFS. That is 200 to 300 MiB under the row. Since a node posts its returns on its stream's own connection (ledger 5.768), a Linux hub held 2,084 to 2,442 MiB after jobs to all 20,000, against about 3,400 MiB with a second connection per node; a fleet that has not upgraded its nodes still costs the higher figure, so plan on more than 4 GiB if anything else runs on the hub. Before that it held them in 2.87 GiB and peaked at 4.26 to 4.51 GiB on Linux, and at 4.74 to 4.89 GiB on FreeBSD (ledger 5.279) |
| Reactor throughput: 5,000 events/s sustained | **Measured: met on Linux, with a reaction that dispatches nothing.** A 16-core Linux hub with 8,000 nodes reacted to 300,000 of 300,000 events offered at 5,000 a second, every second in full, with at most 4 queued and about 3 of its cores busy; offered more, it reacted to all of the 19,124 a second the harness could post. A reaction that dispatches a job for each event is bounded by the dispatch: about 280 a second on that hub, nearly all of it the durable write of each job's record. Beyond its rate the queue fills, and the oldest events are dropped and counted (ledger 5.668.1, 5.669, 5.670). FreeBSD not measured |
| Node idle memory (under 40 MiB with 10 beacons) and CPU (under 0.5% of a core) | **Measured on FreeBSD, Linux and macOS, for minutes to hours, not a long soak: met.** Lab nodes with all nine built beacons held 25 to 34 MiB. Ten cannot be configured: one instance per module, and nine are built. With all nine, CPU was 0.35 to 0.40% of a core on beastie (FreeBSD 15.2) since ledger 5.994 (0.58 to 0.63% before, most of the difference forks of `sysctl`), 0.057% on system76-pc (Ubuntu 24.04, amd64) and 0.093% on mini-me (macOS, arm64). With one `diskusage` beacon at 60 s, 0.017% on beastie since ledger 5.993 (0.193% before: the beacon engine woke about 24 times a second for nothing). Four production nodes over 6 hours: 0.045% to 0.26%, 19 to 29 MiB, before 5.993 (ledger 5.993, 5.994) |
| File server saturating 10 Gb | **Measured on FreeBSD across a 10 Gb link: met with large files, and with a state tree once enough fetches are in flight.** `simfleet files` fetching cold from a hub on a 20-thread Ivy Bridge Xeon moved 9.64 to 9.76 Gbit/s of 16 MiB files, against the link's measured 9.86, with under 6 of the hub's threads busy; a tree of 400 files of 512 B to 512 KiB, fetched by 256 nodes, moved 9.25 to 9.76 Gbit/s in twelve runs of twelve. Single seconds that fell to a fraction of the rest were the hub host's ZFS flushes of a file share's writes, which took every core for a few seconds; once that pool's checksum was moved off SHA-256 and its flushes made small and frequent, one second in twelve runs fell, to 6.27 Gbit/s, and was not explained. Sixty-four nodes moved 8.86 to 9.46: a node fetches one file at a time, and 64 small fetches in flight leave the link idle between them; the same 64 connections with 256 in flight moved 9.75. The hub keeps each file's digest while the file is unchanged; before that it hashed every file on every request, and filled the link only with large files and 14 threads (ledger 5.784, 5.785, 5.785.1, 5.785.2). **On Linux, amd64 on AWS, met in eighteen runs of eighteen**: across a link the instance type held to 12.41 Gbit/s, 12.02 to 12.34 Gbit/s of payload with every case above, the hub using at most about 9 of its 32 vCPUs; the instance's bandwidth allowance was the limit, not the hub (5.785.3). **On Linux arm64 on AWS, met in eighteen runs of eighteen**: 14.69 to 14.81 Gbit/s against a link held to 14.89, the hub using at most about 11 of 32 vCPUs, and 64 nodes moving as much as 256 (5.785.4). A Linux host on a physical 10 Gb NIC not measured |
| Cold start to first highstate in 15 s including enrolment | Not measured |

`make perf` prints this table and which rows wait on what, and fails if either
measured row is over target. **Do not plan a 20,000-node estate on the strength
of a target.** Plan on the sizing method below, and measure your own.

For orientation only: the design compares itself to a predecessor that is
generally held to about 5,000 nodes per central server with substantial tuning, whose
reactor is a known serialization point, and whose large-tree compile is
measured in tens of seconds. The targets are set to be a clear improvement.

## Procedure

### 1. Understand where load comes from

| Load | Driven by | Scales with |
|---|---|---|
| **Connections** | One long-lived subscribe stream per node, at most `max_node_connections` (default 25,000) per hub; a relay counts as one | node count |
| **Returns** | A node files each return as it completes, as a request on its stream's own connection; if a post there fails without the hub answering, on a separate kept connection until the stream reconnects (DIVERGENCE 5.641, 5.768) | jobs × nodes |
| **Pillar compilation** | Each node asks at every highstate; compiled on the hub, per node, **on every request** | highstates/hour × nodes × pillar size |
| **File server** | Each node fetches a manifest then only changed files | nodes × tree churn |
| **Events** | Job and return events, beacon events, node events | activity |
| **Job cache and event log** | Written for every job, return and event | activity × retention |
| **Reactor** | Events matching reactor entries; a reaction that dispatches a job also writes that job's record durably, which on a 16-core hub held it to about 280 a second (ledger 5.668.1) | event rate × entries |

The node does the heavy work (it **compiles its own states**), which is why a
hub's cost is mostly pillar compilation, file serving, and bookkeeping for
returns and events.

### 2. Measure your own tree

Before sizing, measure the two costs that are yours:

```sh
# pillar: how long does the hub take to compile one node's?
time halostat-hub runner pillar.show_pillar web1.example.com > /dev/null

# states: how long does a node take to compile and rehearse?
time halostat-node state show_lowstate --local --file-root … --pillar-root … > /dev/null
```

Multiply the first by (nodes ÷ the interval between highstates) to get the
hub's pillar load per second, and compare with its cores. A 200-SLS pillar
compiled in 130 ms on one core means one core serves about 8 compilations a
second. 10,000 nodes that each converge every 30 minutes make about 5.5 a
second.

### 3. Flatten the spikes (these are all free)

The dominant failure at scale is **everyone doing the same thing at once**. In
the order of effect:

- **`splay` on every scheduled job** that touches the hub
  ([chapter 23](23-scheduler-and-returners.md)). A thousand nodes with
  `cron: '17 3 * * *'` and no splay is a thousand pillar compilations in the
  same second. `splay: 900` spreads them over 15 minutes.
- **`RandomizedDelaySec`** in the systemd timer, or `sleep` with a random
  delay in cron (`jot` on FreeBSD; `$RANDOM` does not exist in its `sh`).
- **Batches** for operator-driven runs: `--batch 10%`.
- **A reactor on `halostat/node/*/start`** applies to every node when the hub
  restarts and the whole fleet reconnects. Rate-limit it
  (`rate_limit: 100/m`) or use `startup_states` on the node instead.
- **Stagger enrolment** so certificates do not all fall due on the same day.
- Keep grain refresh at its default (`grains_refresh_interval: 30m`) unless
  facts change faster.

### 4. Size the hub

A starting point, to be replaced by your measurements:

| Fleet | Hub | Notes |
|---|---|---|
| up to ~500 nodes | 2 cores, 2 GiB, any disk | Comfortable; the lab-style hub with a few nodes is far under this |
| ~500 to ~5,000 | 4 to 8 cores, 4 to 8 GiB, SSD for `state_dir` | Watch `halostat_hub_requests_total` and pillar duration. On an 8-core, 16 GiB hub, a `test.ping` to 5,000 simulated nodes peaked at 1.61 GB with every return in under 2 s (ledger 5.279). Builds before the return-path fix (#689) re-read every earlier return on each return, and the same job took that hub past 14 GiB and the host down. Do not run a fleet-wide job on those builds at this size. |
| beyond | measure; add relays | The design target is 20,000 on 16 cores and 4 GiB. 20,000 simulated nodes on 16 cores has been run on Linux and on FreeBSD with ZFS, and the job rows were met. The hub peaked at 4.3 to 4.9 GiB before ledger 5.661, at 3.7 to 3.8 GiB after it on Linux and on FreeBSD with ZFS or UFS, and at 2.1 to 2.4 GiB on Linux once nodes post returns on their streams (5.768), so plan on at least 4 GiB while older nodes remain. On FreeBSD, put `state_dir` and `cache_dir` on ZFS, not UFS (below) (ledger 5.279, 5.661) |

Disk: the **job cache** and **event log** are bounded by retention and size
(defaults 720 h and 10 GiB / 4 GiB); size `state_dir` above their sum, put it
on storage that does not share a spindle with the tree, and keep the **tree**
out of it.

On Linux, the job cache's synced writes are bounded by the volume's IOPS:
on a 16-core hub with ext4, a warm `test.ping` to 20,000 nodes came back
at p95 6.26 s on a default 3,000-IOPS gp3 volume and 1.75 s on a
16,000-IOPS one (ledger 5.767). Give `state_dir` IOPS in proportion to
the fleet if a fleet-wide job's returns must arrive quickly. Those figures
are from builds that wrote each return to a file of its own and synced it
twice. Since ledger 5.769 a job's returns are appended to one log, and a
batch of them costs one sync: on the same default 3,000-IOPS volume a
`test.ping` to 20,000 came back at p95 0.29 to 0.89 s, so the default
volume is enough for that job. Larger returns, such as `state.apply`'s,
have not been measured.

On FreeBSD, put `state_dir` and `cache_dir` on **ZFS**. **UFS is not
recommended for a large installation.** It is the only hub setup measured
that misses a SPEC 30 row, on the first job after a start. At 20,000 nodes a `test.ping` took nearly two minutes to come back
on UFS, and 2.3 s on ZFS. Spreading a job's returns over subdirectories
brought UFS to about 37 s, and the later changes that made a warm Linux job about four
times faster left it at 33.5 to 40.3 s (ledger 5.279, 5.660, 5.660.1, 5.766 to
5.768). Two of them cut the cost of syncing, and on UFS that is not where the time
goes. Almost all of it is in creating and renaming files: each return's
file in the job's directory, and, while nodes connect, each node's file in
`cache_dir/nodes`, which is rewritten on every connect. Since ledger
5.769 a return is a line appended to the job's log rather than a file, which
removes the first of the two: on UFS a warm `test.ping` to 20,000 came back at
p95 0.29 to 0.75 s instead of 33.7 to 39.2 s. Since ledger 5.770 a node that
reconnects with the grains it already reported is not written again, which
removes the second for a restart: the first job after one went from about
83 s waiting for an ID, with 3,900 of 20,000 nodes admitted, to 0.55 s with
all of them. UFS is still not recommended because a connect that must write
is as slow as before: after every node's first connection the first job
waited 71 s. A hub whose `cache_dir` is empty, or that was down for more
than half of `grain_stale_after`, writes for the same reason; neither has
been measured. Memory is not the reason: a UFS hub stayed under
4 GiB at 20,000 (ledger 5.661.2). The size at which UFS starts to miss the
row has not been measured; UFS was only run at 20,000, and the 5,000-node
run was on Linux. So this is advice, not a measured threshold: if a fleet
may grow past the first row of the table above (about 500 nodes, "any
disk"), start the hub on ZFS rather than move `state_dir` and `cache_dir` later. Check the clock too:
`sysctl kern.timecounter.hardware` should not name `i8254`. With it, every
clock read the hub makes is a system call (92 µs each, measured, against
tens of nanoseconds with `TSC-low`), and a test hub used a whole core
holding no nodes at all. `ACPI-fast` and `HPET` were not measured.

Memory: dominated by connections and caches. File descriptors: one
per node for its stream, which since ledger 5.768 also carries its returns;
a node built before it, or one whose stream has failed, holds a second for
returns. More while nodes fetch files, plus headroom. The shipped unit sets `LimitNOFILE=65536`; raise it before the fleet
nears `max_node_connections`, and raise the two together.

A node past `max_node_connections` is refused with a 503 (`hub_full`). It runs
on from what it last received and keeps reconnecting, so a full hub looks like
an outage to those nodes. It does not look like a revocation. Watch
`halostat_hub_node_connect_refused_total`: if it rises, a node is not
connected. Add a relay or raise the cap.

Watch, in the order that matters ([chapter 34](34-monitoring.md)):
`halostat_hub_request_duration_seconds` and `halostat_pillar_compile_duration_seconds`
(CPU saturation shows first), `halostat_event_subscriber_lag_seconds` and
`halostat_reactor_dropped_total` (the bus falling behind),
`halostat_jobs_missing_returns` (returns not arriving), and the connected gap.

### 5. Know the knobs

| Setting | Default | Why you would move it |
|---|---|---|
| `reactor_workers` | 2 × CPUs | A reaction storm queues; raise with care, since each worker dispatches jobs |
| `reactor_queue_depth` | 10000 | Larger absorbs bursts; overflow drops the oldest and tells you |
| `job_queue_depth` (node) | 16 | A node's bounded queue of waiting jobs; a full queue is refused out loud |
| `job_cache_retention`, `job_cache_max_size` | 720 h, 10 GiB | Smaller for a busy fleet, larger for audit |
| `event_retention`, `event_max_size` | 720 h, 4 GiB | Same; also how long a consumer may be down |
| `evidence_anchor_rate`, `evidence_anchor_burst` | | A node running many short jobs reaches the limit in passing |
| `hub_alive_interval` (hub) | 30 s | Longer cuts keepalive traffic; shorter detects a dead stream faster (nodes allow three intervals, at least 5 s) |
| `max_body` (API) | 64 MiB | The largest request body that the API reads |
| `relay_max_depth` | 2 | Relay nesting |

Every limit is enforced before allocation, so a malformed or oversized request
cannot exhaust memory.

### 6. Add a relay

A **relay** is a hub that serves its own nodes and presents itself to a parent
hub as a single client. Use one for a segment that cannot reach the main hub
directly, to put the connection close to distant nodes, or for returns that
must survive the link between them going down:

```
   nodes ──▶ relay ──▶ hub
```

The relay enrols with its upstream *as an ordinary node*, then runs as a hub.

**Upgrade a relay with its hub.** Since ledger 5.771 a hub sends a relay one
message naming all of the relay's nodes a job is for, and a relay from before
that change reads only the first form and ignores the rest: an upstream hub
newer than its relay sends that relay jobs that never arrive. Before 5.771 a
job reached at most 65 of a relay's nodes, however many it had, and before
5.772 the relay refused some of their returns; a fleet behind a relay that
seemed to answer only in part was meeting those.
In order:

**1. On the upstream hub**, accept relays, say which nodes this one may
speak for, and grant it the right to proxy. A relay with no
`relay_subordinates` entry claims no nodes at all:

```yaml
# hub.yaml
accept_relays: true
relay_subordinates:
  relay1.example: ['*.dmz.example']
```
```yaml
# policy.yaml
roles:
  relay:
    - runners: ['relay.proxy']
bindings:
  - principal: 'node:relay1.example'
    roles: ['relay']
```

Restart the hub (no reload), then confirm:

```sh
halostat-hub policy test 'node:relay1.example' '*' relay.proxy --runner
# allowed by role "relay" rule 0
```

A rule that names its principal *inside* the role (`principals:` beside
`runners:`) loads and grants nothing; the principal belongs in `bindings`.

**2. On the relay, enrol it with the upstream**, using a configuration of its
own (a separate `--root`, `pki_dir` and `node_id`) so it does not collide with the
host's own node identity:

```yaml
# /etc/halostat/relay/node.yaml
hub: hub.example
node_id: relay1.example
pki_dir: /var/lib/halostat/relay-pki
hub_fingerprint: '3e:3e:…'
```
```sh
halostat-node enroll --root /etc/halostat/relay --config /etc/halostat/relay/node.yaml
halostat-hub keys accept relay1.example            # on the upstream
halostat-node enroll --root /etc/halostat/relay --config /etc/halostat/relay/node.yaml   # collect it
```

**3. Run the relay**, with a hub configuration that names the upstream:

```yaml
# the relay's hub.yaml
relay: true
relay_upstream: hub.example
relay_pki_dir: /var/lib/halostat/relay-pki         # the enrolment's pki_dir
relay_spool_dir: /var/lib/halostat/relay-spool     # returns during an outage
relay_event_tags:
  - halostat/job/**                                # empty forwards nothing
```

then `halostat-hub serve --relay --upstream hub.example`, or set the service's
flags. **Nodes behind the relay enrol with the relay**, not the upstream; their
keys are accepted there. The upstream never holds a key for them, but
`manage.up` and targeting see them, and a job submitted upstream reaches them
through the relay's stream.

The relay renews its upstream certificate itself, at half its life, and
reconnects. While the upstream is unreachable it keeps serving its segment and
**spools returns** to `relay_spool_dir`, draining them oldest first when the
link returns; watch it with `halostat-hub metrics --filter relay`.

Things to know before deploying one:

- A job submitted to a relay's own command line **stays local** and does not
  appear in the upstream's job cache; run it upstream if it should.
- The upstream **trusts the relay's word** about which nodes it proxies for,
  bounded by the `relay.proxy` grant (ledger 1.8 and 1.9 say what that does and
  does not buy).
- Depth is limited (`relay_max_depth`, default 2), because unbounded nesting is
  how such estates become undebuggable. A relay connected straight to a hub is 1
  deep and a relay behind it is 2. Each hub that accepts relays enforces its own
  setting, so set it on the middle relays too. A middle relay refuses relays
  until its upstream has told it how deep it is, which its upstream does as soon
  as it connects (ledger 5.780).
- **A node behind a relay that has gone is absent, not forgotten**, as a node
  connected directly is. A job sent upstream matches it and counts it absent
  while its relay, or a relay between, is down or restarting, while its leaf
  relay is down, and while the node itself is disconnected with its key still
  accepted at the relay; `--offline queue` delivers to it when it is back
  (ledger 5.808, 5.808.3). The upstream forgets it only when the relay says
  it has gone, its key no longer accepted there. A node let go while its
  relay had no session upstream, or behind a relay that never returns, stays
  absent until the upstream hub restarts. Upgrade relays with their hub for
  this: a relay from before 5.808.3 still says a disconnected node has left.
- **An upstream that restarts remembers its relays' nodes.** A graceful stop
  writes which relay holds which node to `relay-routes.json` in `state_dir`,
  and the next start reads it once and removes it. Until a relay reports, or
  for two minutes at most, a job counts that relay's nodes absent rather
  than leaving them out. A route that `relay_subordinates` no longer allows
  is dropped. After a crash there is no file, and a job sent in the seconds
  before the relays report does not match their nodes (ledger 5.808.23).
- A relay is not high availability for the upstream. It is a closer, more
  patient ear for one segment.

### 7. High availability

There is one active hub. To shorten an outage, keep a restored standby
([chapter 35](35-backup-and-recovery.md)); to make an outage *matter less*,
give nodes `schedule:` entries, which converge on their own while the hub is
away from the last known good pillar and the cached tree.

## Verify

- [ ] You have measured your pillar compile and your highstate compile and
      written the numbers down.
- [ ] Every scheduled job has `splay` (check
      `halostat-hub run '*' schedule.list`).
- [ ] The hub's dashboards show request duration, pillar duration, bus lag and
      the connected gap, with alerts.
- [ ] A rehearsed worst case: restart the hub in a lab with N simulated or real
      nodes and watch reconnection, the start-event reactor and CPU.
- [ ] If you run a relay: `policy test` allows `relay.proxy`; a node behind it
      shows in `manage.up`; stopping the upstream for a minute and starting it
      drains the spool (watch `halostat-hub metrics --filter relay`).

## If it goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| The hub's CPU pegs every half hour | Everyone converging in the same second | `splay`; random delay in timers |
| `halostat/reactor/overflow` events | A burst larger than `reactor_queue_depth` | Rate-limit/debounce the reactor; raise depth |
| Returns arrive slowly or go missing | The hub is saturated; or `halostat_jobs_missing_returns` rising | Cores; fewer simultaneous jobs; batches |
| A relay does not connect upstream | The relay's node was not accepted, `accept_relays` is off, or the binding is missing | Steps 1 and 2; `policy test` |
| A relay connects and its nodes are untargetable | `relay_subordinates` has no entry for it, or its globs miss them, or a name is enrolled with the upstream directly | `halostat/relay/<relay>/refused` events say which and why |
| The relay's spool does not shrink | Returns are being **refused** upstream, not lost | The relay's log says which JID and why |
| `serve` refuses a relay start | `relay_upstream` is an address not in the upstream's certificate | Set `relay_server_name` to a name that is |

## Key ideas

- The targets are **targets**: compile (79 ms) and pillar (130 ms) are
  measured; hub capacity at scale is **not yet**.
- The node compiles its own states, so the hub's load is pillar, files,
  returns and events. **Measure your pillar compile first.**
- **Splay everything** that touches the hub; most scale problems are
  synchronized fleets.
- A **relay** serves a segment, spools returns through an upstream outage,
  and renews its own certificate; it is not hub high availability.
- Keep the outage window of the single hub in mind; give nodes the means to
  converge without it.

Next: [troubleshooting](39-troubleshooting.md).
