# The hub and its nodes

<!-- abstract: How the control plane and the agents connect: the one port, the persistent connection, what lives where on disk, and what happens when either side goes away. -->
<!-- kind: concept -->
<!-- index: hub; node; connection; port 4510; mutual TLS; HTTP/2; subscribe stream; reconnect; hub_tries; hub_alive_interval; state_dir; cache_dir; pki_dir; doctor; presence; relay; quiesce; job expiry; replay protection; manage.status; manage.up -->

Up to now you have used one machine. This chapter is about what changes
when there are many: how a **node** connects to a **hub**, what each
side keeps, and what happens when either goes away. The mechanics of
installing are in the runbooks
([chapter 30](30-install-hub.md), [31](31-install-nodes.md)); this is
the picture that makes those procedures make sense.

## The direction of connection

**The node dials the hub. The hub never dials a node.**

```
      node ─────────────▶ hub:4510   TLS 1.3, both ends present certificates
      node ◀── jobs, events, control on that same connection ──── hub
```

This has consequences worth stating plainly:

- The hub opens **one TCP port**, by default `4510`. The first thing that
  happens on it is a TLS handshake handled by the Go standard library,
  in which a node presents its certificate. Two things are reachable
  without one: a health check that returns the hub's version, and
  enrollment, which is how a node gets a certificate in the first place.
  Enrollment does read what an unknown caller sends, a small request
  holding a certificate signing request, and the most it can do with it
  is leave a pending request for you to accept or reject. Everything
  else refuses a caller without a certificate.
- A node listens on **nothing**. (Optionally, a node can serve Prometheus
  metrics on a port you choose; that is the one exception and is off
  until you set an address.)
- A node behind NAT, or a firewall that blocks everything inbound, needs
  **no special arrangement**. If it can reach the hub's port 4510 over
  TCP, it works.
- A hub cannot reach a node that has not connected. There is no "wake
  up". A node that is off is unreachable, exactly as in any such system;
  [chapter 14](14-remote-execution.md) shows what you can do about jobs
  for such a node.
- There is no plaintext mode, not even on loopback, not even for testing.
  That setting is always the one found in production.

The protocol is HTTP/2 over TLS 1.3, with an ALPN identifier of
`halite/1`. A node opens one connection and multiplexes everything over
it, so a large file transfer cannot stall job delivery. A middlebox that
only speaks HTTP/1.1 is tolerated, at the cost of a second connection
per node.

## What a node does when it starts

`halostat-node connect` (the service) does this, in order:

1. Reads its configuration and its **certificate**. If it has none, it
   refuses to run and tells you to enrol ([chapter 25](25-trust-and-identity.md)).
2. Checks the hub's CA against the fingerprint it pinned at enrollment.
3. Connects, **sends its grains** to the hub, and opens a long-lived
   stream on which the hub writes jobs.
4. Fires `halostat/node/<id>/start`, which the hub puts on the event bus.
5. Starts its **beacons** and **scheduler** ([chapter 19](19-beacons.md),
   [chapter 23](23-scheduler-and-returners.md)).
6. Waits. Each job the hub writes to the stream is checked, then run.

The hub pings the stream every `hub_alive_interval` (a hub setting, 30
seconds by default) and tells the node that figure when it accepts the
stream. A node that hears nothing at all for three intervals, and at
least five seconds, ends the stream and reconnects from its side, so a
connection that stopped carrying traffic without closing does not hold
the node off its jobs. If the hub is unreachable, the node **retries with backoff
forever** (`hub_tries: 0`, the default). Set `hub_tries` to a number if you
want an agent that gives up and exits. The only two reasons a node exits
by itself are a revoked enrollment (told on its stream, or refused at the
handshake when it next starts) and `hub_tries` being reached, both of
which a restart could not fix, and the service files are written so that
exit status `1` stops the unit instead of restarting it into a loop.

When a node is configured with a list of hubs, `hub_type: failover`
rotates through them; the default `static` uses the first that answers.

## What a node does with a job

A job arrives as one line on the stream: a JID, a function, arguments, an
environment, an expiry and a random nonce. Before running it the node
checks, and refuses with a structured reply if any check fails:

| Check | If it fails |
|---|---|
| Has this JID been run here before? | The job is refused, as a duplicate. |
| Has this nonce been seen? | Refused, as a replay. |
| Is the expiry in the past? | Refused, as expired. |
| (If `require_job_signature`) is there a valid signature from a trusted signer? | Refused, as unsigned. |
| (If `quiesce`) is the function on `quiesce_allowlist`? | Refused, as quiesced. |
| Is the queue full? | Refused, out loud, rather than held in memory. |

So a job captured by someone on the network, or replayed by a
compromised hub operator, does nothing a second time. The default
lifetime of a job is 15 minutes (`--ttl`), and a job queued for a node
that was off lasts one hour.

To take a machine out of automation without taking it off the network,
set `quiesce: true` in its configuration and list what may still run in
`quiesce_allowlist`, by exact function name. Salt calls this blackout.
Everything else is refused, whether the hub sends it live, queued it
while the node was away, or the node's own schedule fires it. The node
says it is quiesced when it starts. Keep `test.ping` on the list, or a
quiesced node looks like a dead one. No job can lift quiesce, because
the setting is the node's own configuration: edit it and restart the
node.

A node's pillar can quiesce it too, with the same two keys at the top of
the pillar, or with Salt's `minion_blackout` and <!-- lexicon:allow -->
`minion_blackout_whitelist`, so a Salt pillar tree that blacks machines <!-- lexicon:allow -->
out keeps doing so. **A pillar can set quiesce but never lift one the
configuration sets.** When both quiesce the node, only a function on
both allowlists runs. The node reads its pillar again with every job,
so removing the key from the pillar lifts the pillar's quiesce at the
next job, and the node logs each change at warn. If the pillar cannot
be read, the node stays as the last pillar it read left it, across a
restart too: it keeps that answer in `pillar-quiesce.json` under
`state_dir`. `halostat-node doctor` shows what quiesces a node and what it
still runs. Grains do not quiesce a node, though Salt reads blackout
from grains as well: set `quiesce` in the configuration instead.

There is no hub message that quiesces a node: the hub does it through
the node's pillar, as above. A node that is sent a `quiesce` or `drain` message, which earlier drafts
of the protocol named, logs at warn that it did nothing and how to
quiesce it instead.

A node runs jobs **one at a time** by default, so two package-manager
runs cannot collide. Its own schedule waits in the same queue.
`halostat-hub run --parallel` lets one job run beside others, and
`parallel_jobs: true` in a node's configuration does that for every job.
A job running beside others still takes turns with jobs of its own
module family, so two `pkg` jobs never overlap. A state run always runs
alone and waits for the node to be empty, and nothing that arrives after
it starts first. On a signed job, `--parallel` is ignored, because the
signature does not cover it. An orchestration step or a reaction asks
for the same with `run_parallel: true` ([chapter 21](21-orchestration.md),
[chapter 20](20-reactors.md)). The reader of the stream and the executor are
separate, so a long job does not stop pings or new jobs arriving into the
bounded queue (`job_queue_depth`, default 16).

If a job needs pillar, the node asks the hub, which compiles it for that
node (identity taken from the certificate, not from the request) and
returns only that. If it needs files, the node fetches them from the hub's
file server and caches them. The hub is not asked to compile states: the
**node compiles and runs its own**, which is why one hub can serve a very
large fleet.

## What the hub keeps

Everything durable on the hub is in a small number of places. The paths
below are Linux's; FreeBSD's are in the table in
[chapter 33](33-configuration.md).

| Directory | Setting | Holds | Lose it and… |
|---|---|---|---|
| `/etc/halostat/pki/hub` | `pki_dir` (the root; the hub's directory is `hub/` in it) | The enrollment CA (certificate **and private key**), the hub's own certificate, operator certificates | …every node must enrol again. Back it up; protect `ca.key` like a root password. |
| `/var/lib/halostat` | `state_dir` | `keys/` (every node's record), `events/` (the bus), `jobs/` (the job cache), `orch/` (orchestration runs), `mine/`, `evidence-anchors/` | …you lose the fleet's identity records and history. It is **durable state, not cache**. |
| `/var/cache/halostat` | `cache_dir` | Compiled-pillar cache, git mirrors, `nodes/` | …nothing that cannot be rebuilt. |
| `/etc/halostat/hub.yaml`, `policy.yaml` | | Configuration and authorization | …the hub starts with defaults, and nobody may do anything. |

The lab hub used in preparing this handbook shows the state directory:

```
hub/state/events           the event bus: segmented, durable
hub/state/evidence-anchors the chain heads nodes report
hub/state/jobs             the job cache
hub/state/keys             one record per node
hub/state/mine             the mine
hub/state/orch             orchestration runs
```

`serve` refuses to start if a file root (a directory served to nodes)
contains `state_dir`, `cache_dir` or `pki_dir`, because that would serve
the job cache, and so every return in the estate, to every node.

The hub runs as an unprivileged account (conventionally `halostat`) and
needs no root. Starting and stopping is a service restart: **there is no
reload**. Nothing handles `SIGHUP` and the service files deliberately have
no `ExecReload`; changing configuration is a restart, and nodes reconnect
on their own.

## What a node keeps

| Directory | Setting | Holds |
|---|---|---|
| `/etc/halostat/pki/node` | `pki_dir` (the root; the node's directory is `node/` in it) | The node's **private key** (generated here, never sent anywhere), its certificate, the hub CA it pinned |
| `/var/lib/halostat-node` | `state_dir` | The **evidence chain** (below), the record of which signed jobs it has run, its cached pillar, the returner's local file |
| `/var/cache/halostat-node` | `cache_dir` | Files fetched from the hub, kept so a second run asks only "has it changed?" |
| `/etc/halostat/node.yaml`, `grains`, `grains.d/` | | Configuration and custom grains |

The node's state and cache are **its own**, not the hub's `/var/lib/halostat`
and `/var/cache/halostat` (on FreeBSD the state is `/var/db/halostat-node`
beside the hub's `/var/db/halostat`). The hub runs as the `halostat` account and
owns its directories; the node runs as root and reads back what it keeps in
its own -- its pillar, the record that stops a signed job being run twice --
so they are root's and nobody else's. On a host that runs both, an account
that could write the node's state could rewrite those. A node upgraded from a
release that shared the directory moves its entries across the first time it
starts, and `halostat-node doctor` warns under **state directories** when the
node's directories are not root's or can be written by another account.

The **evidence chain** is the node's own record of every job it accepted,
who asked, and the result, in an append-only log in which each record
carries the hash of the one before. The node reports the latest hash to
the hub after every job, and the hub signs a receipt. A compromise of the
node cannot quietly rewrite what it reported, and a compromise of the hub
cannot deny having been told. `halostat-node verify-evidence` checks it
([chapter 28](28-hardening.md)).

## Seeing the connection

From the hub:

```sh
halostat-hub runner manage.status        # which nodes are up and down
halostat-hub runner manage.up
halostat-hub keys list                   # every node the hub has heard of
halostat-hub event listen --tag 'halostat/node/*'
```

```
up:
    - web1.lab
down: []
```

When a node stops, the bus shows it, with the reason, and the
presence set changes:

```json
{"_tag":"halostat/node/web1.lab/stop","_node":"web1.lab",…}
{"_tag":"halostat/presence/change","_node":"web1.lab","data":{"connected":1,"left":"web1.lab"},…}
…
{"_tag":"halostat/node/web1.lab/start","data":{"version":"0.1.0-7-g…"},…}
{"_tag":"halostat/presence/change","data":{"connected":1,"joined":"web1.lab"},…}
```

Those are the same events a reactor can act on
([chapter 20](20-reactors.md)): "when a node starts, apply its highstate"
is a three-line reactor.

## Diagnosing it: `doctor`

Each program has a `doctor` command that runs a set of checks that apply
to it, changes nothing, starts no listener, and says what to do about each
failure. It is the first thing to run when something is wrong, on either
side:

```sh
halostat-node doctor
```

```
halostat-node doctor — web1.lab

  pass  configuration validity           …/node1.yaml loads, and matches what the agent recorded when it last started (evidence record 2, 2026-11-05T18:56:05.241805Z)
  pass  certificate validity and expiry  the hub's CA: 3649 days left; this node's certificate: 89 days left
  pass  connectivity                     127.0.0.1 answered in 2ms: halostat-hub 0.1.0-7-g… ok
  pass  clock skew against the hub       within 1m of the hub (299ms ahead of)
  pass  file server reachability         the hub's file server: 1 root(s)
  skip  state signatures                 require_state_signature is false; this node trusts the hub's digest for each file
  pass  pillar compilation               compiles, 0 top-level key(s)
  pass  quiesce                          not quiesced, by its configuration or by the last pillar the agent read
  pass  disk space                       … 135.4 GiB free
  skip  extension signatures             no extensions are installed
  pass  module verification              every module that changes this machine as root has been run against its tool; 24 unprivileged ones have not
  pass  evidence chain                   31 records in 1 segment(s) …
  pass  FIPS mode consistency            neither the kernel nor this build is in FIPS mode
  pass  render isolation                 off: templates and YAML are rendered in the node's own process, which is the default

  12 pass, 2 skip
```

and `halostat-hub doctor` and `halostat-api doctor` check theirs: configuration,
the three kinds of certificate and their expiry, file-server roots, a trial
pillar compile, disk space, queue depths, FIPS consistency. A check that
does not apply is *skipped*, with the reason, rather than quietly omitted.
`doctor` exits non-zero only on a failure, not on a warning, so it is safe
in a monitoring probe. Use it as the first step of every runbook in
Part VI.

## When the hub is unavailable

| Capability | Behaviour while the hub is down |
|---|---|
| **Running jobs** | Nothing can be dispatched; operators' commands fail. |
| **State tree** | A node that has used the hub's tree serves it from its file cache, with a warning. A file it never fetched is unavailable. A node that has never listed the hub's tree uses its own configured roots. |
| **Pillar** | The last known good pillar, encrypted on disk, with a warning saying its age. Never an empty one: a node with no copy, or with `pillar_cache_disk: false`, fails runs that read pillar. |
| **Local mode** | `halostat-node state apply --local` works regardless. This is the break-glass path. |
| **The node itself** | Stays up and retries with backoff; it does not exit. |

So a node's `schedule:` keeps converging through an outage, on what it last
received. Nothing new reaches it until the hub is back: a fleet that must
take *changes* during an outage needs a restored standby. [Chapter 35](35-backup-and-recovery.md) covers
recovery, and [chapter 38](38-scaling.md) covers relays and sizing.

## Relays

For a network segment that cannot reach the main hub directly, or one
whose returns must survive the link between them going down, a **relay** is
a hub that serves its own nodes and presents itself upstream as a single
client:

```
 nodes ──▶ relay ──▶ hub
```

The relay enrols with the upstream like a node, then runs as a hub. While
the upstream is unreachable it keeps serving its segment and spools returns
to disk, draining them oldest-first when the link returns. The upstream
holds no keys for the relay's nodes, but targeting and `manage.up` see
them, and a job submitted upstream reaches them through the relay. It is
`halostat-hub serve --relay --upstream <hub>`; the full procedure is in
[chapter 38](38-scaling.md).

## Key ideas

- **The node dials the hub** on one port (4510) over mutual TLS 1.3. The
  hub never dials; the node listens on nothing.
- A node holds **one multiplexed connection**, checks every job (unique,
  fresh, unexpired, signed if required) and runs them one at a time.
- The **node compiles its own states**; the hub serves files and
  compiles **pillar**, per node.
- The hub's durable state is `pki_dir` (CA!) and `state_dir`; the rest is
  cache. A node's is its key, its evidence chain, and a cache.
- A hub outage stops dispatching but not the nodes; the tree falls back,
  **pillar does not** (by default). `--local` always works.
- `doctor` on each program is the first diagnostic.

Next: [choosing which nodes](13-targeting.md).
