# A tree halostat manages itself with

States and pillar that let an estate keep halostat's own configuration,
certificates and extensions in its tree, like anything else it manages:

| Machine | States | What they do |
|---|---|---|
| every node | `halostat.node` | writes `node.yaml` from pillar, schedule included, and restarts the agent a little later when it changes |
| the hub host | `halostat.hub`, `halostat.api` | writes `hub.yaml`, `policy.yaml` and `api.yaml` from pillar, and restarts the hub or the API when they change |
| the hub host, daily | `halostat.certs` | renews halostat-api's serving certificate, and its operator certificate to the hub |
| the signer, hourly | `halostat.signer` | signs each extension pillar lists, publishes it into the tree, and pushes |

The node IDs are `hub.example.com`, `signer.example.com` and everything
else; the paths and service names follow `grains['kernel']`, FreeBSD's
or Linux's (`states/halostat/map.jinja`). Copy `states/` and `pillar/`
into your own tree and change the IDs and the values.

## What renews itself, and what this tree renews

| Certificate | Renewed by |
|---|---|
| each node's identity | the node, at half its life (SPEC 7.4) |
| the hub's own serving certificate | the hub, at half its life, served without a restart |
| halostat-api's serving certificate | `halostat.certs`, 30 days before expiry, from an API CA the same state makes once; halostat-api reads it again without a restart |
| halostat-api's operator certificate to the hub | `halostat.certs`, a week before expiry; halostat-api reads it again without a restart |
| the enrollment CA | nothing. It lasts ten years and there is no rotation yet; `halostat-hub doctor` warns 30 days before. |

Clients of the API -- Prometheus, an operator's `curl` -- trust
`<pki>/api-ca.crt`, not the serving certificate, so a renewal changes
nothing they hold. `docs/metrics.md` describes the quicker route, a
self-signed serving certificate, which is a new certificate to trust at
every renewal.

## Extensions: signed on the signer, never on the hub

The signing key lives on the signer node and nowhere else. A hub holding
it would verify its own signatures, and whoever took the hub could sign
anything every node then runs (`docs/extensions.md`). halostat moves files
from the hub to nodes and not back, so the signer publishes into its
checkout of the repository the hub serves through gitfs, and pushes.

1. The first highstate on the signer makes the key. Its output -- the
   `halostat signing key` state's -- is the `extension_trust_keys` line;
   put it in `pillar/halostat/common.sls` and `pillar/halostat/hub.sls`.
2. Build an extension and put its executable in
   `/srv/halostat-incoming/<name>/<version>/`, and list it in
   `pillar/halostat/signer.sls`.
3. The signer's hourly run signs it, publishes it to
   `_ext/<name>/<version>/`, and pushes. `extensions sign` prints the
   pin; add it to `extension_pins` in the same two pillar files.
4. The next highstate writes the trust key and the pin into every
   `node.yaml` and the hub's `hub.yaml`, and the restarts load it. A
   node syncs the bundle with `saltutil.sync_all`; a hub with
   `halostat-hub extensions sync`.

## Bootstrapping

Nothing here can configure a hub that does not exist yet, or enrol a
node. In order, once the binaries are installed (`make install`):

1. **The hub.** Start it once; it makes the enrollment CA. Make an
   operator certificate for yourself (`halostat-hub keys operator create
   <you> --admin`) and the API's (`halostat-hub keys operator create api`),
   and put the tree where `file_roots` and `pillar_roots` say.
2. **The hub host's own configuration.** Apply the tree locally, as the
   hub host, which writes `hub.yaml`, `policy.yaml`, `api.yaml` and its
   own `node.yaml`:
   `halostat-node state apply --local --file-root <tree>/states --pillar-root <tree>/pillar --id hub.example.com`
   That run also asks for the node agent to be running, and the agent
   cannot connect until step 3 has enrolled it: expect that one state to
   fail this first time.
3. **Its node.** Enrol it to the hub on the same machine (`halostat-node
   enroll`, with `hub_fingerprint` from `halostat-hub keys fingerprint`, then
   `halostat-hub keys accept`). It has its own `pki_dir` and `state_dir`
   (`separate_dirs` in its pillar): sharing the hub's would mix its key
   material with the CA's.
4. **Every other node and the signer.** Enrol as usual. Their first
   highstate writes their `node.yaml` with the schedule.

## What has been demonstrated, and what has not

`TestTheExampleTreeCompilesForEveryRole` (cmd/halostat-node) compiles
every role's highstate, and `halostat.certs` and `halostat.signer` on their
own, as FreeBSD and as Linux. It loads every `node.yaml`, `hub.yaml` and
`api.yaml` the tree would write with the program that reads it, and
requires no warning. It loads the policy the same way, and parses every
node's schedule, because a schedule that does not parse stops the agent
from starting.

That is all it does. It compiles; it applies nothing, because nearly
every state here writes under `/etc` or `/usr/local/etc` and drives a
service manager. **Not run by this project:**

- **The deferred node restart, as this tree's own state.** Of the three
  commands in `halostat/node.sls`, the `setsid` one for OpenRC and sysvinit
  (picked when the `init` grain is not `systemd`) was run by hand on
  Alpine and a sysvinit Debian from a similar upgrade state (DIVERGENCE
  5.708), and then from this file, with a lab pillar rather than this
  tree's, inside a job on Alpine 3.24 and a sysvinit Debian 13: the job
  returned in two seconds, and one new agent replaced the old one about 30
  seconds later (DIVERGENCE 5.719.3). The other two (`daemon(8)` on FreeBSD,
  `systemd-run --on-active` under systemd) were run, verbatim, from a small
  state of the same shape inside a real job on Ubuntu 26.04 and FreeBSD
  15.1: the job returned first and the node restarted after it and came back
  up (DIVERGENCE 5.482). The timer's `30` is `30` to `90` seconds on Linux.
  `halostat/node.sls` itself, with this tree's pillar, **was applied on
  FreeBSD** (DIVERGENCE 5.626): a 15.1 node in a jail, a 14.5 hub in another
  jail, with this tree's states and pillar copied to the hub. A rehearsal and
  then the real run gave `node.yaml was rewritten as yaml`, ran the `daemon(8)`
  restart, and ended `Succeeded: 3 (changed=2)`, exit 0. The job returned at
  once. The node restarted about 30 seconds later, came back `up`, and started
  the `nightly_highstate` schedule. The `node.yaml` that the state wrote drops
  `hub_fingerprint` and `node_id`, because the pillar does not carry them (the
  enrolment had written both). The node still worked because it already held
  its certificate, and `node_id` caching kept its ID. **Not tried:** a node
  that has lost its certificate. The rc script would then enrol without a
  pinned fingerprint. **Linux:** `halostat/node.sls` was not applied.
- **The hub and the API restarting on a change,** the operator
  certificate re-issued as `halostat` and picked up by the running API, and
  the API CA and serving certificate on a real hub host.
- **The signer's push**, and the hub serving what it pushed through
  gitfs. The credentials are yours to arrange.
- **A hub host enrolled to itself** with the separate directories.

`halostat-hub extensions key create` and `extensions sign` themselves,
including a hub accepting a bundle under the right key and refusing it
under another, are tested in cmd/halostat-hub (DIVERGENCE 5.260).
