# halostat

A replacement for SaltStack, written in Go against the standard library.
Formerly halite: [moving a host over](docs/upgrading-from-halite.md).

halostat keeps the parts of Salt that carry operational value — the state
system, pillar, the YAML and Jinja dialects, remote execution, reactors,
orchestration, beacons — and replaces the parts that carry risk: the Python
interpreter, the several-hundred-package dependency tree, the bespoke
encryption protocol, and the dynamic module loader that imports arbitrary
code from the file server.

One static binary per program, with one vendored dependency,
`golang.org/x/sys`. A test holds the build graph to SPEC 4.2's allowlist
on every run.

[SPEC.md](SPEC.md) is the specification, in 33 sections. This README says
what is built; [docs/](docs/) says how to use it.

## Try it

From a release, pick the archive for your platform, check it, and put
the binary on your path. The archive also holds the licence (BSD
2-Clause), the example configuration and the manual pages:

```sh
v=X.Y.Z; p=linux-amd64    # set these: the release, and your platform
curl -LO https://github.com/halostat/halostat/releases/download/v$v/halostat-$v-$p.tar.gz
curl -LO https://github.com/halostat/halostat/releases/download/v$v/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify halostat-$v-$p.tar.gz --repo halostat/halostat \
    --signer-workflow halostat/halostat/.github/workflows/release.yml \
    --source-ref refs/tags/v$v
tar -xzf halostat-$v-$p.tar.gz
sudo install -m 0755 halostat-$v-$p/bin/halostat-node /usr/local/bin/
```

To build from source instead:

```sh
make build        # on a Mac, gmake or bmake; see Building below
sudo install -m 0755 bin/halostat-node /usr/local/bin/

sudo mkdir -p /srv/halostat/states
sudo tee /srv/halostat/states/top.sls >/dev/null <<'EOT'
base:
  '*':
    - motd
EOT
sudo tee /srv/halostat/states/motd.sls >/dev/null <<'EOT'
/etc/motd:
  file.managed:
    - contents: |
        Managed by halostat on {{ grains['os'] }} {{ grains['osrelease'] }}.
    - mode: '0644'
EOT

sudo halostat-node state apply --local --file-root /srv/halostat/states --test
sudo halostat-node state apply --local --file-root /srv/halostat/states
```

Run it twice: the second run reports nothing to do and exits 2. That is
convergence, and everything else rests on it.

On a Mac the root filesystem is read-only, so there is no `/srv` to
create: put the tree in a directory you own and pass that to
`--file-root` instead.

[Getting started](docs/getting-started.md) takes this further.

## Documentation

| | |
|---|---|
| [The Handbook](docs/handbook/README.md) | The complete documentation: concepts, runbooks, reference and the code. Built to HTML for every release. |
| [Getting started](docs/getting-started.md) | Install, a first tree, a first apply. |
| [Writing states](docs/states.md) | Declarations, requisites, templates, pillar. |
| [Operations](docs/operations.md) | Scheduling, service files, exit codes, logging. |
| [Metrics](docs/metrics.md) | Pointing Prometheus at it, every family, and what to alert on. |
| [Writing an extension](docs/extensions.md) | The replacement for `_modules/`, walked through against one that ships. |
| [Coming from Salt](docs/from-salt.md) | A step-by-step migration: audit, hub, one node, compare, cut over. |
| [Migrating from Salt](docs/migrating-from-salt.md) | The audit tool, and what is deliberately different. |
| [Command reference](docs/command-reference.md) | Every Salt command, and what to type instead. |
| [Configuration reference](docs/configuration.md) | Every setting, grouped by topic and explained, generated from the code. |
| [Module reference](docs/modules.md) | Every function this build ships, generated from the code. |
| [Evidence](docs/evidence.md) | What has been run against a real tool and what has not, per module, generated from the code. |
| [Upgrading from halite](docs/upgrading-from-halite.md) | Moving a host from halite, this project's name until 0.9.0, to halostat. |
| [Upgrading from 0.2.0](docs/upgrading-from-0.2.0.md) | The changes since 0.2.0 that need an operator, in the order an estate must take them. |
| [Releasing](docs/releasing.md) | What a tag does, how to check a download, and how a release is signed. |
| [DIVERGENCE.md](docs/DIVERGENCE.md) | What is not built, what differs from the spec, and every test layer's real state. |
| [Scale run plan](docs/simfleet-aws-plan.md) | How `tools/simfleet` is to measure SPEC 30's hub rows on AWS, from 1,000 to 50,000 simulated nodes, step by step. Step 0 has run: the hub failed at 5,000, was fixed, and passed at 5,000 on the re-run. |

The three generated pages come from `tools/gendocs` and are checked
against the code by a test, so they cannot drift from the build. The
command reference is prose, and a test dispatches every command it
presents as working, checks that every flag it shows is one the binary
takes, and checks that every command it promises in a later phase is one
the binary already knows the name of.

Example configuration files are in [`contrib/examples/`](contrib/examples/),
one per program and per shape of deployment, plus a commented
`policy.yaml` for the authorization of SPEC 23.5 and an `accounts.yaml`
for the local accounts of SPEC 23.2. A test loads each as the program it
is written for and fails on any warning; the policy and the accounts go
through their own parsers with the decisions their comments describe
asserted. An example cannot teach a setting, a grant, or an account that
does not exist — and the example account hashes are proven unusable, so
the file cannot quietly acquire a working login.

## Status

Delivery follows the phases in SPEC section 32.

| Phase | Contents | State |
|---|---|---|
| 0. Foundations | YAML parser, template engine, ordered model, module signatures, configuration and compatibility shim, migration report, build policy | **Done** |
| 1. Local state and pillar | Standalone `halostat-node`: state compiler with all requisites, pillar, core modules, grains, `--local`, test-mode conformance harness | **Done** |
| 2. Hub, transport, enrollment | `halostat-hub serve`, mutual TLS, targeting over the wire, job cache, file server, RBAC, event bus | **Done**: every item the phase lists is built, and its exit criterion is met |
| 3. The automation loop | Beacons, scheduler, reactors, orchestration, runners, mine | **Done**: runners, orchestration, reactors, beacons, the scheduler, and the mine, with the runtime management of all of them |
| 4. API and integration | `halostat-api`, OIDC, LDAP, webhooks, returners, the bridge protocol | **Done**: authentication, the execution and event endpoints, webhooks, OIDC, LDAP, returners, and the bridge protocol with its extension model |
| 5. Breadth | gitfs with signature verification, s3fs, Windows and macOS parity, agentless mode, relays, FIPS artifacts | **Started**: gitfs, s3fs, agentless mode, relays, and the FIPS artifact set are built. Windows runs the suite natively and has been verified against a real host; four of its eighteen modules ship, and `win_pkg` resolves to `pkg` over Chocolatey. macOS has the package and service providers and seven `mac_*` modules, including `mac_user`/`mac_group`/`mac_shadow` so `user.present` works there. **All seven are `hardware`**, and a CI leg drives them as root nightly and on every change to them. An eighth, `mac_assistive`, was taken out of the build: its writes go to a database SIP keeps readonly to root, and the only way to demonstrate them is a manual grant re-given on every rebuild (DIVERGENCE 5.119). |
| 6. Hardening to 1.0 | Scale harness, chaos suite, external review, detached job signing, backtracking regex engine | **Started**: the chaos suite and SPEC 31's upgrade layer are built, CI runs the suite on Linux, Windows, macOS and FreeBSD, metrics are nearly complete, and `doctor` ships. Tracing is built and wired, and detached job signing landed with node-side evidence. The scale harness, external review, packaging and the backtracking regex engine are not. |

A node manages its own tree today — Salt's masterless mode — and that is
worth shipping on its own, because it can be validated against Salt in
place before any hub exists. It has been: an estate's real seventeen-file
tree compiles here to the same low state Salt 3008.2 produces, chunk for
chunk and argument for argument (two chunks set aside, which agree when
Salt runs as root; DIVERGENCE 5.9), and the differential that says so
runs on demand against any tree.

A fleet can now be enrolled and driven. A hub issues certificates, an
operator accepts after comparing a fingerprint out of band, and a node
holds a key it generated itself; `halostat-hub run '*' state.apply` then
resolves the target, records the job, delivers it, and gathers the
returns. A highstate has been driven from a hub across two nodes and run
again to convergence.

A fleet has been enrolled and a highstate driven from the hub against
it, which is the exit criterion SPEC section 32 names for phase 2. An
operator edits the tree on the hub and the fleet converges to it. Pillar
is compiled on the hub too, per node, so a node holds no other node's
secrets and cannot ask for them, and every submission is authorized
against a policy that denies by default. `--batch` is hub-side, so
closing the terminal does not abandon a half-applied estate, and the
event bus is a durable log a subscriber resumes from rather than Salt's
in-memory one.

Functions that run on the hub came next, and with them the start of
phase 3. `halostat-hub runner` is the old `salt-run`, granted by a role's
`runners:` list rather than by its `functions:` list, because permission
to ask the hub a question and permission to run a command on every node
are different permissions.

Orchestration followed. `halostat-hub orch run <sls>` compiles an
orchestration on the hub and drives it across the fleet, using the same
state compiler and runner a node uses — so `require` and `onfail` mean
what they mean in a highstate, and a rollback step is expressible. A run
is kept as a record with its own jid and a step-by-step timeline, and
`orch resume <jid> --from <step>` picks a failed deployment up where it
stopped, which Salt cannot do.

Reactors came with it, which completes the output side of the automation
loop: a tag glob maps to a reaction SLS, and the hub runs what an event
means. A reaction is authorized as a named principal like any other
caller — Salt's runs with full control-plane privilege — and the engine
is a worker pool with a bounded queue rather than the single thread
whose backlog is the most common scaling failure in a Salt estate.

Beacons closed the loop. A watcher on the node fires when something
changes, the event reaches the hub, and the reactor acts on it — a file
edited by hand, and the estate does something about it. A beacon is a
function over the node's own execution modules, so it works wherever
they do and cannot disagree with the state that manages the same thing.

The scheduler followed, so a node runs jobs on a clock with no hub
involved — which is what keeps it converged during a hub outage. The
cron parser is written directly, refuses the extensions it does not
implement by name rather than misreading them, and handles both
daylight-saving transitions the way SPEC 20.1 specifies.

The mine came last: a node publishes what it computes, and another
node's state reads it — which is how a load balancer's configuration
learns its backend list. Reading it is the peer interface, and it is
deny-by-default in the same RBAC policy everything else uses rather than
in a separate dialect.

A running node's watchers and schedule can be changed without restarting
it, which is the point: a beacon that can only be changed by a restart
is one nobody changes during the incident that made them want to.
Changes live in memory until `save` writes them to the node's own file
under `beacons.d` or `schedule.d`, beside — never over — what a package
manager put there.

Phase 4 has started with the part everything else in it stands on:
`halostat-api serve` knows who is asking. It is a client of the hub rather
than a component of it, so compromising it yields one certificate
bounded by one policy rather than the control plane. Local accounts are
PBKDF2-HMAC-SHA-512, tokens are 256 bits stored as a digest, and every
login failure gives the same answer however it failed.

The execution endpoints followed, so the fleet can be driven over HTTP.
Every request is authorized twice — the operator behind the token at the
API, and the API's own certificate at the hub — against the same policy
file, so an estate can grant the service less than the sum of its
operators and have that mean something.

The bus followed, in both directions. `/v1/events` streams it as SSE
whose `id:` is the bus offset, so a client that reconnects resumes where
it stopped rather than at "now"; `/v1/ws/events` is the same events over
a WebSocket. Both apply one filter, so a caller sees only events about
nodes its policy targets. `/v1/hook/{path}` takes deliveries the other
way, signed, and there is no configuration that produces an
unauthenticated hook — a delivery becomes an event carrying the identity
it authenticated as, so a reaction decides on that and never on the
payload.

Metrics came next, on both components. `/v1/metrics` on the API is the
estate's scrape target and answers with the hub's exposition merged into
its own, because the hub speaks its own protocol over mutual TLS and no
scraper can reach it. Every bounded queue and every drop path has a
counter, and a counter is declared before it fires — so you can see it
exists before you need it. No client library: the text format is
documented and stable, and a dependency in a control plane's supply
chain needs a better reason than saving a hundred lines.

Returners followed, all six SPEC 20.3 marks Full. The webhook one is
signed, retried, and spooled: a receiver that goes down for an hour gets
the backlog when it comes back, in order, rather than losing exactly the
returns from the incident. `event_return` ships the whole bus to a SIEM
the same way, resuming from an offset.

OIDC followed, both paths of SPEC 23.4. The accepted algorithm list is
this build's own rather than a library's default, which is the point of
writing it here: `none` and every `HS*` are absent, closing the
algorithm confusion attack. Groups map to roles through a table the
estate writes, and a group with no entry grants nothing.

LDAP followed, the narrow surface SPEC 23.3 specifies: bind-only, over
LDAPS or StartTLS, with no plaintext mode and no referral chasing. The
username goes into an escaped filter and never into a DN, and a filter
matching two entries is refused rather than binding as whichever came
first. Checked against `ldapsearch` — a real OpenLDAP client binds to
this build's test directory and parses its responses, so both halves of
the BER are validated by something this project did not write.

The extension model closed phase 4, and it is the centre of the
supply-chain goal. Salt's extensibility is a Python file dropped in
`_modules/` on the file server, which the agent imports and runs in
process, as root, with no signature requirement. Here an extension is a
separate executable speaking JSON over stdio: signed with Ed25519 over a
root that covers every file and everything the manifest declares,
pinned by version and digest, verified on every load,
started as a sandboxed process, and killed if it hangs.
`sys.list_extensions` reports what actually confines it on the machine
in front of you, and names what does not.

Bundles are delivered by the file server under `_ext/` and fetched with
`saltutil.sync_all`, which keeps Salt's name and states the difference:
synchronizing fetches, it does not load. What is running does not change
until the node restarts. SPEC 20.3's sixteen bridged returners —
postgres, redis, kafka — are extensions of kind `returner`, found by
name.

`halostat-hub migrate --bridge-skeleton` closes the loop for a formula
that carries custom Python: it reads the modules and writes a Go bridge
per module with the signatures filled in. The porting job stays, and it
becomes a bounded one.

**That completes phase 4.**

Phase 5 has started with the git file server. `fileserver_backend: [roots,
git]` serves a state tree out of a repository, through the system `git`
binary rather than a linked library, so the estate gets its operating
system's git patching cadence. A branch is an environment. With
`gitfs_verify_signatures` on, a ref whose tip is not signed by a key the
estate trusts is not served — not logged and served anyway.

S3 followed, with SigV4 written here rather than imported: the whole of
what is needed is a canonical request, a string to sign, four HMAC
rounds, and a header, and the AWS SDK would be hundreds of packages to
get it. Credentials resolve through the environment, the container
endpoint, and the instance metadata service — IMDSv2 only, with no
fallback to the version any process on the instance can call.

Agentless mode followed. `halostat-hub ssh` replaces `salt-ssh` and is
simpler for one reason: it pushes a static binary, where Salt ships a
Python tarball and then has to find a compatible Python on the target.
The connection is the system `ssh`, so an estate's `ssh_config`, jump
hosts, certificate authentication, and `known_hosts` all work without
being reimplemented. Pillar and the tree are compiled on the hub and
sent with the job, so a target holds no tree and no other target's
secrets.

Relays followed. A hub with `relay: true` serves its own segment and
appears to its upstream as one connected client, so a site behind a slow
or intermittent link is administered locally and still reachable from the
centre. Two things Salt's syndic does not do: returns are spooled
durably through an upstream outage and drained oldest-first when it
returns, and event forwarding is chosen by tag glob rather than being
all or nothing.

Then the FIPS artifact set. `make fips` builds against the certified Go
Cryptographic Module and refuses to ship a binary whose own `version`
output does not name the module — `GOFIPS140` is an environment
variable, and a build that loses it produces a working binary with the
right filename and the wrong cryptography. In FIPS mode key exchange is
SecP384r1MLKEM1024, ML-KEM-1024 or P-384, and TOTP is refused
because RFC 6238 is HMAC-SHA-1; that last one fails closed, so a
password alone is never enough on an account that asked for two factors.

What is not built is the rest of phase 5 and most of phase 6. Windows is
most of the way there: the suite runs natively and passes, a real host
has been driven, and `win_dacl`, `win_service`, `win_registry` and
`win_task` ship, and `win_pkg` resolves to `pkg` over Chocolatey —
thirteen of SPEC 15.3's Windows modules do not, and there is no user or
group provider. macOS runs the suite in CI, and its seven `mac_*`
modules are `hardware`, driven as root on the `macos` leg of
`fleet.yml`; no production estate runs it yet. FreeBSD runs the suite on
every code change, and its platform modules — `pf`, `jail`, `sysrc`, the
rc service provider and others — are driven as root on the `freebsd`
leg; see [Evidence](docs/evidence.md).
[DIVERGENCE 6.1](docs/DIVERGENCE.md) is the accounting, and it names
what is still absent from phase 2: `halostat-hub files`, and every
external pillar source SPEC 12.7 names (one source,
`aws_secrets_manager`, is built).
DIVERGENCE [5.11](docs/DIVERGENCE.md) through 5.15 say what the lab runs
established — the transport, the runners, the API, relays, and the FIPS
build — what they did not, and the defects each found that the tests
had not.

Phases 0 and 1 are done in the sense that their contents are implemented
and exercised, not that SPEC section 15's module inventory is complete:
this build ships 98 execution modules and 55 state modules against a
specification naming roughly 90 and 46 — 694 execution functions across 98
modules and 152 state functions across 55. FreeBSD is the development
platform; Linux and Windows have each been verified against a real host;
macOS drives its `mac_*` modules as root on a CI leg of its own, all seven
are `hardware`, and that leg found a `RunAs` that fails for an
account in more than sixteen groups; and Linux arm64 runs the suite, a hub
and a node natively on one FIPS host. On a FreeBSD host, `make test-linux`
runs the suite as Linux binaries under the Linux compat layer, which
covers the platform-neutral code and the
`/proc` grain collector but reaches no apt, dnf, or systemd. **[docs/DIVERGENCE.md](docs/DIVERGENCE.md)** is
the full accounting — every module gap, every unexercised platform, every
test layer SPEC section 31 requires that does not exist yet, and the
handful of places the implementation deliberately departs from the
specification text.

That ledger is checked mechanically: `internal/specaudit` compares it
against both SPEC.md and the registries a build actually ships, and fails
if a gap is unrecorded, a recorded gap has been filled, or a function
count has drifted.

## The three programs

| | | Salt's equivalent |
|---|---|---|
| `halostat-node` | The managed endpoint agent and local executor | `salt-minion`, `salt-call` | <!-- lexicon:allow -->
| `halostat-hub` | The central service and operator command line | `salt-master`, `salt`, `salt-run`, `salt-key` | <!-- lexicon:allow -->
| `halostat-api` | HTTP API service | `salt-api` |

## What is different from Salt, on purpose

These are the departures a tree will notice. Several have a switch
(`undefined`, `random_seed`, `regex_engine`, `pillar_trusted_grains`,
`legacy_arg_parse`, `cmd_default_shell`), and each is described where
the last column says.

| Behaviour | Salt | halostat | Section |
|---|---|---|---|
| Undefined template names | Render as empty string | Error naming file, line, and identifier | 10.2.6 |
| `cmd.run` | Shell by default | Shell by default too; `cmd_default_shell: false` takes an argument vector | 15.2 |
| Command line arguments | YAML-parsed, so `1.0` becomes a float | Strings unless the signature says otherwise | 9.2 |
| Duplicate YAML keys | Silent last-wins | Error naming the file and the line of the second key | 10.1.2 |
| Compilation errors | First one, then stop | All of them, together | 11.2 |
| Regular expressions | Python `re` | RE2, with unsupported constructs a hard error naming the construct | 10.4 |
| `test=True` | Unreliable for many modules | A contract, enforced by a shared conformance harness | 11.6 |
| Random in templates | Unseeded, so a test run and the real run disagree | Repeatable per node and template, keyed by a secret the node holds | 10.2.4 |
| Pillar grain targeting | Any grain, including one a node made up | An allowlist; trusting a custom grain is a recorded decision | 12.4 |
| A templated YAML error | Reports the rendered position, or nothing | Reports the line in the `.sls` you wrote, and the rendered line | 10.1.4 |
| `x509` | Needs M2Crypto or `cryptography`, and re-issues every run | `crypto/x509`, and converges | 15.2 |
| Filesystem layout | FHS everywhere | `/usr/local/etc` and `/var/db` on a BSD | 27.3; DIVERGENCE 1.5 |
| `onfail` in test mode | Fires when the target did not succeed, so it predicts a run that will not happen | Fires when the target failed | DIVERGENCE 5.7 |

## Building

```sh
make build      # bin/halostat-node, halostat-hub, halostat-api
make test
make check      # fmt, vet, build-all, test, race, the build policy, fips-test
make race       # the race detector; needs a C compiler, so cgo is on
make test-linux # the suite as Linux binaries, under the compat layer
make cover
make vuln       # govulncheck; needs the network, so not part of check
make repro      # build twice from two paths and compare the digests
make fuzz       # FUZZTIME=30m for a real campaign
make saltdiff   # the differential against Salt, in a container
make zfscheck   # the zpool module against a real pool, in a VM
make racecheck  # `race` in a container, for a host with no C compiler
```

The Makefile is written for BSD make and for GNU make 4.0 or later. **On a
Mac, `/usr/bin/make` is GNU make 3.81**, which silently ignores the `!=`
assignments that set the version stamp and the install paths. So `make
build`, `release`, `dist`, the FIPS targets and `install` refuse to run
under it and say why. Use `bmake`, or GNU make from Homebrew (`brew install
make`, then `gmake`). `make check` and `make test` work with the stock
`make`.

`make race` is the race detector, and it is the one to use: FreeBSD has
clang in base, macOS has it once the Xcode Command Line Tools are
installed, and Linux has gcc, so it runs natively on every
platform this is developed on, and `make check` already includes it.
`racecheck` exists for Windows alone, which ships no compiler and
therefore could not run `make check` at all — it answers the same
question in a container, more slowly.

Worth running more than once either way. Two of the three defects the
detector has found here are intermittent, one appearing in roughly one
sweep in three, so a single green run says less than it looks like it
does.

CI runs them on each pull request and on every push to main —
`.github/workflows/ci.yml`, split by target so a failure names the leg:
`make test` on Linux, Windows, macOS and FreeBSD; `race` on Linux,
Windows and macOS; `build-all`, the policy, `fips-test`, `saltdiff` and
`repro` on Linux. `cover`, `vuln`, `fuzz`, `zfscheck`, `racecheck` and
`test-linux` are run by hand. `release.yml` adds what a single machine
cannot check: on a tag, two builders compile the same source and their
digests are compared, which is the reproducibility property SPEC section
4.3 asks for and `make repro` can only half prove. Once they agree, and
only if the release gate passed, it signs SLSA build provenance for those
digests through Sigstore, with no long-lived key. A release archive is
checked with:

    gh attestation verify halostat-$v-linux-amd64.tar.gz --repo halostat/halostat \
        --signer-workflow halostat/halostat/.github/workflows/release.yml \
        --source-ref refs/tags/v$v

`--repo` alone accepts an attestation made by any workflow, from any
ref, in this repository, and `release.yml` can be run by hand from any
branch; the other two flags hold it to the release workflow run for
that tag.

On a `v*` tag, it then publishes the release: one archive per platform,
holding the licence, the binaries, the example configuration, the
manual pages and the evidence report, and SHA256SUMS. The archives are
pinned the way the binaries are, so the two builders agree on them too.
[Releasing](docs/releasing.md) walks through it, and through the
detached signatures of SPEC 4.3, which `tools/relsign` makes with a key
held in AWS KMS, with the public key in `contrib/keys/halostat-release.pub`,
and since DIVERGENCE 5.807 an ML-DSA-87 half of each by a second, with
its public key in `contrib/keys/halostat-release-mldsa87.pub`.
v0.1.0 is the first release, and the first signed one.

`make check` runs the specification's own build rules as tests: the
lexicon policy of section 2.3, the dependency allowlist of section 4.2,
and the import restrictions of section 25.3.

It also runs two differentials against the implementations halostat is
specified in terms of, where they are installed: the same trees compiled
by Salt and by halostat, and the same documents parsed by PyYAML and by
halostat. Both skip loudly rather than passing quietly when the reference
is absent — SPEC section 31 calls the first the primary correctness
gate, so a skip there is a gap and not a pass. It runs against Salt 3008
only (3008.3), and refuses any other release; it was also run against
3006.25 and 3007.1 until those were dropped (DIVERGENCE 5.774).

```sh
python3 -m venv /tmp/salt && /tmp/salt/bin/pip install salt PyYAML
HALOSTAT_SALT_CALL=/tmp/salt/bin/salt-call \
HALOSTAT_PYYAML_PYTHON=/tmp/salt/bin/python make test
```

Two further switches point the Salt gate at more than its own corpus:
`HALOSTAT_SALTDIFF_TREES=/srv/salt:/srv/pillar` compiles your tree with
both implementations and compares the result, and
`HALOSTAT_SALTDIFF_RESULTS=1` compares what each predicts every state
would do. Neither writes anything.

## Service files

`contrib/rc.d/` and `contrib/systemd/` hold service definitions for
FreeBSD and systemd. The periodic-highstate ones and the `halostat-hub` and
`halostat-node` daemons work today, and `halostat-api` serves the fleet over
HTTP. See
[Operations](docs/operations.md).

## Layout

```
cmd/halostat-node      the agent and local executor
cmd/halostat-hub       the central service and operator command line
cmd/halostat-api       the HTTP API service

internal/value       the nine-type ordered data model and its JSON codec
internal/yaml        the YAML 1.1 subset parser and encoder
internal/template    the Jinja-compatible engine
internal/render      the renderer pipeline and its source map
internal/regexcompat the RE2 limitation, made mechanical
internal/signature   machine-readable module signatures
internal/config      configuration loading and the Salt compatibility shim
internal/target      target expressions and the compound grammar
internal/state       the state compiler
internal/pillar      the pillar compiler
internal/fileserver  halostat:// and salt:// resolution with path containment
internal/exec        the execution module surface
internal/states      the state module surface and the conformance harness
internal/builtin     the modules that ship
internal/runner      low state execution and the return schema
internal/grains      fact collection
internal/migrate     the Salt tree audit
internal/buildpolicy the specification's own build rules, as tests
internal/specaudit   SPEC.md and the gap ledger, held to what ships
internal/docsaudit   the generated documentation, held to the code
internal/saltdiff    the differential gate against Salt itself
internal/pki         the enrollment CA, key material, and fingerprints
internal/transport   TLS 1.3, mutual authentication, and the wire types
internal/keystore    the key lifecycle and bootstrap tokens
internal/hub         the control plane endpoints
internal/job         job identity, the replay guard, and the job cache
internal/policy      the RBAC grammar and its decisions
internal/eventbus    the durable append-only event log

contrib/rc.d         FreeBSD service scripts
contrib/systemd      systemd units and timers
tools/               the documentation and corpus generators
```

## Licence

See [LICENSE](LICENSE).
