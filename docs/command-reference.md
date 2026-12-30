# Salt commands and their halostat equivalents

Every Salt command an operator types, and what to type instead. The
**Status** column says whether it works in this build; the phases are
SPEC section 32's, and [DIVERGENCE.md](DIVERGENCE.md) says what each
covers.

halostat has no `--local` by default the way `salt-call` has none: a node
with no hub configured still needs to be told it is working from local
roots, and `--local` is that. `--file-root` and `--pillar-root` imply
`--local` on the one-shot commands that read a tree or pillar (`state`,
`pillar`, `call`), so on a
node with a hub configured and a certificate either one makes the whole
run local — tree and pillar both — and the hub is not asked. Until the
fix that made this true they did not: the hub's tree and pillar were used
and the local roots ignored. `halostat-node connect` is the exception: a
root flag there names the tree and pillar the agent falls back on while
the hub serves none, the agent stays on the hub, and a warning at startup
says so. Pass `--local` to `connect` to make the agent work from them.

## Running states on one machine

| Salt | halostat | Status |
|---|---|---|
| `salt-call --local state.apply` | `halostat-node state apply --local` | works |
| `salt-call --local state.highstate` | `halostat-node state highstate --local` | works |
| `salt-call --local state.apply test=True` | `halostat-node state apply --local --test` | works |
| `salt-call --local state.apply test=True` | `halostat-node state apply --local test=True` | works; until DIVERGENCE 5.192 it was ignored and the states applied for real |
| `salt-call --local state.apply web` | `halostat-node state apply web --local` | works |
| `salt-call --local state.sls web,db` | `halostat-node state sls web db --local` | works |
| `salt-call --local state.show_top` | `halostat-node state show_top --local` | works |
| `salt-call --local state.show_highstate` | `halostat-node state show_highstate --local` | works |
| `salt-call --local state.show_lowstate` | `halostat-node state show_lowstate --local` | works |
| `salt-call --local state.show_sls web` | `halostat-node state show_sls web --local` | works |
| `salt-call --local state.show_states` | `halostat-node state show_states --local` | works |

`state.apply` is also reachable as `halostat-node call state.apply`, which
is the spelling muscle memory produces.

## Reading a node

| Salt | halostat | Status |
|---|---|---|
| `salt-call --local grains.items` | `halostat-node grains items --local` | works |
| `salt-call --local grains.get os` | `halostat-node grains get os --local` | works |
| `salt-call --local grains.item os kernel` | `halostat-node grains item os kernel --local` | works |
| `salt-call --local grains.ls` | `halostat-node grains ls --local` | works |
| `salt-call --local pillar.items` | `halostat-node pillar items --local` | works |
| `salt-call --local pillar.get a:b` | `halostat-node pillar get a:b --local` | works |
| `salt-call --local test.ping` | `halostat-node call test.ping --local` | works |
| `salt-call --local cmd.run 'uname -a'` | `halostat-node call cmd.run /usr/bin/uname args='["-a"]' --local` | works |
| `salt-call --local pkg.list_pkgs` | `halostat-node call pkg.list_pkgs --local` | works |
| `salt-call --local service.get_all` | `halostat-node call service.get_all --local` | works |
| `salt-call --local sys.list_modules` | `halostat-node call sys.list_modules --local` | works |
| `salt-call --local sys.state_doc file.managed` | `halostat-node call sys.state_doc file.managed --local` | works |

`grains.get` takes one key and answers with the value; `grains.item`
takes any number and answers with a mapping. Salt's do the same, and
mixing them up is why `grains item a b c` used to answer about `a`.

## Asking a machine what is wrong with it

`halostat-node doctor`, `halostat-hub doctor` and `halostat-api doctor` run the checks of SPEC
section 26.4 and print a pass, warning, failure or skip for each, with a
line saying what to do about anything that is not a pass.

```
$ halostat-node doctor --root . --config node.yaml
halostat-node doctor — web1.example

  pass  configuration validity           node.yaml loads, and matches what the agent recorded when it last started (evidence record 2, 2026-11-05T18:56:05.241805Z)
  pass  certificate validity and expiry  the hub's CA: 3649 days left; this node's certificate: 89 days left
  pass  connectivity                     127.0.0.1:45510 answered in 1ms: halostat-hub 0.0.0-dev+bb5a08dd8fe0 ok
  pass  clock skew against the hub       within 1m of the hub (236ms ahead of)
  pass  file server reachability         the hub's file server: 1 root(s)
  pass  pillar compilation               compiles, 1 top-level key(s)
  pass  disk space                       cache: 125.8 GiB free; state: 125.8 GiB free
  skip  extension signatures             no extensions are installed
                                         Extensions live under the extension directory; there are none to check.
  pass  module verification              every module that changes this machine as root has been run against its tool; 19 unprivileged ones have not
  pass  evidence chain                   3 records in 1 segment(s) in state/evidence; the last is node.stop at 2026-10-02T14:53:22.143367Z
  skip  FIPS mode consistency            darwin has no kernel FIPS mode, and this is not a FIPS build
                                         Nothing here claims FIPS, so there is nothing to be consistent about.

  9 pass, 2 skip
```

That is a capture, from a throwaway node on macOS (arm64) enrolled to a
hub on the same machine, with relative paths in its configuration so
they stay short. A real node shows its real paths.

Salt has no equivalent. Most of what these checks look at is why a
`salt-call` fails with something unhelpful, and finding out means
knowing which of a dozen things to look at by hand.

| Salt | halostat | Status |
|---|---|---|
| — | `halostat-node doctor` | works |
| — | `halostat-hub doctor` | works |
| — | `halostat-api doctor` | works |
| — | `halostat-node doctor --out json` | works |
| — | `halostat-node verify-evidence` | works |
| — | `halostat-node verify-evidence --out json` | works |

**The exit code is 0 unless something is broken.** A warning does not
fail the command: a certificate three weeks from expiry is a thing to do
this month rather than a reason for a cron job to page somebody. Only a
`fail` exits non-zero, so `halostat-node doctor` is safe in a state's
`onlyif` and in a monitoring check that should not fire on a warning.

**A skip is not a pass.** A check that cannot run says so and says what
would make it apply — no certificate yet, no extensions installed, no
kernel FIPS mode on this platform. A check that could not run and
reported a pass would be answering a question it did not ask.

**What each role runs.** A check that does not apply to the role is not
run at all rather than skipped, because a report whose every other line
says "not applicable here" is one nobody reads to the end.

| Check | node | hub | api |
|---|---|---|---|
| configuration validity | ✓ | ✓ | ✓ |
| certificate validity and expiry | ✓ | ✓ | ✓ |
| connectivity | ✓ | | ✓ |
| clock skew against the hub | ✓ | | |
| file server reachability | ✓ | ✓ | |
| pillar compilation | ✓ | ✓ | |
| disk space | ✓ | ✓ | |
| queue depths | | ✓ | |
| extension signatures | ✓ | | |
| module verification | ✓ | ✓ | |
| evidence chain | ✓ | | |
| FIPS mode consistency | ✓ | ✓ | ✓ |

`halostat-api` runs four. It serves no tree and holds no queue, so most of
the rows above are not questions about it; what it does hold is three
certificates — the one it presents to callers, the operator certificate
it presents to the hub, and the CA it verifies the hub with — and a hub
it cannot work without.

The configuration check **re-reads the file from disk** rather than
reporting what this process started with, because the interesting case
is a file edited since the service started: the running process is fine
and the next restart is not, which is otherwise found at the worst
possible moment.

The FIPS check compares the host kernel's mode with this binary's, which
SPEC 27.4 asks for and which neither fact answers alone. A `-fips`
artifact on a host whose kernel is not in FIPS mode reads as compliant
and is not; an ordinary build on a host that *is* in FIPS mode makes
halostat the non-compliant component on an otherwise compliant host. Both
warn, with different remedies. On the BSDs and macOS there is no kernel
FIPS mode to be consistent with, and the check skips rather than warning
about a switch the platform does not have.

**Module verification is a statement about halostat, not about the node.**
Most modules that change a machine work by running another program and
reading what it says back, and a unit test cannot establish that half:
it supplies the output, so it checks that the parser reads what the test
author believed the program prints. That belief has been wrong, and the
case that proves it is a firewall — `pf` matched no rule at all on a
real FreeBSD host while its idempotence test passed, because the fixture
was written in the module's own spelling.

So this check answers a question an operator would otherwise have to
take on trust: of the modules that change this machine as root, which
have never been pointed at the tool they drive. It warns and never
fails, because nothing is wrong with the node — what it means is that if
one of those modules does the wrong thing, halostat is not ruled out as
the cause. `sys.evidence` gives the same answer per module, with the
note saying what is and is not established. On this build no
root-mutating module is undemonstrated, so `undemonstrated_only=true`
lists none of them; asking for one by name shows the note:

```
$ halostat-node call sys.evidence name=mac_defaults --local --id web1.example --root . --config node.yaml --out yaml
web1.example:
  mac_defaults:
    level: hardware
    demonstrated: true
    root: true
    note: 'driven end to end against the real `defaults` on macOS 27.0 (build 26A5425a), including the two paths that made every mutating function here declare root and that nothing had ever run: a write as another account, which is setuid/setgid through the command''s `RunAs`, checked to have landed in *that* account''s preference store and not in root''s; and a machine-wide domain under `/Library/Preferences`, written, read back, and emptied. Running it found two defects a unit test could not (DIVERGENCE 5.114). What is still unwatched is `user` naming an account other than the invoking one -- it was driven as the account behind `sudo`, which exercises the same setuid path but not a second real login'
```

A note that says what *is* established as well as what is not is the
point of the level being per module rather than per project: `mac_defaults`
has been driven end to end and still has a path nobody has watched, and
an operator planning a change needs both halves of that sentence.

The same table is a release gate: `make release-gate` refuses a build in
which any root-mutating module is still an assumption. It runs behind a
build tag so that ordinary development is not blocked by it, and it is
the first job of the release workflow.

`--out json` and `--out yaml` render the whole report, including every
remedy, so a state can read it. The same node, with `--out yaml`:

```yaml
role: node
worst: pass
counts:
  pass: 9
  skip: 2
checks:
  configuration validity:
    status: pass
    detail: node.yaml loads, and matches what the agent recorded when it last started (evidence record 2, 2026-11-05T18:56:05.241805Z)
    remedy: ''
  certificate validity and expiry:
    status: pass
    detail: 'the hub''s CA: 3649 days left; this node''s certificate: 89 days left'
    remedy: ''
  connectivity:
    status: pass
    detail: '127.0.0.1:45510 answered in 1ms: halostat-hub 0.0.0-dev+bb5a08dd8fe0 ok'
    remedy: ''
  clock skew against the hub:
    status: pass
    detail: within 1m of the hub (808ms ahead of)
    remedy: ''
  file server reachability:
    status: pass
    detail: 'the hub''s file server: 1 root(s)'
    remedy: ''
  pillar compilation:
    status: pass
    detail: compiles, 1 top-level key(s)
    remedy: ''
  disk space:
    status: pass
    detail: 'cache: 125.8 GiB free; state: 125.8 GiB free'
    remedy: ''
  extension signatures:
    status: skip
    detail: no extensions are installed
    remedy: Extensions live under the extension directory; there are none to check.
  module verification:
    status: pass
    detail: every module that changes this machine as root has been run against its tool; 19 unprivileged ones have not
    remedy: ''
  evidence chain:
    status: pass
    detail: 3 records in 1 segment(s) in state/evidence; the last is node.stop at 2026-10-02T14:53:22.143367Z
    remedy: ''
  FIPS mode consistency:
    status: skip
    detail: darwin has no kernel FIPS mode, and this is not a FIPS build
    remedy: Nothing here claims FIPS, so there is nothing to be consistent about.
```

When `disk space` warns, its remedy says to check `retention` and
`max_bytes`. Neither is a setting: the ones it means are
`job_cache_retention` and `job_cache_max_size` for the job cache, and
`event_retention` and `event_max_size` for the event bus, all on the
hub.

Nothing `doctor` does changes anything. It is meant to be run on a
machine that is already misbehaving, and a diagnostic with a side effect
is one nobody dares run twice.

## Asking a node what it ran

A node keeps its own append-only record of every job it accepted, every
job it refused, the outcome of each, every extension bundle that changed,
and the configuration in effect at each start. Each entry carries the
hash of the one before it, so altering an entry — or removing one from
the middle — breaks every entry after it. SPEC section 25.7.

`halostat-node verify-evidence` checks it:

```
$ halostat-node verify-evidence --root . --config node.yaml
halostat-node verify-evidence — web1.example

directory: state/evidence
segments:  1
records:   3
from:      record 1 at 2026-10-02T14:53:16.231793Z
to:        record 3 at 2026-10-02T14:53:22.143367Z
head:      sha256:bdec04c9342c9e04d9884b4b7f4f543079fb1b32557ff9f149669693cd2c0622

The chain holds: every record's contents match its hash and every record
follows the one before it.

What that does not establish: anything with root on this node can rewrite
the whole chain. The hub keeps the heads this node reported; check the chain
against them with --anchors and the file `halostat-hub evidence anchors`
prints for this node.
```

The agent reports its head to the hub when its stream opens and after
every job, and files the receipt the hub signs in the chain. On the hub,
`halostat-hub evidence anchors <node>` prints what it recorded for a node,
exactly as stored; on the node, `--anchors` checks the chain against it:

```sh
halostat-hub evidence anchors web1.example > web1.example.jsonl   # on the hub
halostat-node verify-evidence --anchors web1.example.jsonl        # on the node
```

What `verify-evidence --anchors` printed in the end-to-end test
(`TestTheAgentAnchorsOnConnectAndAfterAJob`, which runs a real hub and
`halostat-node connect` and reads the hub's file directly), with the
temporary directories shortened to `…`:

```
halostat-node verify-evidence — web1.example

directory: …/state/evidence
segments:  1
records:   7
from:      record 1 at 2026-10-06T18:10:12.476899Z
to:        record 7 at 2026-10-06T18:10:12.519599Z
head:      sha256:cca4747520ceb0d8297176bea183379c820d0dffca4462bd277cf46f7337330a
anchors:   2 accepted, 0 conflict(s), from …/web1.example.jsonl
receipts:  2 checked against …/ca.crt

The chain holds: every record's contents match its hash and every record
follows the one before it.

It also agrees with the hub: every head the hub accepted from this node is
still the record at that number. What that does not establish: records
written after the last head the hub accepted are not anchored, and a node
and hub compromised together can agree on anything.
```

The same test then throws the chain away and writes a new one of the
same length from its first record. That verifies on its own, and against
the hub's file it exits 1 with, hashes shortened:

```
2 break(s):
  web1.example.jsonl line 1 (record 2): the hub recorded record 2 as sha256:57d12d18… and this chain's record 2 is sha256:b741092b…, so the chain has been rewritten since it was reported
  web1.example.jsonl line 2 (record 5): the hub recorded record 5 as sha256:7fe410dd… and this chain's record 5 is sha256:4790a91d…, so the chain has been rewritten since it was reported
```

| Salt | halostat | Status |
|---|---|---|
| no equivalent | `halostat-node verify-evidence` | works |
| no equivalent | `halostat-node verify-evidence --out json` | works |
| no equivalent | `halostat-node verify-evidence --anchors <file>` | works |
| no equivalent | `halostat-hub evidence anchors <node>` | works |

It exits non-zero on a break, so a monitoring job can run it, and it
changes nothing — including a chain it finds broken, because a verifier
that repaired what it found would destroy the thing it was asked about.

**What the record answers.** Who the hub said asked for a job, which is
the field to compare against the hub's own job cache: the node records it
as *claimed*, because a node authenticates its hub and nothing behind it.
A disagreement between the two records is the finding.

**What it does not.** Anything with root on the node can delete the
chain, or recompute it from the first record and produce a consistent
forgery. On its own it is evidence about a compromised hub, not about a
compromised node; the anchor at the hub is what closes that gap for
everything up to the node's last report. Records written after that are
not protected, and a node and hub compromised together are not covered.

Nothing deletes a segment. The current file is sealed at
`evidence_max_bytes` and a new one started, and an estate that keeps
machines for years ships the sealed segments off itself.

## Signing a job

For estates where a compromised hub must not equal a compromised fleet.
An operator or a CI signer holds a key the hub does not have; a node set
to require a signature will run nothing that key did not authorise. SPEC
section 25.6.

```sh
# once, anywhere but the hub; without --out it needs a hub's pki_dir
# and writes the private key there, onto the hub
halostat-hub keys signer create ops --out ~/.halostat/signer-ops

# on each node, in node.yaml
require_job_signature: [arbitrary_code, state]
job_signer_keys:
  - 'ops MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE...'

# from then on
halostat-hub run '*' state.apply --sign-key ~/.halostat/signer-ops.key
```

| Salt | halostat | Status |
|---|---|---|
| no equivalent | `halostat-hub keys signer create <name> --out <path>` | works |
| no equivalent | `halostat-hub run ... --sign-key <path>` | works |
| no equivalent | `halostat-hub run ... --sign-extension <path>` | works |
| no equivalent | `require_job_signature: true` | works |
| no equivalent | `require_job_signature: [arbitrary_code, state]` | works |

`require_job_signature` takes `true`, `false`, or a list of function
classes. The recommended list is the one above: `arbitrary_code` covers
the functions a wildcard never grants, such as `cmd.run`, and `state`
covers applying a state rather than rendering one — so a node can still
be asked what is wrong with it without a signing step.

The signature covers the job's identifier, its target and the kind of
target, the function, the arguments, the environment and the expiry.
Changing any of them in flight invalidates it, and the hub cannot make a
new one: it holds no signer key, which is the point.

**A signed job is checked against the node as well as the signature.**
A node verifies that it is one the signed target selects, using its own
ID and grains, and its pillar only where it renders that pillar itself. Without that, a signature authorising a job for
`web*` would be equally good delivered to a database server. The
consequence is that a signed job must be targeted by something a node can
evaluate about itself: a nodegroup is defined in the hub's configuration,
so a node cannot know whether it is in one, and a signed job targeted
that way is refused by name. A signed job whose target reads pillar
(`I@`, `J@`, or the pillar kinds) is refused the same way on a node whose
pillar the hub compiles: that pillar is the hub's to write, and a hub that
has been taken over would set the key on whichever nodes it wanted. Target
signed jobs by name, glob or grain. On a node that renders its own pillar,
a pillar target is checked, and a pillar that does not compile refuses the
job, naming the error, rather than matching it against an empty pillar.

The signature is ECDSA over SHA-256, ASN.1 DER, base64 on the wire — the
format `openssl dgst -sign` produces, so a signer backed by a KMS or a
hardware token can produce one without this program. The exact bytes that
are signed are in [Operations](operations.md#signing-a-job).

## Signing the state tree

A signed job says which job may run. A signed tree says what a node may
apply when it runs one: a node with `require_state_signature` applies
only the files that a manifest signed off the hub names, with the content
it names. SPEC section 25.8. Pillar is not covered.

```sh
# in CI, against the tree as the hub serves it
halostat-hub tree manifest "$TREE" --env base --source "commit $COMMIT" --config hub.yaml
halostat-hub tree sign "$TREE" --sign-key ~/.halostat/tree-ci.key
halostat-hub tree verify "$TREE" --env base --keys trusted-tree-keys --config hub.yaml

# on each node, in node.yaml
require_state_signature: warn        # then true
state_signer_keys:
  - 'tree-ci MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE...'
```

| Salt | halostat | Status |
|---|---|---|
| no equivalent | `halostat-hub tree manifest <dir> --env <name>` | works |
| no equivalent | `halostat-hub tree sign <dir> --sign-key <path>` | works |
| no equivalent | `halostat-hub tree sign <dir> --sign-extension <path>` | not run |
| no equivalent | `halostat-hub tree verify <dir> --env <name> --keys <file>` | works |
| no equivalent | `require_state_signature: true` | works |

Make the key with `halostat-hub keys signer create`, under a name of its
own: the node's `state_signer_keys` are separate from its
`job_signer_keys`. The procedure for CI and for rotating the key is in the
handbook's configuration runbook.

## Checking a tree without running it

| Salt | halostat | Status |
|---|---|---|
| no equivalent | `halostat-hub migrate /srv/salt --pillar-root /srv/pillar` | works |
| no equivalent | `halostat-hub migrate /srv/salt --salt-config /etc/salt/master` | works | <!-- lexicon:allow -->
| no equivalent | `halostat-hub migrate /srv/salt --fail-on review` | works |
| no equivalent | `halostat-hub migrate /srv/salt --no-cmd-default-shell` | works |
| no equivalent | `halostat-hub migrate /srv/salt --bridge-skeleton ./bridges` | works |
| `salt-call --local state.show_sls web` (to find errors) | `halostat-node lint /srv/salt/web.sls` | works |
| no equivalent | `halostat-hub lint /srv/salt/web.sls` | works |

`migrate` is the one with no Salt counterpart and the one to run first.
It reads a tree and reports what will break, without applying anything
and without needing a node. See [Migrating from Salt](migrating-from-salt.md).

## Output

| Salt | halostat | Status |
|---|---|---|
| `--out=json` | `--out json` | works |
| `--out=yaml` | `--out yaml` | works |
| `--out=quiet` | `--out quiet` | works |
| `--out=txt` | `--out txt` | scalars only: a mapping or a list prints Go's internal form (`&{[{os MacOS …`), a defect |
| default nested output | `--out nested`, the default on `halostat-node` and `halostat-api`; `halostat-hub` defaults to `summary` | works |
| `--out-indent=2` | `--indent 2` | works |

## The file server

The hub serves the state tree, and a node compiles against it. Set
`file_roots` on the hub; a node with a `hub` configured uses it unless
`--local` says otherwise.

| Salt | halostat | Status |
|---|---|---|
| `salt://web/nginx.conf` in a state | works unchanged | works |
| `salt-run fileserver.file_list` | `halostat-hub runner fileserver.file_list` | works |
| the master serves `file_roots` | the hub serves `file_roots` | works | <!-- lexicon:allow -->
| `cp.cache_file` | happens automatically; the cache is under `cache_dir` | works |
| gitfs | `fileserver_backend: [roots, git]` | works |
| s3fs | `fileserver_backend: [roots, s3]`, SigV4 in-house | works |

`serve` refuses to start if a file root holds the hub's own `state_dir`,
`cache_dir`, or `pki_dir` — that arrangement serves the job cache, and
so every return in the estate, to every enrolled node.

## The event bus

The hub's bus is a durable append-only log, not Salt's in-memory one.
A subscriber resumes from an offset, so a reactor that restarts loses
nothing and an incident can be reconstructed afterwards.

| Salt | halostat | Status |
|---|---|---|
| `salt-run state.event` | `halostat-hub event listen` | works |
| `salt-run state.event tagmatch='salt/job/*'` | `halostat-hub event listen --tag 'halostat/job/**'` | works |
| `salt-call event.send tag data` | `halostat-node event send <tag> '{"k":"v"}'` | works |
| `event.send` from a state or a job | `halostat-hub run '*' event.send tag=… data='{"k":"v"}'` | works |
| no equivalent | `halostat-hub event listen --from earliest` (replay) | works |
| no equivalent | `halostat-hub event tags` | works |
| no equivalent | `halostat-hub metrics` (the hub's own exposition) | works |
| `salt-api` event stream | SSE at `/v1/events`, WebSocket at `/v1/ws/events` | works |
| no equivalent | Prometheus metrics at `/v1/metrics` | works |

A node's events are namespaced under `halostat/node/<node_id>/`
regardless of the tag it asks for, except that a tag starting `beacon/`
goes under `halostat/beacon/<node_id>/` instead — still the node's own ID,
from its certificate. Salt's reactor runs with the control
plane's full privilege, so a node that can fire the right event can
cause fleet-wide execution; here it cannot write another node's tag or
the hub's.

## Pillar

The hub compiles each node's pillar and sends that node only its own.
Set `pillar_roots` on the hub.

| Salt | halostat | Status |
|---|---|---|
| `salt-call pillar.items` | `halostat-node pillar items` | works |
| `salt-call --local pillar.items` | `halostat-node pillar items --local` | works |
| `salt '*' pillar.items` | `halostat-hub run '*' pillar.items` | works |
| `#!yaml|gpg` in a pillar file | works, decrypted on the hub | works |
| `ext_pillar` | `ext_pillar`, in Salt's own shape | `aws_secrets_manager` only |
| `_pillar/aws_secrets_manager.py` | the `aws_secrets_manager` extension, kind `pillar` | works |
| `_grains/metadata.py` | `cloud_grains: true` | works |

An enrolled node's `pillar items`, `call`, and `state apply` go through
the hub unless `--local` says otherwise, which is what `salt-call` does. <!-- lexicon:allow -->
A hub that cannot be reached is a warning for the state tree, which
falls back to the node's own roots. Pillar does not fall back: a
command that needs it fails and says the hub could not be reached,
because a state rendered against an empty local pillar would report a
convergence that never happened.

Targeting a pillar top file on a grain still needs the grain in
`pillar_trusted_grains`, and moving the compilation to the hub does not
change that: the grains still come from the node. An unvetted grain in
a pillar top is refused by name rather than quietly matching nothing.

## Enrollment and the key lifecycle

This works. A hub issues, an operator decides, and a node holds a
certificate it generated the key for. SPEC section 7.

| Salt | halostat | Status |
|---|---|---|
| `salt-master` (the daemon) | `halostat-hub serve` | works | <!-- lexicon:allow -->
| `salt-key -L` | `halostat-hub keys list` | works |
| `salt-key -f web1` | `halostat-hub keys fingerprint web1` | works |
| `salt-key -p web1` | `halostat-hub keys show web1` | works |
| `salt-key -a web1` | `halostat-hub keys accept web1` | works |
| `salt-key -A` | `halostat-hub keys accept --all` | works |
| `salt-key -r web1` | `halostat-hub keys reject web1 --reason "not ours"` | works |
| `salt-key -d web1` | `halostat-hub keys delete web1` | works |
| no equivalent | `halostat-hub keys revoke web1 --reason "decommissioned"` | works |
| no equivalent | `halostat-hub keys export-crl` | works |
| `auto_accept: True` | `halostat-hub keys token create --ttl 1h --nodes 'web*'` | works |
| no equivalent | `halostat-hub keys token list` | works |
| no equivalent | `halostat-hub keys token revoke <id>` | works |
| no equivalent | `halostat-hub keys token delete <id>` | works |
| the minion generates a key on first start | `halostat-node enroll` | works | <!-- lexicon:allow -->
| no equivalent | `halostat-node renew` | works |
| `salt-minion` (the daemon) | `halostat-node connect` | works | <!-- lexicon:allow -->
| no equivalent | `halostat-hub undo-pki-layout` (or `halostat-node undo-pki-layout`) | works |

`undo-pki-layout` is for rolling back to a binary older than the per-role
`pki_dir` layout: it moves `<pki_dir>/hub` and `<pki_dir>/node` back to
`<pki_dir>`, keeps the hub's `ca.crt` on a host that runs both, and never
overwrites. `--dry-run` says what it would move. See
[Rolling back](upgrading-from-0.2.0.md#rolling-back).

There is deliberately no `auto_accept`. A bootstrap token is the
automatic path, and unlike `auto_accept` it has a mandatory lifetime of
at most a day, a node-ID scope, a source CIDR, and a record of what it
admitted. SPEC section 7.3.

## Driving a fleet

This works. The hub resolves the target, records the job with its
expected respondents, and delivers it; each node validates it, runs it,
and posts a return.

`run` needs an operator certificate — there is no "trusted because it
is running on the hub" — and a policy that permits the request.
`halostat-hub keys operator create <name> --admin` issues the certificate
and, if there is no policy yet, a bootstrap one. `run` finds the
certificate if there is exactly one in the key directory.

Without a policy file nothing is authorized, and the hub says so at
startup rather than treating the absence as permission.

| Salt | halostat | Status |
|---|---|---|
| `salt '*' test.ping` | `halostat-hub run '*' test.ping` | works |
| `salt -G 'os:FreeBSD' state.apply` | `halostat-hub run -G 'os:FreeBSD' state.apply` | works |
| `salt -G 'os:FreeBSD' cmd.run 'checkrestart'` | `halostat-hub run -G 'os:FreeBSD' cmd.run checkrestart` | works, once the role names `cmd.run` |
| `salt '*' cmd.run 'uname -s'` | `halostat-hub run '*' cmd.run uname args='["-s"]'` | works |
| `salt '*' state.apply test=True` | `halostat-hub run '*' state.apply --test` | works |
| `salt --async '*' state.apply` | `halostat-hub run --async '*' state.apply` | works |
| `salt --timeout=60 '*' test.ping` | `halostat-hub run --timeout 60s '*' test.ping` | works |
| `salt-run jobs.list_jobs` | `halostat-hub jobs list` | works |
| `salt-run jobs.lookup_jid <jid>` | `halostat-hub jobs lookup <jid>` | works |
| `salt-run jobs.print_job <jid>` | `halostat-hub jobs show <jid>` | works |
| no equivalent | `halostat-hub jobs missing <jid>` | works |
| no equivalent | `halostat-hub jobs prune` | works |
| no equivalent | `halostat-hub keys operator create <name>` | works |
| `publisher_acl`, `external_auth`, `client_acl` | one `policy.yaml`, SPEC 23.5 | works |
| no equivalent | `halostat-hub policy show` | works |
| no equivalent | `halostat-hub policy test <principal> <target> <fun>` | works |
| `salt --batch=25% '*' state.apply` | `halostat-hub run --batch 25% '*' state.apply` | works |
| `salt --batch-wait=30 …` | `halostat-hub run --batch-wait 30s …` | works |
| no equivalent | `halostat-hub run --batch-safe-limit 3 …` | works |
| `salt --subset=5 '*' test.ping` | `halostat-hub run --subset 5 '*' test.ping` | works |
| `salt --progress …` | `halostat-hub run --progress …` | works |
| no equivalent | `halostat-hub jobs resume <jid>` | works |
| `salt-run jobs.active` | `halostat-hub jobs active` | works |
| `salt-cp '*' file /tmp/file` | `halostat-hub files push` | not built |
| `salt-run jobs.kill <jid>` | `halostat-hub jobs kill <jid>` | works |
| no equivalent | `halostat-hub jobs export <jid>` | works |
| `salt '*' --queue state.apply` | `halostat-hub run '*' state.apply --offline queue` | works |
| `salt '*' saltutil.sync_grains` | pushed automatically on `grains_refresh_interval` | works |
| `salt-ssh '*' test.ping` | `halostat-hub ssh '*' test.ping` | works |
| `salt-api` | `halostat-api serve` | works |

`cmd.run` across the fleet needs the policy to name it. `functions: ['*']`
does not include it, or `cmd.script`, `cmd.shell`, `module.run`,
`file.write`, or `file.replace` — they run arbitrary code, and a wildcard
never grants them. The refusal says so:

```
denied: cmd.run runs arbitrary code and is never granted by a wildcard;
name it in the role's functions (SPEC 23.5)
```

Give it its own role rather than adding it to an existing one, so that a
shell on the fleet is a line somebody wrote on purpose:

```yaml
roles:
  shell:
    - target: '*'
      functions: ['cmd.run']
```

And `cmd.run` reads a shell line, as Salt's does — `shell=/bin/bash`
names a different interpreter. `cmd_default_shell: false` makes `name`
the program and `args` its arguments instead, which is the hardened
setting: an argument vector cannot be reinterpreted by a shell. Move to
it once the call sites are quoted or converted; `shell=true` opts a
single state back in.

`run` exits 0 when every node succeeded, 1 when one failed, and 3 when a
node was sent the job and did not answer — because "it said no" and "it
said nothing" call for different things. A command line it cannot read
exits 64 before anything is sent: no target or function, a flag it does
not take, a duration that does not parse, or a `--subset` or
`--batch-safe-limit` that is not a whole number above zero.

## Runners

A runner runs on the hub rather than on a node. `halostat-hub runner
<module.function>` is the old `salt-run`, and it is a request to the hub
even when it is typed on the hub: an operator authenticates with a
certificate, and being logged in on the hub is not a credential.

A runner is authorized by the `runners:` list of the caller's role, not
by `functions:`. Permission to ask the hub a question and permission to
run a command on every node are different permissions, and Salt's
`external_auth` conflating them is how a `@runner` grant turns out to be
wider than it looked. A runner that then reaches the fleet —
`saltutil.refresh_pillar` does — is authorized a second time as the job
it dispatches, so a `runners:` grant alone cannot become fleet-wide
execution.

Every runner call gets a jid, is recorded in the job cache with the
principal that asked for it, and emits `halostat/run/<jid>/new` and
`halostat/run/<jid>/ret` on the event bus.

`halostat-hub runner list` prints the whole SPEC 19.2 inventory, including
the runners that are declared and not built yet, each with the phase it
arrives in. `halostat-hub runner doc <name>` prints one signature. Both
answer from the binary, so they work when the hub does not.

| Salt | halostat | Status |
|---|---|---|
| `salt-run jobs.list_jobs` | `halostat-hub runner jobs.list_jobs` | works |
| `salt-run jobs.lookup_jid <jid>` | `halostat-hub runner jobs.lookup_jid <jid>` | works |
| `salt-run jobs.list_job <jid>` | `halostat-hub runner jobs.list_job <jid>` | works |
| `salt-run jobs.print_job <jid>` | `halostat-hub runner jobs.print_job <jid>` | works |
| `salt-run jobs.active` | `halostat-hub runner jobs.active` | works |
| `salt-run jobs.missing <jid>` | `halostat-hub runner jobs.missing <jid>` | works |
| `salt-run jobs.exit_success <jid>` | `halostat-hub runner jobs.exit_success <jid>` | works |
| `salt-run manage.status` | `halostat-hub runner manage.status` | works |
| `salt-run manage.up` | `halostat-hub runner manage.up` | works |
| `salt-run manage.down` | `halostat-hub runner manage.down` | works |
| `salt-run manage.versions` | `halostat-hub runner manage.versions` | works |
| `salt-run manage.list_state` | `halostat-hub runner manage.list_state up` | works |
| `salt-run key.list_all` | `halostat-hub runner key.list` | works |
| `salt-run key.accept <node>` | `halostat-hub runner key.accept <node>` | works |
| no equivalent | `halostat-hub runner key.revoke <node>` | works |
| `salt-run nodegroups.list` | `halostat-hub runner nodegroups.list` | works |
| no equivalent | `halostat-hub runner nodegroups.expand <name>` | works |
| `salt-run pillar.show_pillar` | `halostat-hub runner pillar.show_pillar <node>` | works |
| `salt-run cache.grains <node>` | `halostat-hub runner cache.grains <node>` | works |
| `salt-run fileserver.file_list` | `halostat-hub runner fileserver.file_list` | works |
| `salt-run event.send <tag>` | `halostat-hub runner event.send <tag>` | works |
| `salt-run survey.hash <jid>` | `halostat-hub runner survey.hash <jid>` | works |
| `salt-run saltutil.refresh_pillar` | `halostat-hub runner saltutil.refresh_pillar` | works |
| `salt-run state.orchestrate <sls>` | `halostat-hub orch run <sls>` | works |
| `salt-run mine.get` | `halostat-hub runner mine.get '<tgt>' <fun>` | works |
| `salt-run queue.process_queue` | `halostat-hub runner queue.process_queue` | not built |
| `salt-run net.find` | `halostat-hub runner net.find` | not built |
| `salt-run fileserver.update` | `halostat-hub runner fileserver.update` | works |
| `salt-run manage.bootstrap` | `halostat-hub runner manage.bootstrap` | phase 5 |

Salt separates `manage.present`, `manage.alived`, and `manage.up`
because its transport cannot tell a live connection from a dead one
without asking. Here a node holds a stream to the hub or it does not, so
the three names answer one fact. They are all kept, so existing
orchestration reads unchanged.

A runner that ran and failed exits 1 and prints its error; only a
refusal, an unknown name, or a malformed call is a transport failure.

## The mine

`mine_functions` on a node computes values and publishes them; a state
on another node reads them. That is how a load balancer's configuration
learns its backend list.

```yaml
mine_interval: 60
mine_functions:
  network.ip_addrs:
    - eth0
  backend:
    mine_function: grains.get
    key: roles
    allow_tgt: 'lb*'
```

The store is on the hub. A node publishes under the identity on its
certificate and no other, which is what makes the answer worth
believing, and it never talks to another node directly — SPEC 5.1 has
nodes connect outward only.

| Salt | halostat | Status |
|---|---|---|
| `mine_functions`, `mine_interval` | same | works |
| `mine.send` | same | works |
| `mine.update` | same, and it replaces | works |
| `mine.get` | same, authorized as a `node:` principal | works |
| `mine.delete`, `mine.flush`, `mine.valid` | same | works |
| `allow_tgt` | same, decided by the publisher | works |
| `salt-run mine.get` | `halostat-hub runner mine.get '<tgt>' <fun>` | works |
| `salt-run mine.update` | `halostat-hub runner mine.update` | works |
| `salt-run mine.flush`, `mine.delete`, `mine.valid` | same; `mine.flush` takes the node, and `mine.delete` the node and the function | works |
| `salt-run cache.mine` | `halostat-hub runner cache.mine <node>` | works |
| `peer`, `peer_run` in the master config | the RBAC policy, deny by default | works | <!-- lexicon:allow -->
| a node publishing on another node's behalf | refused; the certificate decides | by design |
| `publish.publish`, `publish.runner` | node-initiated execution on other nodes | not built |

Reading the mine is the peer interface, and it is deny-by-default in the
one policy rather than in a separate configuration dialect:

```yaml
roles:
  backends-may-be-read:
    - target: 'web*'
      functions: ['backend']
bindings:
  - principal: 'node:lb1.example'
    roles: ['backends-may-be-read']
```

That grant reads `backend` from `web*` and nothing else — not
`credentials` from `web*`, and not `backend` from `*`.

`allow_tgt` is the publisher's own restriction and a second gate rather
than the only one: a node publishing something sensitive decides who may
see it without trusting every reader's policy to be right. An operator
is not restricted by it, having already been through the policy.

A pillar term, in `allow_tgt` or in the target of a `mine.get`, reads
the compiled pillar of the node it is asking about: the reader for
`allow_tgt`, each publisher for the target. A reader whose pillar will
not compile is withheld the entry; a publisher whose pillar will not
compile refuses the `mine.get`, naming it.

A full publication replaces, so a function taken out of
`mine_functions` stops being served rather than lingering.

## The scheduler

`schedule:` on a node runs jobs on a clock, with no hub involved. That
is how a node keeps itself converged, and it matters most exactly when
the hub cannot be reached.

```yaml
schedule:
  nightly_highstate:
    function: state.apply
    cron: '17 3 * * *'
    splay: 900
    maxrunning: 1
    return_job: True
  collect_inventory:
    every: 15m
    function: grains.items
    return_job: False
    run_on_start: True
```

| Salt | halostat | Status |
|---|---|---|
| `schedule:` in the minion config | `schedule:` in the node config | works | <!-- lexicon:allow -->
| `cron: '17 3 * * *'` | same | works |
| `@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly`, `@reboot` | same | works |
| `seconds`, `minutes`, `hours`, `days` | same, and they add up | works |
| `every: 15m` | same | works |
| `when`, `once`, `once_fmt` | same; `once_fmt` is Python's strftime | works |
| `after`, `until` | same | works |
| `range` with `invert` | same | works |
| `skip_during_range`, `skip_explicit` | same | works |
| `splay`, as an integer or a start/end range | same | works |
| `maxrunning`, `return_job`, `run_on_start`, `enabled`, `offset`, `metadata` | same | works |
| no equivalent | `catchup: true` runs a missed job once on start | works |
| `timezone: <IANA name>` | same, from Go's embedded database | works |
| `salt-call schedule.list` | `halostat-node call schedule.list` | works |
| no equivalent | `halostat-node call schedule.show_next_fire_time name=…` | works |
| `schedule.add`, `modify`, `delete` | same, on a node that already runs at least one scheduled job; with none every one is refused | works |
| `schedule.enable`, `disable` | same, holding the whole schedule | works |
| `schedule.enable_job`, `disable_job` | same, holding one | works |
| `schedule.run_job` | same, out of turn and without splay | works |
| `schedule.save`, `reload` | same | works |
| `/etc/halostat/schedule.d/` | same | works |
| schedules through pillar | same | not built |
| `L`, `W`, `#`, `?`, a seconds field in cron | refused by name | by design |
| `jid_include` | accepted and means nothing here | by design |

Two cron behaviours are worth stating because they surprise people:

**Both day fields restricted means either.** `0 0 1 * mon` runs on the
first of the month *and* on every Monday. That is what every cron does,
and a crontab moved here has to keep meaning what it meant.

**Daylight saving.** Schedules evaluate on the wall clock. An hour that
repeats runs a job in it once, not twice. An hour that is skipped runs a
job in it once, at the transition. SPEC 20.1 specifies both because they
are where missed runs come from.

A change made at runtime lives only in memory until `save` writes it to
`schedule.d/99-runtime.yaml` — a file of the node's own, numbered last
so it beats the files it was made against, and never over what a package
manager put there. `reload` re-reads the directory and discards runtime
changes that were never saved. `beacons.save` does the same for
`beacons.d/`.

A fragment in either directory is a mapping of names to definitions with
no `beacons:` or `schedule:` above them, because the directory already
says what they are. One written in the shape of the main configuration
file is refused, with the fix in the message.

`schedule.run_job` runs arbitrary code, so a wildcard in the RBAC policy
never grants it: the role has to name it. SPEC 23.5.

A scheduled job's return goes to whatever `returner:` names, which
defaults to `local`. See below.

## Returners

`returner:` in the node configuration says where a return goes. SPEC
20.3 marks six as Full and this build has all six:

| Returner | halostat | Status |
|---|---|---|
| `local` | append-only NDJSON at `<state_dir>/returns.ndjson` | works |
| `local_cache` | the hub's job cache | works |
| `file` | NDJSON at `returner_file`, with rotation | works |
| `syslog` | RFC 5424, local socket or TCP, optionally over TLS | works |
| `webhook` | HTTPS POST, signed, retried, spooled | works |
| `smtp` | one mail per return | works |
| `mysql`, `postgres`, `redis`, `elasticsearch`, `splunk`, `slack`, `kafka`, `sqs`, and the rest | extensions of kind `returner` | works |

The sixteen bridged destinations are extensions of kind `returner`.
`returner: postgres` finds the `postgres` extension by name, so you do
not have to know it is one. Each needs a database driver or a vendor
client, which is why they are not linked in.

A returner name this build does not have is **not** fatal at startup.
It becomes a returner that fails every return with the reason, said once
when the node starts. That is deliberate: a returner extension arrives
through `saltutil.sync_returners`, which needs a running node, so a node
that refused to start could never be sent the thing it is waiting for.
It does not fall back to `local` either — that would put the estate's
returns in a file nobody is watching while the configuration says they
are in a database.

A genuine misconfiguration — an `http://` webhook url, a missing secret
— is still fatal, because you can fix that by reading.

The webhook returner is the one worth reading about:

```yaml
returner: webhook
returner_webhook_url: https://ci.example/halostat/returns
returner_webhook_secret_file: /usr/local/etc/halostat/returner.secret
returner_webhook_ca_file: /usr/local/etc/halostat/internal-ca.pem
returner_webhook_attempts: 5
returner_spool_max_size: 268435456
```

The signature is HMAC-SHA-256 over the timestamp and the raw body
together, in `X-Halostat-Signature` with `X-Halostat-Timestamp` — the same
construction the API's webhook ingress verifies, so an estate that has
written one verifier has written both. `returner_webhook_hash: sha384`
signs with HMAC-SHA-384 instead and sends `sha384=<hex>`; the ingress
verifies SHA-256 only.

A delivery that fails is retried with backoff and then spooled to disk.
The backlog goes out ahead of new returns, so the receiver sees them in
the order they happened. A 4xx is not retried: the receiver understood
and refused, and retrying forever fills a disk with a request nobody
will accept. A full spool refuses rather than making room, because a
spool that silently discards is the failure it exists to prevent.

The url must be `https://`. A return carries whatever the job printed,
and `returner_webhook_ca_file` is there so an internal CA works without
anyone reaching for a way to skip verification.

## Machines with no agent

`halostat-hub ssh` replaces `salt-ssh`. It is simpler than the original
for one reason: it pushes a static binary. Salt ships a Python "thin"
tarball and then has to find or bootstrap a compatible Python on the
target, which is where most `salt-ssh` failures come from.

```sh
halostat-hub ssh '*' test.ping
halostat-hub ssh 'role:edge' state.apply -G
halostat-hub ssh '*' test.ping --clean
```

The roster is `<root>/roster` by default:

```yaml
web1.example:
  host: 10.0.0.4
  port: 2222
  user: deploy
  priv: /home/ed/.ssh/estate
  sudo: true
  identities_only: true
  proxy_jump: bastion.example
  grains:
    role: edge
db1.example: 10.0.0.9
lonely.example:
```

A bare string is the host; a target with nothing under it connects by
its own name. A misspelt field is refused — `sudo_usr` would leave the
run as root.

`--roster` also reads `sshconfig` (your `~/.ssh/config`, skipping
wildcard patterns), `cache` (the nodes the hub has heard from, with
their reported grains), and `ansible` (an inventory in either its INI or
YAML form, because many estates have one already). `scan`, `cloud`, and
`terraform` are named as not built rather than reported as typos.

Targeting is the same grammar the fleet uses, against the roster's names
and the grains it attached — `-G 'os:FreeBSD'` works here exactly as it
does on an enrolled node.

### What it does on the target

The connection is the system `ssh` binary, so your `ssh_config`,
`ProxyJump`, `ProxyCommand`, certificate authentication, agent policy,
and `known_hosts` all work; none of it is reimplemented.

A static `halostat-node` is pushed once, verified by digest **after**
transfer, and cached at `<thin_dir>/<digest>`. A second run skips the
transfer. `--clean` removes it before and after.

The cached binary is run only when nobody but root and the connecting
account could have written it: the binary, `thin_dir`, and every directory
above `thin_dir` must be owned by one of those two and must not be writable
by other accounts. A directory above `thin_dir` may be writable by others if
it is sticky, as `/var/tmp` is. Anything else is refused, and the refusal
names the path and the reason. `thin_dir` must be an absolute path.

Pillar and the state tree are compiled on the hub and sent with the job,
so a target holds no tree, no pillar, and no other target's secrets. The
target uses what the hub sent and only that — never a local tree that a
previous configuration system left behind. The tree goes with `state.*`
functions; the pillar goes with those, `pillar.*` and `config.get`, and
is compiled exactly as the hub compiles an enrolled node's, external
pillar sources included. Other functions are sent neither.

A pillar target (`-I`, `-J`, `I@`/`J@` in `-C`) is matched against that
same pillar, compiled from the grains the roster entry attaches. A
target whose pillar will not compile refuses the run, naming it, and a
hub with no `pillar_roots` refuses the expression.

Values that reach the target's command line are validated rather than
escaped: ssh hands its command to the *login* shell, which is not always
POSIX, and the escape for an embedded quote does not survive every one.
A `thin_dir` with a space in it is refused, with the reason.

### What agentless mode does not have

SPEC 21.3 states it plainly and it is inherent to the model, not a gap
in this build: there is no persistent connection, so beacons, the
scheduler, the mine, presence, and node-initiated events do not exist
for an agentless target. A reactor can act on one but cannot be
triggered by one.

SPEC 21.1's reverse tunnel is not built, so a tree larger than 4 MiB is
refused rather than transferred on every run against every target.

## Serving the tree from git

`fileserver_backend` takes `git` alongside `roots`. Salt's `gitfs` name
works too.

```yaml
fileserver_backend:
  - roots
  - git
gitfs_remotes:
  - url: https://git.example/estate/salt.git
    name: estate
    root: states
gitfs_base: main
gitfs_update_interval: 5m
```

A branch becomes an environment: `gitfs_base` names the one that becomes
`base`, and every other branch keeps its own name with the characters an
environment cannot hold replaced — `feature/thing` becomes
`feature-thing`, because an environment name reaches a directory and a
URL path.

Only the `gitfs_base` branch is `base`. Any other branch or tag whose
name comes out as `base` is not served, so somebody who can push a
branch but not the protected base cannot stand in for it. Two refs of
one remote that come out as the same environment (`feature/x` and
`feature-x`, or a branch and a tag of one name) are neither of them
served, and the hub's log names them.

Tags are not environments unless you ask (`gitfs_ref_types: [branches,
tags]`). Every tag becoming one turns a release history into a file
server.

Roots come first. A directory in `file_roots` shadows a repository for
the same path, which is the order `fileserver_backend` lists them in.

It is the system `git` binary, not a linked library — so the estate gets
its operating system's git patching cadence rather than this project's.
A bare mirror lives under `gitfs_cache_dir`; the ref that is served is
materialised into a directory, and everything else about serving it is
the `roots` backend's code.

`halostat-hub runner fileserver.update` fetches on demand and reports what
each ref resolved to, including the refs it refused.

## Serving the tree from S3

```yaml
fileserver_backend:
  - roots
  - s3
s3_buckets:
  - name: estate
    prefix: states/
s3_region: eu-west-1
s3_update_interval: 5m
```

The first path segment after the prefix is the environment, which is how
Salt's s3fs lays a bucket out — `states/base/top.sls` serves `top.sls`
in `base`. A bucket that is one environment sets `env:` on it instead.

Credentials resolve in order: what the configuration names, the
environment, the container credential endpoint (ECS and Fargate), then
the instance metadata service. Prefer a role to a key; prefer
`s3_secret_access_key_file` to `s3_secret_access_key`.

```yaml
s3_role_arn: arn:aws:iam::123456789012:role/halostat
s3_web_identity_token_file: /var/run/secrets/eks.amazonaws.com/serviceaccount/token
```

With both set, that is IRSA and no other credential is needed. IRSA is
tried first, because a pod holding a web identity token has it *instead*
of the node's instance role.

**IMDSv2 only.** IMDSv1 is a plain GET on a link-local address that any
process on the instance can make — including a server-side request
forgery in an application running there. If the token exchange is
refused, credentials are not retrieved; there is no fallback.

`s3_partition` is `aws`, `aws-us-gov`, or `aws-cn`, and endpoints are
built from it rather than hardcoded. `s3_endpoint` and `s3_path_style`
point at an S3-compatible service; the endpoint must be `https://`.

The signing is written here rather than imported: SigV4 is a canonical
request, a string to sign, four HMAC rounds, and a header, and the AWS
SDK would be hundreds of packages to get it.

### Requiring a signature

```yaml
gitfs_verify_signatures: true
gitfs_keyring: /usr/local/etc/halostat/gitfs-keyring
```

A ref whose tip commit or tag does not carry a signature from a key in
that keyring is **not served**. Not logged and served anyway — the point
of the check is that the tree does not reach the fleet.

The keyring is required when verification is on. Checking against the
hub user's own GnuPG home would pass for whatever that user happens to
trust, which is not a decision anybody made.

A repository that goes unreachable does not empty the file server, and
neither does one whose refs are all refused: the last tree that verified
stays. A branch deleted upstream does stop being served.

`git://` and `http://` remotes are refused. A state tree fetched over an
unauthenticated transport is whatever the network says it is; set
`insecure: true` on the remote to accept that deliberately.

Credentials go in the environment or a git credential helper, never in
the URL — SPEC 13.3 — because a command line is in the process table.

### Shipping the event stream

`event_return:` on the **hub** sends the whole bus to a returner, which
SPEC 20.3 calls the recommended path to a SIEM:

```yaml
event_return: syslog
event_return_tags: 'halostat/job/**,halostat/state/**'
returner_syslog_address: siem.example:6514
returner_syslog_tls: true
returner_syslog_ca_file: /usr/local/etc/halostat/siem-ca.pem
```

It resumes from a bus offset, so a receiver that was unreachable for an
hour catches up rather than leaving an hour-shaped hole. A delivery
failure does not advance the offset. `event_return_from: earliest` ships
the backlog on a first run; the default is `latest`, because shipping a
month of history into a SIEM on first boot is a bill and an alert storm.

`local_cache` is refused here: it would be the bus writing into the
cache of the hub that owns the bus.

## Beacons

`beacons:` in the node configuration starts the watchers. What they see
goes to the hub's bus, where a reactor can act on it. The schema is
Salt's, including the list-of-single-key-mappings form.

```yaml
beacons:
  diskusage:
    - /: 85%
    - /var: 90%
    - interval: 60
  service:
    - services:
        nginx:
          onchangeonly: True
      disable_during_state_run: True
    - interval: 5
  filechanges:
    - files:
        - /etc/nginx/nginx.conf
    - interval: 10
    - onchangeonly: True
```

A beacon fires under `halostat/beacon/<node_id>/<beacon>/<what>`, so a
reactor can watch one filesystem rather than all of them. A path becomes
the tag's tail with its leading slash removed; the root filesystem is
`root`, because a tag that ends at the beacon's own name cannot be
reached by `halostat/beacon/*/diskusage/**`.

| Salt | halostat | Status |
|---|---|---|
| `beacons:` in the minion config | `beacons:` in the node config | works | <!-- lexicon:allow -->
| `diskusage` | same | works |
| `load` | same | works |
| `memusage` | same | works |
| `service` | same | works |
| `cert_info` | same | works |
| `status` | same | works |
| no portable file watcher | `filechanges`, polling on digest and metadata | works |
| `interval`, `onchangeonly`, `delay`, `emitatstartup` | same | works |
| `disable_during_state_run` | same | works |
| no equivalent | `rate_limit`, `coalesce_window`, `queue_depth` per beacon | works |
| `salt-call beacons.list` | `halostat-node call beacons.list` | works |
| no equivalent | `halostat-node call beacons.list available=True` | works |
| `beacons.add`, `modify`, `delete` | same, on a node that already runs at least one beacon; with none configured every one is refused | works |
| `beacons.enable`, `disable` | same, holding every beacon | works |
| `beacons.enable_beacon`, `disable_beacon` | same, holding one | works |
| `beacons.save`, `reset` | same | works |
| `/etc/halostat/beacons.d/` | same | works |
| beacons through pillar | same | not built |
| `inotify` | `filechanges` polls instead, or `fanotify` as root | not built |
| no equivalent | `fanotify`, everything under a path on its whole filesystem, as root on Linux 5.9 or later; notification events only | works |
| `inotify`'s configuration, on FreeBSD and macOS, where Salt's `inotify` does not run | `kqueue`, kernel notification through kqueue; mask names are kqueue's (`write`, not `modify`) | works |
| `watchdog`, on Windows | `watchdirs`, with the same `directories` and `mask`, and `recurse` added | works |
| `eventlog` | same | phase 5, Windows |
| `swapusage`, `cpuusage`, `network_info`, `network_settings`, `log`, `sh`, `wtmp`, `btmp` | same | not built |
| `journald`, `pkg` | same | phase 5, Linux |
| `proc`, `ps` | same | works |

`beacons.list available=True` says why each one that is not built is
waiting. For `inotify` it names the issue that builds it (1269); its
syscalls are in the standard library, and are not the blocker. For a built
beacon that cannot run on the node, such as `fanotify` without root, it says
why under `unusable`.

A beacon that this build does not have, or that is declared and not
built, stops the node rather than being skipped: a watcher that is
configured and does not run is indistinguishable from a quiet machine.

A beacon key that is not an identifier — `1m`, or a path like `/var` —
cannot be typed as a keyword argument, so `beacons.add` takes the
configuration as JSON instead:

```
halostat-hub run '*' beacons.add name=load beacon_data='{"1m": [">", 2.0], "interval": 5}'
```

Simple keys can be typed inline: `beacons.add name=diskusage interval=60`.

Both are refused on a node whose configuration starts no beacon at all,
`beacons: {}` included: there is no running set to add to, and the
answer is "this node is not running beacons". Configure one beacon in
`beacons:` or `beacons.d/` first. `schedule.add` is the same.

The controls exist because beacon events are the classic self-inflicted
denial of service — a file that changes in a loop fires a beacon that
fires a reactor that changes the file. Each instance has a token bucket,
identical events inside `coalesce_window` become one carrying a
`_count`, the queue is bounded and reports what it dropped, and
`disable_during_state_run` stops a state run from triggering itself. The
hub breaks a causality chain longer than `max_causality_depth`.

## Reactors

`reactor:` in the hub configuration maps an event tag glob to the
reaction SLS the hub runs when a matching event arrives. The SLS syntax
is Salt's, and so are the four reaction types.

```yaml
reactor:
  - 'halostat/node/*/start':
      - /srv/reactor/start.sls
  - tag: 'halostat/beacon/**'
    sls:
      - /srv/reactor/beacon.sls
    principal: 'reactor:beacons'
    debounce: 5s
    dedupe_window: 30s
    dedupe_key: 'path'
    rate_limit: 600/m
```

The first form is Salt's and an existing configuration uses it. The
second carries the SPEC 18.2 controls and the principal, which the first
has nowhere to put.

```yaml
# /srv/reactor/beacon.sls
{% set node = data['id'] %}

restart_nginx:
  local.service.restart:
    - tgt: {{ node }}
    - arg:
      - nginx

record_it:
  runner.event.send:
    - args:
        tag: halostat/audit/nginx_restarted
        data:
          node: {{ node }}
```

| Salt | halostat | Status |
|---|---|---|
| `reactor:` in the master config | `reactor:` in the hub config | works | <!-- lexicon:allow -->
| `local.<function>` | same | works |
| `runner.<function>` | same | works |
| `wheel.<function>` | same, against one hub-function namespace | works |
| `caller.<function>` | same, on the node that fired the event | works |
| `salt-run reactor.list` | `halostat-hub runner reactor.list` | works |
| no equivalent | `halostat-hub runner reactor.test tag=… data=…` | works |
| the reactor runs with full master privilege | each entry names a `principal`, denied by default | works | <!-- lexicon:allow -->
| single-threaded and serialized | worker pool, bounded queue, ordering by causality chain | works |
| no equivalent | `debounce`, `dedupe_window`, `rate_limit` per glob | works |
| a reaction that fails is silent | `halostat/reactor/error` on the bus | works |
| no equivalent | `max_causality_depth` breaks a beacon-reactor loop | works |
| a lossy bus, so a restart loses events | the reactor records its offset and resumes | works |

The template context is `data`, `tag`, and `id`. `salt` is absent: SPEC
25.5 restricts the hub's dispatcher to a named safe set, and this build
gives a reaction none rather than one that has not been audited against
that list.

A reaction is authorized as its principal, so nothing runs until a
policy binds that principal and says what it may do. `reactor.test`
prints the decision alongside the plan, because "it renders" and "it is
permitted" are different questions and the second is the one that fails
at three in the morning.

## Orchestration

`halostat-hub orch run <sls>` is the old `salt-run state.orchestrate`. The
SLS syntax is Salt's, and so is the meaning: an orchestration here is a
state run whose modules act on the fleet, compiled and executed by the
same compiler and runner a node uses. `require`, `onfail`, `prereq`, and
ordering mean exactly what they mean in a highstate.

```yaml
{% set version = pillar['version'] %}

drain_lb:
  salt.function:
    - name: lb.drain
    - tgt: 'lb*.prod'

deploy_web:
  salt.state:
    - tgt: 'web*.prod'
    - sls:
      - webserver.deploy
    - pillar:
        version: {{ version }}
    - batch: 20%
    - require:
      - salt: drain_lb

rollback:
  salt.state:
    - tgt: 'web*.prod'
    - sls:
      - webserver.rollback
    - onfail:
      - salt: deploy_web
```

An orchestration template sees the `pillar` the caller passed and
nothing else — `--pillar '{"version":"1.2"}'` — because the hub is not a
node and has no pillar of its own.

| Salt | halostat | Status |
|---|---|---|
| `salt-run state.orchestrate <sls>` | `halostat-hub orch run <sls>` | works |
| `salt-run state.orch <sls>` | `halostat-hub orch run <sls>` | works |
| `salt-run state.orchestrate_show_sls <sls>` | `halostat-hub orch lint <sls> --out yaml` | works; without `--out` a clean file prints nothing |
| `salt.state`, `salt.sls`, `salt.highstate` | same | works |
| `salt.function` | same | works |
| `salt.runner`, `salt.wheel` | same, against one hub-function namespace | works |
| `salt.wait_for_event` | same | works |
| `fail_minions` | `tolerate_failures`, old name accepted | works |
| `batch`, `subset`, `batch_safe_limit` per step | same | works |
| `batch_timeout`, `batch_wait` per step | halostat's own: `run --batch-timeout` and `--batch-wait` for a step; Salt has no such key | works |
| `timeout` per step | same, the per-state option of SPEC 11.7 | works |
| `require`, `onfail`, `onchanges`, `prereq` between steps | same | works |
| no equivalent | `halostat-hub orch show <jid>` | works |
| no equivalent | `halostat-hub orch list` | works |
| no equivalent | `halostat-hub orch resume <jid> --from <step> [--pillar '<json>']` | works; a real resume of a `--test` run is refused, since none of its steps happened, and so is one whose `--pillar` is not the override the run was started with |
| `salt.parallel` | refused when the step runs; `orch lint` does not catch it | not built |
| `parallel: True` per step | accepted and run in order, with a warning in the hub's log only (DIVERGENCE 4.4) | by design |
| `queue` per step | refused by name | not built |
| `salt-run state.pause` / `state.resume` | hold a running orchestration | not built |

Every step is authorized twice: once as the orchestration, and again as
the job it dispatches. Permission to run an orchestration is not
permission to run whatever it happens to name.

`--test` sends state steps out with `test` set, because a state honours
test mode by contract (SPEC 11.6). It does not dispatch an execution
function at all: `salt.function` runs whatever it names, and finding out
what a test run would do by running it is how a test run becomes a
deployment.

`orch run` exits 0 when every step succeeded and 1 when one failed — and
prints the timeline either way, because the next command is
`orch resume --from <step>` and it needs the step's name.

## The HTTP API

`halostat-api serve` is the old `salt-api`. It is a client of the hub, not
a component of it: it holds its own operator certificate, and its worst
case is bounded by the policy that certificate is bound to. In Salt the
API process loads the control plane's configuration and calls into its
internals, so a flaw in the API is a flaw in the control plane. <!-- lexicon:allow -->

```yaml
# api.yaml
listen: 127.0.0.1:4511
hub: hub.example
tls_cert: /etc/halostat/pki/api.crt
tls_key: /etc/halostat/pki/api.key
api_operator: api
accounts: /etc/halostat/accounts.yaml
token_lifetime: 12h
token_idle: 4h
```

| Salt | halostat | Status |
|---|---|---|
| `salt-api` | `halostat-api serve` | works |
| `POST /login` | `POST /v1/login` | works |
| no equivalent | `POST /v1/logout`, revoking the presented token | works |
| `GET /token` | `GET /v1/token`, introspecting the presented token | works |
| no equivalent | `GET /v1/schema`, the module signatures | works |
| no equivalent | `GET /v1/healthz`, `GET /v1/readyz` | works |
| `eauth: pam` | local accounts, PBKDF2-HMAC-SHA-512 | works |
| no equivalent | TOTP second factor, RFC 6238 | works |
| `eauth: oidc` | `POST /v1/login/oidc`, Authorization Code with PKCE | works |
| no equivalent | `POST /v1/login/oidc/token`, a token you already hold | works |
| `eauth: ldap` | same, bind-only over LDAPS or StartTLS | works |
| no equivalent | a failed login backs its name off from that address, 429 with `Retry-After`, from one second doubling to fifteen minutes, and an address's failures across names share a budget; password checks in flight are bounded, 503 past it | works |
| `POST /run` | `POST /v1/run`, synchronous | works |
| `POST /minions` | `POST /v1/jobs`, asynchronous | works | <!-- lexicon:allow -->
| `GET /jobs`, `GET /jobs/{jid}` | same under `/v1/` | works |
| no equivalent | `DELETE /v1/jobs/{jid}`, killing it | works |
| `GET /minions` | `GET /v1/nodes`, with grains and connection state | works | <!-- lexicon:allow -->
| `GET /minions/{id}` | `GET /v1/nodes/{id}` | works | <!-- lexicon:allow -->
| `POST /minions` for one | `POST /v1/nodes/{id}/state` | works | <!-- lexicon:allow -->
| `GET /keys`, `POST /keys` | same under `/v1/`, subject to RBAC | works |
| no equivalent | `POST /v1/orch`, `GET /v1/orch/{jid}` | works |
| no equivalent | `GET /v1/pillar/{id}`, behind a named permission | works |
| `client: local`, `local_async`, `local_batch` | same | works |
| `client: runner`, `runner_async`, `wheel`, `wheel_async` | same, one hub namespace | works |
| `client: ssh` | not exposed by the API | `halostat-hub ssh` is built; the API has no route to it |
| `GET /events` | SSE, and a WebSocket at `/v1/ws/events` | works |
| `POST /hook/{path}` | webhook ingress, always authenticated | works |
| no equivalent | `GET /v1/metrics`, this service's and the hub's | works |

A token is 256 bits from `crypto/rand`, stored as a SHA-256 digest, with
an absolute expiry, an idle expiry, the roles frozen at issue, and an
optional source network. It is returned once, at login, and never
appears in a log, an event, an error, or a URL — so it goes in the
`Authorization: Bearer` header and nowhere else.

`halostat-api token list|show|revoke|prune` is the operator's side of it.
`revoke --principal <method:name>`, such as `local:alice`, withdraws every token an identity holds,
which is what disabling an account means for the tokens already issued.

`halostat-api account hash` produces the verifier to paste into the
account file. The password is read from standard input, never from an
argument — an argument reaches the process table and the shell history.

Every login failure gives one message however it failed. Which of the
three it was is in the log: the difference between "no such account" and
"wrong password" is the difference between a guess and a confirmed name.

Every request is authorized twice. The operator behind the token is
authorized at the API, against the same policy file the hub uses;
without that, logging in would hand out the service's whole authority.
The service then forwards under its own certificate and the hub
authorizes that. An estate that grants the API less than the sum of its
operators gets exactly that, which is a control rather than an accident:

```yaml
roles:
  api-service:
    - target: '*'
      functions: ['test.ping', 'state.apply']
    - target: '*'
      runners: ['jobs.*', 'manage.*', 'pillar.show_pillar']
    - act_for: ['local:*', 'ldap:*', 'oidc:*']
bindings:
  - principal: 'cert:CN=api'
    roles: ['api-service']
```

`act_for` is what lets the service tell the hub whom a runner call or a
kill is for: the operator and their token's roles. The hub authorizes the
operator as well as the service, for the runner, for every job it sends,
and for a kill against the job's own target, and shows a caller only the
runs it made for that operator. A claim from a certificate without
`act_for` naming the operator is refused, and so, without it, is every
runner call the service makes for a logged-in operator (DIVERGENCE
5.582).

The roles a token was *issued* with are what decide, so a role granted
after the token was handed out does not widen it, and one taken away is
a reason to revoke rather than a change that applies mid-session.

A job submitted through the API records both identities: `submitter` is
the service's certificate, which is what the hub authorized, and
`on_behalf_of` is the operator, which is recorded and never trusted. The
hub reads identity from the connection and nothing from the body.

### Logging in through a directory

`eauth: ldap` on `/v1/login`, because unlike OIDC it is a username and a
password — the request shape Salt's clients already send.

```yaml
ldap_address: dir.example:636
ldap_tls: ldaps
ldap_ca_file: /usr/local/etc/halostat/internal-ca.pem
ldap_bind_dn: cn=halostat,ou=services,dc=example,dc=com
ldap_bind_password_file: /usr/local/etc/halostat/ldap.secret
ldap_user_base_dn: ou=people,dc=example,dc=com
ldap_user_filter: '(uid=%s)'
ldap_member_of_attribute: memberOf
ldap_group_base_dn: ou=groups,dc=example,dc=com
ldap_role_map:
  platform: [operator]
  sre-oncall: [operator, responder]
```

`%s` is replaced with the username, escaped per RFC 4515. It is never
put into a DN: the directory's DN syntax is not something a login form
should be able to write.

Only groups under `ldap_group_base_dn` are mapped to roles, and it is
required. The role map names a group by its bare name, and `memberOf`
lists every group a user is in, so without the base a user who may
create a group anywhere in the directory could name one `platform` and
join it.

For a directory that does not publish `memberOf`, search for the groups
instead — or configure both, and the results are merged:

```yaml
ldap_group_base_dn: ou=groups,dc=example,dc=com
ldap_group_filter: '(member=%s)'
ldap_group_attribute: cn
ldap_nested_depth: 3
```

`ldap_nested_depth` follows a group's own memberships, which Active
Directory needs. Zero, the default, is one level. A membership cycle
terminates rather than hanging.

There is no plaintext mode. `ldap_tls` is `ldaps` or `starttls`, and a
StartTLS the directory refuses ends the login rather than continuing in
the clear. Anonymous bind is refused in both directions: the service
account is required, and an empty password is refused before the
directory is asked — RFC 4513 makes an empty password an anonymous bind,
which a directory answers success to.

Referrals are not chased. Following one means authenticating against a
server the estate did not configure.

The principal is `ldap:<username>`, or `ldap:<attribute>` when
`ldap_principal_attribute` names one:

```yaml
bindings:
  - principal: 'ldap:ed'
    roles: ['operator']
```

Every failure gives the operator one message. Which it was — invalid
credentials, no such user, a malformed request, the directory refusing,
the directory unreachable — is the `reason` field in the log. Alert on
`directory_unreachable`; a blank password field is `malformed_request`
and is not an outage.

### Logging in through an identity provider

SPEC 23.4 calls this the modern path. Configure it on the API:

```yaml
oidc_issuer: https://idp.example/realms/estate
oidc_client_id: halostat
oidc_client_secret_file: /usr/local/etc/halostat/oidc.secret
oidc_redirect_url: https://api.example:4511/v1/login/oidc/callback
oidc_ca_file: /usr/local/etc/halostat/internal-ca.pem
oidc_groups_claim: groups
oidc_principal_claim: sub
oidc_role_map:
  platform-team: [operator]
  sre-oncall: [operator, responder]
```

`oidc_groups_claim` is a colon-delimited path because providers
disagree: `groups` for Okta and Entra, `resource_access:halostat:roles`
for Keycloak. `oidc_principal_claim` defaults to `sub`, which is stable
and opaque; `email` and `preferred_username` are readable and can be
reassigned to somebody else, which is why they are not the default.

A group with no entry in `oidc_role_map` grants nothing. That is
deliberate — the provider's directory is not this estate's authorization
model — and an estate that sets an issuer with no map is refused at
startup rather than letting every operator discover it one at a time.

The interactive flow is three requests:

```sh
# 1. start; send the operator to the url that comes back, and keep
#    the login_secret that comes with it
curl -sk -X POST https://api.example:4511/v1/login/oidc -d '{}'

# 2. they come back to the redirect with ?code=…&state=…
# 3. finish, with the secret from step 1
curl -sk -X POST https://api.example:4511/v1/login/oidc/callback \
  -d '{"code":"...","state":"...","login_secret":"..."}'
```

A pending login lives ten minutes and a `state` is good once, so an
authorization response replayed a second time finds nothing waiting.
The `login_secret` is given only to whoever started the login and never
passes through the browser, so somebody who sees the redirect's code and
state cannot finish the login with them. A callback without it is
refused and leaves the login waiting for the one that has it.

A CI job has no browser and presents a token it already holds:

```sh
curl -sk -X POST https://api.example:4511/v1/login/oidc/token \
  -d "{\"token\":\"$ID_TOKEN\"}"
```

Either way the answer is one of this service's own tokens, with the
mapped roles frozen into it. The session never outlives the assertion:
a provider that expires a token in ten minutes has said how long it
trusts the operator, and this service does not extend that.

The principal is `oidc:<claim>`, which the RBAC policy binds like any
other:

```yaml
bindings:
  - principal: 'oidc:8a7f-…'
    roles: ['operator']
```

Accepted signing algorithms are the nine SPEC 23.4 names — `RS*`, `PS*`,
`ES*`. `none` is refused and so is every `HS*`, which closes the
algorithm confusion attack. A token without an `exp` is refused.

The event stream is one stream with two transports. `GET /v1/events` is
SSE whose `id:` is the bus offset, so a client that reconnects with
`Last-Event-ID` resumes where it stopped rather than at "now" — the
difference between an audit trail and a sample of one.
`GET /v1/ws/events` carries the same events over a WebSocket for a
client that would rather have one; it is pinged every thirty seconds so
an intermediary does not close a quiet stream.

Both take repeated `tag=` globs, and `from=latest|earliest|<offset>`.
Both apply the same filter: a tag naming a node reaches only a caller
whose policy targets that node, an event about no node in particular
reaches any caller the policy grants something, and a principal bound to
nothing sees nothing. Watching the bus needs `event.listen` in the
role's `runners:` list.

```
curl -N -H "Authorization: Bearer $TOKEN" \
  'https://api.example:4511/v1/events?tag=halostat/job/**&from=latest'
```

A webhook is configured, never improvised — there is no setting that
produces an unauthenticated hook, and one with no credential is refused
when the configuration loads rather than served:

```yaml
hooks:
  deploy:
    auth: hmac
    secret_file: /usr/local/etc/halostat/hooks/deploy.secret
    principal: 'hook:deploy'
    content_types: ['application/json']
    replay_window: 5m
```

The signature is HMAC-SHA-256 over the timestamp and the raw bytes
together, sent as `X-Halostat-Signature` with `X-Halostat-Timestamp`. A
delivery outside the replay window is refused, and one whose signature
has already been accepted is refused, as is a second copy while the first is
still being delivered. `auth: token` is another mode, and `auth: mtls` the
third: the sender's certificate must chain to `hook_client_ca` and name the
hook's `client`.
The `rate_limit` counts authenticated deliveries only.

A delivery becomes an event under `halostat/hook/<path>`. Its `_principal` is
the certificate of the API (`cert:CN=api` by default), and the tag path names
the hook. An operator who acts through the API cannot send a `halostat/hook/`
tag. A caller with its own certificate and `event.send` can, but then
`_principal` is that certificate. So a hook event whose `_principal` is the
certificate of the API, with no `_on_behalf_of`, is a delivery that the API
verified. A reaction never authorizes on the payload, because whoever sent
it wrote it. The `principal` a hook names is an ordinary RBAC
identity: it gets a binding in the policy file like any other, and a
hook that may cause a deployment says so there.

The signature is recorded once the delivery has landed on the bus, not when
the signature verifies. A delivery that fails downstream is one the
sender will retry with the same signature, and refusing that as a replay
would turn a transient fault into the lost event a webhook exists to
prevent.

`GET /v1/pillar/{id}` needs the role to name `pillar.show_pillar`
literally. Reading one node's compiled pillar is reading its secrets,
and a role written to let someone restart a service must not carry it
because the list said `*`. SPEC 22.1 calls this a distinct
high-privilege permission and it is enforced as one — on every route,
not only this one: `POST /v1/run` with the `runner` client and the same
function, and `pillar.items`, `pillar.raw`, `pillar.get` or `config.get`
with the `local` client, need the role to name them too (DIVERGENCE
5.563).

## Extensions

Salt's extensibility is a Python file dropped in `_modules/` on the file
server, which the agent imports and runs in process, as root, with no
signature requirement. SPEC 24.1 calls that a code distribution channel.
An extension here is a separate signed executable.

| Salt | halostat | Status |
|---|---|---|
| `_modules/`, `_states/` on the file server | a signed extension bundle | works |
| no equivalent | `migrate --bridge-skeleton` generates one from the Python | works |
| the agent imports it in process | a separate process, sandboxed | works |
| no signature requirement | ECDSA P-384 over a SHA-384 Merkle root, verified every load | works |
| whatever the file server serves | pinned by version and digest | works |
| no equivalent | `sys.list_extensions` | works |
| `saltutil.sync_all` | fetch signed bundles from `_ext/` | works |

### Porting a formula that carries one

A community formula with `_modules/` or `_states/` is not portable
without conversion, and there is no way around that. What the migration
tool does is make the job bounded:

```sh
halostat-hub migrate /srv/salt --bridge-skeleton ./bridges
```

It writes one Go command per Python module, with the function names,
parameters, and defaults filled in from the source. `__virtualname__` is
honoured — that is the name a state calls the module by, so it is the
name the bridge answers to — and `_private` functions and `__virtual__`
are skipped, as Salt's own loader does.

Every generated function returns an error until it is written. A bridge
that was generated and forgotten fails loudly rather than answering
nothing and looking as though it worked. A file that already exists is
never overwritten, so a second migration does not discard the work done
after the first.

`_utils/` and the other Python import targets get no skeleton: they are
not extension points, and whatever imported them has to carry what they
did.

### What an extension is

An executable speaking length-prefixed JSON over stdio. The host sends
`hello` and `call`; the extension answers `hello_ok` and `result`, and
may send `log`, `progress`, and `event` frames in between.

Concurrency is a process pool, so an extension never has to be
thread-safe. A hung one is killed — SIGTERM, then SIGKILL, then a fresh
process — so it cannot hang the agent. A protocol violation kills the
process rather than failing the call: an extension that sent something
unreadable has lost its place in the stream.

### Fetching one

Bundles are published on the file server under `_ext/<name>/<version>/`
and fetched with `saltutil.sync_all`, or one of the per-kind variants:
`sync_modules`, `sync_states`, `sync_grains`, `sync_beacons`,
`sync_returners`, `sync_renderers`.

```sh
halostat-hub run '*' saltutil.sync_all
```

The hub runs extensions too — the external pillar sources of SPEC 12.7
are `pillar`-kind extensions, and pillar compiles on the hub — so it
has the same pair of commands for its own cache:

| Salt | halostat | Status |
|---|---|---|
| `salt-run saltutil.sync_all` on the master | `halostat-hub extensions sync` | works | <!-- lexicon:allow -->
| no equivalent | `halostat-hub extensions list` | works |
| no equivalent | `halostat-hub extensions key create <name>` | works |
| no equivalent | `halostat-hub extensions sign <dir> --name <n> --exe <file> --key <k>` | works |

```sh
halostat-hub extensions sync          # fetch _ext/ from the tree
halostat-hub extensions list          # what is installed, and what it provides
halostat-hub extensions run <path>    # run one straight from a path, while writing it
halostat-hub extensions verify <path> # check one against the protocol
halostat-hub extensions key create <name>   # a key to sign extensions with
halostat-hub extensions sign <dir> --name <n> --exe <file> --key <name> [--publish <tree>]
```

`key create` and `sign` are for the machine that signs, which should not
be the hub: a hub holding the key verifies its own signatures. Neither
opens the hub's state, so they run anywhere the binary is installed.
`sign` refuses a key that does not exist rather than making one, and
`--publish` refuses to replace a version already in the tree.

`sync` prints the Merkle root of anything it fetched, which is what goes
into `extension_pins`. `list` starts each extension, so it reports the
functions the handshake actually announced rather than what a manifest
claims.

`verify` drives a candidate through the protocol -- a good call, a call
that cannot succeed, a version it should refuse, a shutdown it should
honour -- and reports fourteen rules by name with what happened and why
each one is there. It exits non-zero on a failure, so it belongs in
whatever builds the extension. Salt has no equivalent and could not:
there is no protocol to conform to, because the agent imports the file.

`run` is the development loop, and Salt has no equivalent because it
needs none: there, the file on the file server *is* what runs. Here a
bundle is built, signed, published, synced and loaded, which is the
point and is also five steps too many while you are still writing the
thing. `run` skips all of it and verifies nothing about where the file
came from, which is why it is not how anything reaches a node.
[extensions.md](extensions.md) has the walkthrough.

**Synchronizing fetches; it does not load.** That is the behavioural
difference SPEC 24.5 states plainly, and it is the point of the section:
in Salt, `saltutil.sync_all` means "the agent will now execute new code
from the file server". Here it means "the agent has fetched signed,
pinned bundles", and what is running does not change until the node
restarts. The answer says so when anything arrived.

A bundle is fetched into a staging directory and verified there, and
moved into the cache only if it verifies. One that fails is left out
entirely rather than replacing what is there — a node running a good
version must not lose it because somebody published a bad one.

A bundle published at one path and signed as another is refused: trusting
the path would let a bundle be installed under a name it was not signed
for. An extension pinned to a different version is not fetched at all.

### Trusting one

```yaml
extension_dir: /var/db/halostat-node/ext
extension_trust_keys:
  - 'release AAAAC3NzaC1lZDI1NTE5AAAAI...'
extension_require_signature: true
extension_pins:
  vault:
    version: 2.1.0
    root: 2215bdf9125187586535be3e253c9ff4640f7f4a5e6e0b8ac8088b7a8f8332fc
```

Both halves of the pin matter. The version is a label the publisher
controls; the digest is not.

`extension_require_signature: false` permits an *absent* signature for
development and warns on every load. A signature that is present and
wrong is refused whatever the setting says — that is tampering or a key
rotation nobody finished, and neither is a development convenience.

Verification happens on every load, not once at fetch, and it runs in
both directions: a listed file whose digest is wrong is tampering, and
an unlisted file that is present is one nobody signed, sitting in a
directory the extension can load from.

### What confines one

```yaml
extension_user: _halostat_ext
extension_group: _halostat_ext
extension_timeout: 60s
extension_pool_size: 4
```

`extension_user` needs a program running as root; one that is not starts
no extension and logs that the setting is why. The extensions then live in
`<state dir>-ext` rather than inside the state directory, which that
account cannot enter: bundles the account's group may read and run but
not change, and a working directory per extension that the account owns.
An extension whose executable or working directory that account cannot
reach is refused before it starts, naming the directory. Sync once after
setting it, because the bundles are fetched again into the new place.

`sys.list_extensions` reports what is *actually* enforced on the machine
in front of you, rather than what SPEC 24.3's table hopes for across
five operating systems. On this build that is the process boundary, a
dropped identity, a process group so a kill takes the children too, and
resource limits — with Landlock, seccomp, `pledge`, `unveil`, and
Windows job objects named as not built.

The resource limits are carried in the environment and applied by the
child, because `setrlimit` applies to the calling process. They hold for
an extension built against this protocol and not for an arbitrary one,
and the description says so.

`RLIMIT_AS` is available and off by default. It bounds *virtual* address
space, and a garbage-collected runtime reserves far more of that than it
commits: a Go extension under a 512 MiB limit — which reads as generous
— dies with "out of memory" after about 160 MiB.

Nothing is granted that was not declared in the signed manifest. An
extension declaring `network` gets it; one declaring `root` is not
dropped to another account. A declaration this build does not understand
is refused rather than ignored.

An extension's functions are marked `arbitrary_code` on the node, and a
wildcard in the RBAC policy never grants one — the role has to name it.
The hub cannot see that mark, since it does not know which extensions a
node has, so it grants by pattern only the functions its own build ships:
`functions: ['*']` and `myext.*` both leave `myext.exec` out. A name that
collides with a built-in is refused rather than overriding it.

## Targeting

The compound grammar is the same, on `halostat-hub run` and `halostat-hub
ssh` and in a top file.

| Salt | halostat | Status |
|---|---|---|
| `-G 'os:FreeBSD'` | same | works |
| `-E 'web.*'` | same | works |
| `-L 'web1,web2'` | same | works |
| `-C 'G@os:FreeBSD and web*'` | same | works |
| `-N group` (nodegroup) | same, for a group in the hub's `nodegroups` | works |
| `-I 'role:web'` (pillar) on the command line | same, and `-J` and `I@`/`J@` in `-C`: the hub compiles each candidate's pillar from its cached grains in the job's environment, only for a node whose answer depends on it. A candidate whose pillar will not compile, or that has never connected, refuses the job naming it; a hub with no `pillar_roots` refuses the target | works |
| `-I 'role:web'` (pillar) in a top file | same in a state top; refused in a pillar top | see below |
| `- match: grain` in a top file | same | works |
| `- ignore_missing: True` | same, and honoured in a pillar top as Salt honours it | works |

A pillar top file may not target on pillar, which does not exist yet
while pillar is being compiled, and may target on a grain only if the
grain is named in `pillar_trusted_grains`. SPEC section 12.4.

## Configuration

| Salt | halostat |
|---|---|
| `/etc/salt/minion` | `<config root>/node.yaml` | <!-- lexicon:allow -->
| `/etc/salt/master` | `<config root>/hub.yaml` | <!-- lexicon:allow -->
| `/etc/salt/minion.d/` | `<config root>/node.d/`; or read in place, beside the file, when `--config` names `/etc/salt/minion` itself | <!-- lexicon:allow -->
| `master:` | `hub:` | <!-- lexicon:allow -->
| `id:` | `node_id:` |
| `gpg_keydir:` | `gpg_home:` |
| `cachedir:` | `cache_dir:` |
| `pki_dir:` | same |

`<config root>` is `/usr/local/etc/halostat` on a BSD, `/etc/halostat` on
Linux and macOS, and `%PROGRAMDATA%\Halostat` on Windows;
[the configuration reference](configuration.md) has the table.
Salt's own spellings are accepted with a warning naming the halostat one,
so an existing file works while it is converted. Example files are in
[`contrib/examples/`](../contrib/examples/).

## Exit codes

Salt's `salt-call` returns 0 whether or not anything changed, and
`--retcode-passthrough` changes that inconsistently. halostat's are fixed
and mean one thing each. SPEC section 11.8. These are a state run's —
`halostat-node state apply`, `sls` and `highstate`; `halostat-hub run` has its
own, above, and `doctor` exits non-zero only on a `fail`.

| Code | Meaning |
|---|---|
| 0 | Something changed, or under `--test` something would. |
| 2 | Nothing to do; the node was already as declared. |
| 64 | The command line was not understood: no subcommand, an unknown one, a flag the subcommand does not take, an operand it needs left out, or a number that is not one (sysexits' `EX_USAGE`). `halostat-hub` and `halostat-api` exit 64 for the same thing. |
| anything else | The run failed. |

A monitor that treats 2 as failure will alert on every healthy run. See
[Operations](operations.md).
