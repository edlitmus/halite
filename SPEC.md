# Halostat: A Configuration Management and Remote Execution System

- Status: Draft v1
- Date: 2026-08-19
- Owner: edlitmus
- Applies to: a replacement for SaltStack (Salt) in existing Salt estates
- Language: Go 1.27 or later, standard library only, with a closed dependency allowlist

## 1. Purpose

This specification defines a replacement for Salt. The replacement keeps the parts of Salt that
carry operational value and discards the parts that carry risk.

The design has these goals, in priority order:

1. **Keep state and pillar.** Existing SLS trees are the asset. The state compiler, the pillar
   compiler, the YAML dialect, and the template dialect must accept real Salt trees.
2. **Eliminate the third-party supply chain.** The shipped artifact links no third-party code
   except a named allowlist that a reviewer can read in an afternoon. See section 4.
3. **Ship three static binaries.** One for the managed endpoint, one for the central service, one
   for the HTTP API. No interpreter, no site-packages, no shared objects, no plugin loading.
4. **Keep reactors, orchestration, beacons, and remote execution.** These four are the automation
   surface that operators depend on after state and pillar.
5. **Remove the master/minion vocabulary.** See section 2.

Salt's functional model is sound. Salt's implementation model is a Python interpreter plus a
transitive dependency tree of several hundred packages, a bespoke encryption protocol, a dynamic
module loader that imports arbitrary code from the file server, and a history of
unauthenticated pre-auth remote code execution in the central service. This specification keeps
the first and replaces the rest.

### 1.1 What this document is not

This is a design specification, not a migration plan and not an implementation. It defines
behaviour, protocols, file formats, and the compatibility boundary. It states plainly where Salt
behaviour is **not** reproduced, because an unstated gap becomes an outage.

## 2. Naming

### 2.1 Role names

The `master` and `minion` pair is replaced. The replacement is not a euphemism for the same
relationship; it names what each component actually does.

| Salt term | This specification | Reason |
|---|---|---|
| master | **hub** | It is a message hub, a file server, and a pillar compiler. It does not command; it publishes and nodes subscribe. |
| minion | **node** | A managed endpoint. Neutral, and already the industry term. |
| salt-api | **api** | Unchanged. Already accurate. |
| syndic | **relay** | It relays between hubs. |
| master of masters | **root hub** | Plain. |
| minion blackout | **quiesce** | Describes the state, not a colour. |
| minion key acceptance | **enrollment** | Describes the act. |

The project name is **Halostat** — *halo-*, salt, and *-stat*, what holds a thing at a set
point. It signals lineage without inheriting the vocabulary, and says what the tool does. Until
2026-12-30 the project was called Halite. Identifiers that are signed, hashed, negotiated or
stored keep the old word, because changing them would break what already exists: the ALPN
`halite/1`, the certificate URI `halite://node/<id>`, the signing domains, the record schemas
such as `halite.job/2`, and the `_halite/` directory of a signed tree. They are format
identifiers, not the name.

### 2.2 Binaries

Exactly three binaries ship, as required.

| Binary | Role | Replaces |
|---|---|---|
| `halostat-node` | Endpoint agent and local executor | `salt-minion`, `salt-call`, `salt-proxy` |
| `halostat-hub` | Central service, file server, pillar compiler, and the full operator CLI | `salt-master`, `salt`, `salt-run`, `salt-key`, `salt-cp`, `salt-ssh`, `salt-syndic` |
| `halostat-api` | HTTP API service | `salt-api` |

Salt ships eleven or more entry points. Folding the operator CLI into `halostat-hub` and the local
executor into `halostat-node` holds the count at three without losing a command. Each binary
dispatches on its first argument:

```
halostat-hub   serve | run | runner | orch | keys | jobs | policy | event | metrics | files | ssh | doctor | extensions | migrate | lint | version
halostat-node  connect | serve | enroll | renew | call | state | grains | pillar | event | lint | doctor | verify-evidence | version
halostat-api   serve | token | account | doctor | version
```

These are the words each binary's dispatch switch accepts. `halostat-node serve` is another name
for `connect`. `halostat-hub files` is dispatched and refuses by name until it is built. Two words
are dispatched and deliberately left out above, because no person runs them: `halostat-node oneshot`,
which `halostat-hub ssh` invokes on a target (section 21.1), and the render sandbox's entry point
(section 25.4). `halostat-api policy` only refuses and points at `halostat-hub policy`, because the
policy is the hub's.

`halostat-hub run '<target>' <function>` is the old `salt` command. `halostat-node call state.apply` is
the old `salt-call`. The operator muscle memory transfers; the process count does not.

A node never needs `halostat-hub`. A hub never needs `halostat-node`. Neither needs `halostat-api`.

### 2.3 Lexicon policy

The rename is not limited to two words. The following terms are prohibited in source, in
configuration keys, in log output, in metric names, in documentation, and in test fixtures. CI
fails the build on a match outside the compatibility shim in section 28.3.

| Prohibited | Required |
|---|---|
| master, slave | hub, node, primary, replica, source, target |
| minion | node |
| whitelist, blacklist | allowlist, denylist |
| sanity check | validity check, precondition |
| dummy | placeholder, stub |
| grandfathered | legacy-exempt |
| man hours | person hours |

Salt's own configuration uses `state_whitelist`, `state_blacklist`, `master`, `master_finger`,
`minion_id`, and similar. The compatibility shim reads those keys, emits one deprecation warning
per key per process start, and maps them to the new names. The shim is a defined, dated, removable
surface, not an exception to the policy.

Retained Salt vocabulary, because it is accurate and carries no baggage: **grains**, **pillar**,
**mine**, **state**, **top file**, **SLS**, **highstate**, **beacon**, **reactor**,
**orchestration**, **runner**, **returner**, **requisite**, **saltenv** (renamed `env`, with
`saltenv` accepted as an alias in templates and targeting for compatibility).

## 3. Scope

### 3.1 In scope

- The state system: SLS compilation, requisites, ordering, `include`, `extend`, `exclude`,
  test mode, and the state return schema.
- The pillar system: pillar roots, pillar top files, external pillar via a bridged interface,
  merge strategies, and encrypted pillar.
- The YAML dialect Salt uses, including its YAML 1.1 boolean quirks and mapping-order preservation.
- A Jinja2-compatible template engine sufficient for real SLS trees.
- Remote execution: targeting, job dispatch, returns, batching, and the job cache.
- Reactors, orchestration, runners, beacons, the event bus, and the scheduler.
- The file server, `halostat://` and `salt://` URIs, and file hashing.
- Grains on Linux, Windows, macOS, and FreeBSD.
- Enrollment, identity, transport, and authorization.
- An HTTP API with a defined authentication and RBAC model.
- An agentless mode equivalent to `salt-ssh`.
- A defined out-of-process extension protocol for everything not compiled in.
- FIPS 140-3 builds.

### 3.2 Out of scope

- Any Python. No embedded interpreter, no `py` renderer, no Python execution modules, no
  `__virtual__`, no `salt.utils` surface.
- In-process plugin loading of any kind. Extensions run as separate processes. See section 24.
- Salt Cloud, Salt Virt, `salt-proxy` for vendor SDK targets, Windows Group Policy modules, and
  the vendor-specific module families (network device modules, hypervisor modules, cloud
  provider modules) beyond what section 15 lists.
- Salt's ZeroMQ transport, its RSA-plus-AES message envelope, and its `AES` key rotation scheme.
  Section 6 replaces all three.
- Feature parity with Salt's roughly 400 execution modules and roughly 300 state modules.
  Section 15 defines the set that ships and the tier system for the rest.
- Salt's Python API (`salt.client.LocalClient` and peers). The HTTP API and the CLI are the
  programmatic surfaces.
- The Salt Project's own release channels, repositories, and package signing keys.

## 4. Language and dependency policy

This section is the headline requirement. It has teeth: CI enforces it, and a violation fails the
build rather than raising a warning.

### 4.1 Language selection

**Go 1.27 or later.** It was 1.26 until DIVERGENCE 5.801: `crypto/mldsa`, which signs jobs and trees, is new in 1.27.

| Requirement | Go | Rust | Zig |
|---|---|---|---|
| Cross-platform breadth | linux, windows, darwin, freebsd, openbsd, netbsd, solaris, aix; amd64, arm64, arm, riscv64, ppc64le, s390x | Comparable tier 1/2 | Comparable, smaller tier 1 |
| Cross-compile without a target toolchain | Yes, `GOOS`/`GOARCH`, no C toolchain | Needs a linker per target in practice | Yes |
| Single static binary by default | Yes, `CGO_ENABLED=0` | Yes, with musl work | Yes |
| Standard library covers HTTP/2, TLS 1.3, X.509, JSON, archive, compression, crypto, ASN.1, regexp, template | Yes | No. Each is a crate. | No. Each is a package. |
| FIPS 140-3 validated cryptographic module in the toolchain | Yes, native since 1.24 | Third-party | No |
| Third-party code required to reach the goal | Near zero | Dozens of crates before the first line of business logic | Growing, immature |

Go wins on the one axis that dominates: a program written against the Go standard library needs
almost no third-party code to do everything in this specification. Rust is the better language in
the abstract and the worse language for this goal, because `serde`, `tokio`, `rustls`, `clap`,
`regex`, and their transitive graphs reintroduce exactly the supply chain this project exists to
remove. The choice is driven by the requirement, not by preference.

Go's specific weaknesses are accepted and mitigated: no YAML parser in the standard library
(section 10.1 specifies one), `text/template` is not Jinja (section 10.2 specifies an engine),
and `regexp` is RE2 rather than PCRE (section 10.4 states the consequence honestly).

### 4.2 Dependency allowlist

`go.mod` contains at most the modules in this table. Adding a module requires an ADR, a named
reviewer, and an amendment to this section.

| Module | Tier | Justification | Exit plan |
|---|---|---|---|
| `golang.org/x/sys` | 1 | Windows, BSD, and Solaris syscalls, Linux fanotify, and Win32 API bindings are impractical to hand-roll and change with OS releases. Maintained by the Go team under the Go proposal and review process. Pure Go, no cgo. | None required. Reviewed on each bump. |
| `golang.org/x/term` | 2 | Terminal size and raw mode for CLI prompts, on platforms where `x/sys` alone is awkward. | Removable; drop the interactive prompt. |

Everything else is the standard library. Notably, these are implemented in-house rather than
imported, and each has a section in this document:

| Capability | Salt's dependency | Here |
|---|---|---|
| YAML parsing | PyYAML | Section 10.1, defined subset |
| Templating | Jinja2, MarkupSafe | Section 10.2, defined subset |
| Transport | pyzmq, libzmq, tornado | Section 6, stdlib `net/http` HTTP/2 over mutual TLS |
| Serialization | msgpack-python | `encoding/json`, canonical form, section 6.4 |
| Crypto and message envelope | pycryptodome, bespoke protocol | `crypto/tls`, `crypto/x509`, `crypto/ecdsa`, `crypto/hkdf`, `crypto/pbkdf2` |
| Metrics | prometheus_client | Section 26.2, text exposition format written directly |
| LDAP authentication | python-ldap, OpenLDAP | Section 23.3, bind-only client over `encoding/asn1` |
| OIDC and JWT | authlib, cryptography | Section 23.4, verification over stdlib crypto |
| S3 file server and pillar | boto3, botocore | Section 13.4, SigV4 written directly |
| GPG-encrypted pillar | python-gnupg | Section 12.6, the system `gpg` binary, bridged |
| Git file server and pillar | pygit2, GitPython, libgit2 | Section 13.3, the system `git` binary, bridged |
| SSH for agentless mode | paramiko or the ssh binary | Section 21, the system `ssh` binary |
| Database returners | mysqlclient, psycopg2, redis-py | Section 20.3, bridged out-of-process |
| Inotify beacon | pyinotify | Section 16.2, raw `inotify` syscalls |
| Cron parsing | croniter | Section 20.1, written directly |

The pattern is consistent. Where a capability is small and well-specified, write it. Where it is
large and needs a vendor protocol, shell out to a signed system binary the operating system
already trusts. Where it is neither, push it out of process behind a documented protocol so the
third-party code never shares an address space with the agent.

### 4.3 Build and release integrity

| Control | Requirement |
|---|---|
| cgo | `CGO_ENABLED=0` for every shipped artifact. Verified by `go version -m`, which must report no cgo. |
| Reproducibility | `-trimpath`, `-buildvcs=true`, pinned Go toolchain version in `go.mod` via the `toolchain` directive, `SOURCE_DATE_EPOCH` honoured. Two builders on two machines must produce identical digests, and CI verifies this on every tag. |
| Vendoring | `vendor/` is committed for the allowlist. Builds run `-mod=vendor`. The build network is disabled; `GOFLAGS=-mod=vendor GOPROXY=off`. |
| Dependency assertion | CI runs `go mod graph` and fails if any module outside section 4.2 appears, at any depth. |
| Toolchain provenance | The Go toolchain is fetched by digest from an internal mirror, not by version tag. |
| SBOM | CycloneDX generated from `go version -m` output on the shipped binary, not from the source tree. What linked, not what was declared. |
| Signing | Detached signature per artifact plus an in-toto/SLSA provenance attestation naming the source commit, the toolchain digest, and the builder identity. |
| Binary hygiene | No embedded network fetches at build time, no code generation from a remote source, no `go:generate` step that reaches the network. |
| FIPS | A parallel build with `GOFIPS140=v1.26.0`, using the Go Cryptographic Module. Runtime enforcement with `GODEBUG=fips140=on`. Section 27.4. |

**Signing, as it stands (decided 2026-09-25).** The provenance half ships first. It is keyless:
the release workflow signs an SLSA build provenance attestation through Sigstore with its own
GitHub OIDC identity, for exactly the digests its two builders agreed on, so no long-lived key
exists to keep or lose. The attestation names the source commit, the workflow and the runner. It
does **not** yet name the toolchain digest. Keyless verification needs Sigstore's public trust
root, which is fetched online or carried into an air-gapped site.

The detached signature per artifact is made after publication, by an operator, with an asymmetric
key held in AWS KMS (decided 2026-10-09): a long-lived key does not belong on a hosted runner, and
in KMS it never leaves the service. Its public half is committed in the repository, and the
signatures are DER, checkable with nothing but `openssl`. `docs/releasing.md` is the procedure.
v0.1.0 (2026-10-10) is the first release that carries them. Since DIVERGENCE 5.807 each signature
has two halves in two files, P-384 over the file's SHA-384 (`.sig`) and ML-DSA-87 over the file
itself (`.mldsa87.sig`, OpenSSL 3.5 or later), by two KMS keys with two committed public halves,
and a release is published only when both halves of every signature verify. The SBOM is `tools/sbom`'s, one
CycloneDX document per archive from the build information of the binaries it carries, written
before the manifest so that the attestation and the signatures cover it.

### 4.4 What the policy costs

Stated plainly, because the trade is real. This design gives up: Salt's enormous module library,
the ability for a site to drop a Python file into `_modules/` and have it loaded on the next
`saltutil.sync_all`, and PCRE regex semantics. Section 24 provides a replacement for the second at
the cost of a process boundary. Sections 15 and 28 quantify the first. Section 10.4 states the
third.

## 5. Architecture

```mermaid
flowchart TB
  subgraph OP["Operator and automation"]
    CLI["halostat-hub run / orch / keys"]
    HTTP["HTTP client, CI, webhook"]
  end

  subgraph HUBHOST["Hub host"]
    API["halostat-api<br/>REST + SSE + webhook<br/>RBAC, eauth"]
    HUB["halostat-hub serve"]
    HUB_FS["File server<br/>roots, git, s3"]
    HUB_PIL["Pillar compiler"]
    HUB_EV["Event bus<br/>durable segments"]
    HUB_RX["Reactor engine"]
    HUB_ORCH["Orchestration runner"]
    HUB_JOB["Job cache + queue"]
    HUB_CA["Enrollment CA<br/>node identity"]
  end

  subgraph NODEHOST["Managed node"]
    NODE["halostat-node serve"]
    N_STATE["State compiler + executor"]
    N_MOD["Compiled modules"]
    N_BEA["Beacons"]
    N_SCH["Scheduler"]
    N_EV["Local event bus<br/>unix socket / named pipe"]
    N_SB["Render sandbox<br/>unprivileged subprocess"]
  end

  EXT["Bridged extensions<br/>separate signed processes<br/>git, gpg, returners, custom modules"]

  CLI --> HUB
  HTTP --> API
  API --> HUB
  HUB --- HUB_FS & HUB_PIL & HUB_EV & HUB_JOB & HUB_CA
  HUB_EV --> HUB_RX --> HUB_ORCH --> HUB
  NODE -->|"outbound mTLS HTTP/2<br/>tcp/4510, node dials hub"| HUB
  NODE --- N_STATE & N_MOD & N_BEA & N_SCH & N_EV
  N_STATE --> N_SB
  HUB -.-> EXT
  NODE -.-> EXT
  RELAY["halostat-hub serve --relay"] --> HUB
  NODE2["nodes in an isolated segment"] --> RELAY
```

### 5.1 Direction of connection

The node dials the hub. The hub never dials the node.

This inverts Salt's exposure. Salt requires the hub to listen on 4505 and 4506 and requires every
node to reach both, but a node still listens on nothing — so the change is not about the node's
listening surface, it is about the hub's. In Salt, the hub's publish and request ports process
attacker-controlled bytes before authentication completes, which is the precise shape of
CVE-2020-11651. Here the hub listens on exactly one TCP port, and the first thing that happens on
that port is a TLS 1.3 mutual handshake terminated by the standard library. No application code
observes a byte from an unauthenticated peer.

Consequences, stated so nobody is surprised:

- A hub cannot reach a node that has not connected. There is no "wake up and connect" path. A node
  that is off is unreachable, exactly as in Salt.
- Jobs for a disconnected node are queued or dropped by policy. See section 9.5.
- NAT and one-way firewalls become easy rather than hard. A node behind NAT needs no inbound rule.

### 5.2 Process model

| Component | Runs as | Notes |
|---|---|---|
| `halostat-hub serve` | Dedicated unprivileged account `halostat` | Needs no root. Binds 4510 via a socket unit or `CAP_NET_BIND_SERVICE` if a privileged port is chosen; 4510 is unprivileged. |
| `halostat-api serve` | Dedicated unprivileged account `halostat-api` | Separate account from the hub. Talks to the hub over the same authenticated transport as a privileged client, not over a private back door. |
| `halostat-node serve` | root, or SYSTEM on Windows | Package and service management require it. Section 25.4 describes privilege reduction inside the process. |
| Render sandbox | Unprivileged child of `halostat-node` | YAML and template parsing, the largest attack surface, never runs as root. |
| Bridged extension | Configurable, defaults to the caller's reduced identity | Section 24. |

`halostat-api` being a distinct process on a distinct account is deliberate. In Salt, `salt-api`
loads the master's own configuration and calls into master internals, so an API flaw is a master
flaw. Here the API is a client with a scoped identity, and its worst case is bounded by its RBAC
policy.

### 5.3 Relays

`halostat-hub serve --relay --upstream <hub>` accepts node connections and presents itself upstream
as a single client that proxies jobs, returns, events, and file requests. It replaces the syndic.

Improvements over the syndic, which is the least reliable component in a large Salt estate:

- The relay has a durable spool. An upstream outage does not lose returns.
- Event forwarding is explicit and filterable by tag glob, rather than all-or-nothing.
- The relay compiles pillar for its nodes only if configured to; by default it forwards the pillar
  request upstream, so pillar has one source of truth.
- Relay depth is limited to 2 by default and is a configured maximum, because unbounded nesting is
  how syndic estates become undebuggable.

## 6. Transport

### 6.1 Substrate

**HTTP/2 over TLS 1.3 with mutual X.509 authentication, on one TCP port, default 4510.**

This is the single largest supply chain reduction in the design, so the reasoning is recorded. Salt
uses ZeroMQ for framing and multiplexing and layers a bespoke RSA-plus-AES envelope on top,
because ZeroMQ has no authentication. That is roughly 90,000 lines of C in `libzmq`, a Python
binding, and a hand-rolled cryptographic protocol which has been the source of multiple critical
CVEs. Every one of those functions — framing, multiplexing, flow control, stream priority,
authentication, confidentiality, integrity, replay resistance, and peer identity — is present in
the Go standard library's `net/http` and `crypto/tls`, implemented once and reviewed by the Go
security team.

- ALPN protocol identifier: `halite/1`. A peer that does not offer it is rejected at handshake.
  A node that trusts the hub's ML-DSA-87 CA also offers `halite/1+ml-dsa-87`, which the hub reads
  to choose the chain it presents and never selects (section 7.6).
- TLS 1.3 only. TLS 1.2 is not offered, in either direction.
- HTTP/1.1 with chunked transfer is a documented fallback for environments with an HTTP/1-only
  middlebox. It costs multiplexing: the node then holds two connections instead of one.
- No plaintext mode exists. There is no `transport: tcp` equivalent without TLS, not even for
  loopback, because that setting is invariably found in production.

### 6.2 Channels over one connection

The node opens one HTTP/2 connection and uses these endpoints. HTTP/2 supplies stream
multiplexing and per-stream flow control, so a large file transfer cannot stall job delivery.

| Endpoint | Method | Direction | Purpose |
|---|---|---|---|
| `/v1/subscribe` | POST | Long-lived, hub writes to node | Job publication, event push, and control messages. Request body carries the node's initial state; response body is an unterminated NDJSON stream. |
| `/v1/return` | POST | Node to hub | Job returns, one request per return, idempotent by `(jid, node_id, chunk)`. |
| `/v1/event` | POST | Node to hub | `event.send` from the node into the hub bus. |
| `/v1/pillar` | POST | Node to hub | Pillar compilation request. Body carries grains; hub compiles and responds. |
| `/v1/files/{env}/{path}` | GET | Node to hub | File server fetch. Supports `If-None-Match`, `Range`, and `Accept-Encoding: gzip`. |
| `/v1/files/{env}` | GET | Node to hub | File list and hash manifest for an environment or subtree. |
| `/v1/grains` | PUT | Node to hub | Grain refresh push. |
| `/v1/mine` | POST | Node to hub | Mine update and mine query, subject to the peer policy in section 19.5. |
| `/v1/evidence/anchor` | POST | Node to hub | The head of the node's evidence chain, answered with a signed receipt or a conflict. Section 25.7. |
| `/v1/health` | GET | Any to hub | Liveness. One of two endpoints reachable without a client certificate, the other being enrollment (7.3). It returns a fixed string, the build's version and `ok`, and holds no state. |

The `/v1/subscribe` stream carries NDJSON messages. One JSON object per line, no trailing state, so
a truncated stream is unambiguous.

```json
{"t":"job","jid":"20260819T142211123456","fun":"state.apply","arg":["webserver"],"kwarg":{"test":true},"env":"base","ret":"","expires":"2026-08-19T14:37:11Z","nonce":"..."}
{"t":"ping","seq":4412}
{"t":"event","tag":"halostat/presence/change","data":{}}
{"t":"revoke","reason":"enrollment revoked","final":true}
```

Message types on the subscribe stream: `job`, `ping`, `event`, `revoke`, `reload`, and `renew`,
which asks a node to renew its certificate now during a CA rotation (7.5). The hub sends its
ping interval (`hub_alive_interval`) in the `X-Halostat-Ping-Interval` header when it accepts the
stream; a node that receives nothing at all for three intervals, and at least five seconds,
ends the stream and reconnects from its side. A hub that sends no interval gets no such
limit. Nodes do not answer a `ping`: the hub learns that a node is gone when a write to its
stream fails. It still accepts a `pong` on `/v1/return` (DIVERGENCE 5.869).

There is no `quiesce` or `drain` message. A node is quiesced by its own `quiesce` setting or by its
pillar, and the hub quiesces a node through that node's pillar (9.6, DIVERGENCE 5.703), not through
a stream message, which would need an RBAC grant and an answer to `require_job_signature` (25.6) of
its own and would be lifted by any reconnect. Earlier drafts of this section listed both names, so a node that receives either logs at warn, by name, that it does not
act on it, and a relay passes them down unchanged so that the node meant is the one that says so.

### 6.3 Replay and job authenticity

Mutual TLS authenticates the channel. It does not by itself prevent a compromised or malicious hub
operator from replaying an old job, so jobs carry their own guarantees:

| Field | Purpose |
|---|---|
| `jid` | Monotonic, hub-assigned, `YYYYMMDDThhmmssffffff` for operator readability and Salt familiarity |
| `nonce` | 128-bit random, recorded by the node in a bounded replay cache keyed by `jid` |
| `expires` | Absolute RFC 3339 timestamp. A node refuses a job past expiry. Default TTL 15 minutes. An unsigned orchestration step's job lives as long as the step's `timeout` when that is longer (DIVERGENCE 5.735); a signed step's expiry is its plan's. |

A node refuses a job whose `jid` it has already executed, whose `nonce` it has already seen, or
whose `expires` has passed, and returns a structured refusal rather than dropping it silently.

For a signed job (section 25.6) the replay cache is keyed by `jid`, which the signature covers,
rather than by `nonce`, which the hub chooses; it is written to the node's state directory before
the job is queued, kept until the job's expiry has passed, and never evicted by count. An in-memory
cache bounded by count protects against a hub that redelivers by accident, not against one that
means to: it is emptied by a restart and flushed by a few thousand other jobs, and only a signed
job is one a hub cannot simply mint again.

Optionally, and recommended for regulated estates, jobs are **detached-signed** by an operator key
distinct from the hub's TLS key (section 25.6). The node verifies the signature before execution.
This means hub compromise alone does not yield fleet-wide code execution, which is not true of
Salt and not true of most of its competitors.

### 6.4 Serialization

`encoding/json` throughout, in a canonical form: UTF-8, sorted object keys where a digest is taken
over the value, no NaN or infinity, integers within the int64 range, and `HTMLEscape` disabled.

JSON rather than msgpack, deliberately. msgpack is more compact and would need a third-party
package or an in-house codec; JSON is in the standard library, is inspectable in a packet capture
and in a log, and compresses well. Payloads above a 4 KiB threshold use `compress/gzip`, which
recovers most of the size difference. Where a compact binary form is later shown to be necessary
by the performance work in section 30, it is added as a negotiated content type, not as a
replacement.

Numbers are the known JSON hazard. The wire format uses `json.Number` semantics on decode and
never converts through float64, so a 64-bit integer grain such as `mem_total` in bytes or a
package epoch survives a round trip. Salt has bugs here; this design does not inherit them.

### 6.5 Limits

Every limit is configured, has a default, and is enforced before allocation. Salt's absence of
these is why a single malformed return can exhaust a master.

| Limit | Default |
|---|---|
| Maximum request body | 64 MiB |
| Maximum enrollment request body, and its read | 64 KiB, within 10 s |
| Maximum CSR at enrollment | 16 KiB |
| Maximum pending enrollment requests | 1,024 |
| Enrollment requests from one source address that create a pending request or are refused | 32 at once, then one every 10 s, configured; an IPv6 source is its /64 |
| Maximum single return payload | 16 MiB, then the node paginates by chunk |
| Maximum NDJSON line on the subscribe and event streams | 1 MiB; a longer job is refused at submission, and a longer event is streamed as a stand-in naming it |
| Maximum concurrent HTTP/2 streams per node connection | 64, advertised by the hub; each client holds its short requests to 63, so its subscribe stream always has the 64th |
| Maximum node connections per hub | 25,000, configured |
| Maximum decompressed size ratio | 100:1, then the transfer is aborted |
| Handshake timeout | 10 s |
| Idle stream timeout | 90 s |
| Maximum grains payload | 1 MiB |
| Event data one node may post | 64 KiB/s sustained, 8 MiB at once, configured |

## 7. Identity, enrollment, and trust

### 7.1 Node identity

A node's identity is an X.509 certificate issued by the hub's enrollment CA, with the node ID in
the subject common name and in a URI SAN of the form `halite://node/<node_id>`. The URI SAN is
authoritative; the CN is for human readability.

| `key_algorithm` | Key algorithm | Signature |
|---|---|---|
| `ecdsa-p384` (the only one) | ECDSA P-384 | ECDSA with SHA-384 |

This is the only one, in every build, FIPS included: CNSA 1.0's curve and hash. The hub's PKI does
not issue RSA or Ed25519 keys. An earlier version of this table listed RSA-3072 and RSA-4096, and
said that Ed25519 was permitted by configuration, and none of those was ever built (DIVERGENCE
5.722). P-384 has been the default since DIVERGENCE 5.724, and the only one since 5.789; until
then `ecdsa-p256` was a second row, and is now refused wherever it is named. Every new key is
P-384: the enrollment CA's, the hub's own, operators', job-signing keys from `keys signer create`
(which since DIVERGENCE 5.801 also makes an ML-DSA-87 key beside the P-384 one, section 25.6),
and a node's, at enrolment and at every renewal, whatever key it held before. The hub refuses a
request for any other key, at enrolment, token enrolment, acceptance and renewal, so P-384 is
also the only key it certifies (DIVERGENCE 5.782, 5.789). Beside the P-384 CA the hub holds an
ML-DSA-87 CA, which certifies the hub's own second serving certificate and a second, ML-DSA-87
certificate for each node and operator (section 7.6); every node and operator still holds a
P-384 certificate from the P-384 CA.

What already exists on P-256 is read, not made. An enrollment CA on P-256 -- every estate's before
5.724 -- still loads and issues, P-384 certificates under a P-256 signature, so that `keys
rotate-ca` (section 7.5) can move the estate off it without any node enrolling again; the hub warns
at every start until it has. The hub's own serving key, if P-256, is replaced at the hub's next
start. A node holding a P-256 certificate keeps using it until its next renewal, which moves it to
P-384; a node of a build before 5.789 renews on its P-256 key and is refused, so it is upgraded
before then or enrols again.

`halostat-hub` and `halostat-api` refuse P-256 certificates by default, on every TLS connection: Go's
`GODEBUG=tlsauth=no256ecc`, set in those two binaries (DIVERGENCE 5.804.10). So a hub whose
enrollment CA bundle or serving certificate is P-256 stops at start with a message naming it,
the operator CLI, a relay and the API say the same of the CA they verify the hub with, and the hub
names at start each accepted node whose certificate is still P-256. Each runs with
`GODEBUG=tlsauth=all` in its environment until the rotation or the renewal is done. `halostat-node`
keeps Go's default, since the servers a node fetches from are not the estate's to choose.

The node's private key is generated on the node, never leaves it, and is stored at
`/etc/halostat/pki/node/node.key` with mode `0600`, or in the Windows certificate store for the machine,
or in a TPM or PKCS#11 token where configured. Salt generates the node key on the node too; the
difference here is that the hub never holds anything that can impersonate a node.

### 7.2 Node ID determination

In order, first match wins:

1. `node_id` in the configuration file.
2. `HALOSTAT_NODE_ID` in the environment.
3. The contents of `/etc/halostat/node_id`.
4. A cloud instance identifier, when `node_id_source: cloud` is set. IMDSv2 only on EC2, with a
   token request; IMDSv1 is never used.
5. The fully qualified domain name.
6. The hostname.

The resolved ID is written to `/etc/halostat/node_id` on first successful enrollment and is then
stable. Salt's ID instability after a DNS or DHCP change is a recurring source of duplicate keys;
pinning at enrollment removes it.

### 7.3 Enrollment

Three modes. The default is the safe one.

| Mode | Behaviour | When |
|---|---|---|
| `manual` (default) | The node submits a certificate signing request. It sits in `pending`. An operator runs `halostat-hub keys accept <node_id>`, having compared the CSR public key digest out of band. | Default; small and medium estates |
| `token` | The node presents a bootstrap token at enrollment. A valid, unexpired, unspent token causes automatic issuance. | Autoscaling; image bakes must not embed a long-lived token |
| `attested` | The node presents a cloud instance identity document or a TPM attestation, which the hub verifies against the cloud provider's signing key or the TPM manufacturer's roots, then issues. | Autoscaling in a supported cloud; the strongest option |

Bootstrap tokens: 256-bit random, stored on the hub as a SHA-256 digest only, scoped to an
optional node-ID glob and an optional source CIDR, single-use by default, with a mandatory TTL
whose maximum is 24 hours. A token cannot be created without a TTL. Salt's `auto_accept: True`
has no equivalent here and no configuration key produces it; `token` and `attested` are the
supported automatic paths, and both are accountable.

The first key to present a node ID holds it, in every state, with one exception: in `token`
mode a request whose token spends for that node ID replaces a `pending` record held by another
key, and the hub logs the fingerprint it replaced. A pending record is a decision nobody has
made, and anybody who can reach the port can create one, so without the exception a request
with a bogus token could hold a name against the node the token was minted for. An `accepted`,
`rejected` or `revoked` record is never replaced this way. Enrollment is the one endpoint that
reads input from an unauthenticated caller, so its request body, its CSR and its count of pending
records are bounded (6.5); a new name past the pending bound is refused until an operator decides some.

### 7.4 Key lifecycle

| State | Meaning |
|---|---|
| `pending` | CSR received, not yet decided |
| `accepted` | Certificate issued and valid |
| `rejected` | Explicitly refused; the CSR is retained for audit |
| `revoked` | Previously accepted, now revoked; serial is on the CRL |
| `expired` | Certificate past `notAfter`, awaiting renewal or revocation |

Certificate lifetime defaults to 90 days. A node renews at 50% of lifetime by presenting its
current certificate and a new CSR to `/v1/enroll/renew`; renewal needs no operator action and no
token. This is deliberate: short-lived credentials with automatic renewal, rather than Salt's
permanent keys, so that a stolen node key has a bounded useful life.

Revocation is immediate and does not depend on the CRL propagating: the hub keeps an in-memory
denylist of revoked serials checked at handshake time by the TLS `VerifyPeerCertificate` callback,
and it pushes a `revoke` control message down any live subscribe stream for that node, which
causes the node to delete its key material and stop.

`halostat-hub keys` subcommands: `list`, `show`, `accept`, `reject`, `revoke`, `delete`, `rotate-ca`,
`fingerprint`, `token create|list|revoke`, `export-crl`.

### 7.5 CA rotation

The enrollment CA supports overlapping generations. `halostat-hub keys rotate-ca` creates a new CA
key, publishes a bundle containing both the old and the new CA to nodes, waits for renewal to
migrate the fleet, then retires the old CA. The hub's own serving certificate and the CA are
separate keys; the CA key may live in a PKCS#11 token or in an external KMS through the bridged
signer interface, so that it need not be on the hub's disk at all.

A node trusts a set of CAs, its `ca.crt`, and adopts a new set only when it continues a CA the node
already trusts; a set that shares none is refused, so a hub cannot hand a node a root it never
pinned. CAs a rotation drops are kept in `ca-retired.crt`, which old evidence receipts are checked
against and which never authenticates a connection, and `hub_fingerprint` is satisfied by a CA in
either file.

`keys rotate-ca` runs in phases (DIVERGENCE 5.788). `begin` makes the new CA and trusts it beside
the old one. The hub then asks each node connected to it to renew, with `renew` on the subscribe
stream, so that the node is sent both CAs. `switch` makes the new CA the issuer. It is refused
while a node with a live certificate has not been sent the new CA, because that node would refuse
the hub's next certificate. The hub then renews its own certificate and asks every node to renew
again, on the new CA's key algorithm. `finish` stops trusting the old CA. It is refused while a
node, the hub, or an operator certificate in the PKI directory still holds a live certificate from
the old CA. `abort` abandons a rotation before `switch`. Through a rotation `export-crl` signs one
list for each CA, each naming what that CA issued. A relay's CA is its own, and is rotated on the
relay.

### 7.6 The ML-DSA-87 CA

The hub holds a second enrollment CA, ML-DSA-87 (FIPS 204), beside the P-384 one, and a second
serving certificate, ML-DSA-87 end to end, issued by it (DIVERGENCE 5.804). `halostat-hub serve`
makes both at its first start with a build that has them, and says so in its log; they are
`ca-mldsa87.{key,crt}` and `hub-mldsa87.{key,crt}` in the PKI directory, and the serving
certificate is renewed by the rule the P-384 one is (section 7.4).

The CA is sent to every node in its CA bundle, after the P-384 CAs, and the node keeps it in
`ca.crt`. The hub asks each node to renew when the CA first appears, as it does for a rotation's
new CA (section 7.5). The P-384 CA is still the one that issues the certificate a node enrolls
with, that `keys rotate-ca` rotates, and that `hub_fingerprint` pins: a node enrolls on the P-384
chain and learns the ML-DSA CA under it.

The ML-DSA-87 CA also certifies clients (DIVERGENCE 5.804.3, reversing 5.804's decision that it
certify none). From its first renewal after it holds the CA, a node asks for an ML-DSA-87
certificate beside its P-384 one, and its P-384 request names the ML-DSA-87 key, because the
operator approves only a P-384 fingerprint. The node keeps it as `node-mldsa87.{key,crt}`
(5.804.5). `keys operator create` writes `operator-<name>-mldsa87.{key,crt}` beside each operator's
P-384 pair, with the same name, so it is the same principal (5.804.6). The hub verifies a client
certificate against either CA. A client presents its ML-DSA-87 certificate exactly when the chain
it verified in that handshake is ML-DSA-87 from leaf to root, and its P-384 one otherwise; ALPN
cannot decide it, since `h2` is negotiated on both chains.

The hub presents the ML-DSA chain to a client that offers `halite/1+ml-dsa-87` and lists ML-DSA-87
among its signature algorithms, or that can verify no P-384 chain at all, which is a client under
`GODEBUG=tlsauth=pq`; it presents the P-384 chain to every other (DIVERGENCE 5.804.7). A node offers the token
exactly when its `ca.crt` holds an ML-DSA-87 CA. The signature algorithms alone would not do: a
Go client lists ML-DSA-87 whatever roots it holds, so a node not yet sent the CA would be shown a
chain it cannot verify.

The API listener and a node's `metrics_listen` serve certificates the operator supplies (sections
22.3, 26.2), and serve an ML-DSA-87 pair beside the P-384 one when it is configured
(`tls_cert_mldsa87`, `metrics_tls_cert_mldsa87`), chosen by the same rule (DIVERGENCE 5.804.7).
The API's own connection to the hub presents its ML-DSA-87 operator pair on that chain, as an
operator's does, when the pair and `ca-mldsa87.crt` are in its `pki_dir` (DIVERGENCE 5.804.8).
A relay presents upstream the ML-DSA-87 certificate its renewal writes to `relay_pki_dir`, as a
node does, and stops presenting it as soon as it is gone (DIVERGENCE 5.804.9).

Not built: a rotation of the ML-DSA CA (it is made for ten years, as the P-384 CA is); an
ML-DSA-87 certificate at enrolment, which a node and a relay get only at renewal; and enrolment
pinned to the ML-DSA CA.

## 8. Targeting

Targeting is evaluated on the hub, against the last-known grains, pillar, and connection state of
each node. Salt evaluates most target types on the minion, which means every minion sees every
job. That is a confidentiality flaw: in Salt, a compromised minion learns the target expression and
arguments of jobs meant for other minions. Here, a node receives only jobs it matched.

### 8.1 Target types

| Type | Flag | Syntax | Notes |
|---|---|---|---|
| glob | default | `web*.prod` | Against node ID. Salt's glob, fnmatch: `[!seq]` negates, `^` does not (DIVERGENCE 5.501). |
| list | `-L` | `web1,web2` | Exact IDs. |
| regex | `-E` | `^web[0-9]+$` | RE2. See section 10.4. |
| grain | `-G` | `os_family:Debian` | Colon-delimited path, glob on the value. |
| grain regex | `-P` | `osrelease:^22\.` | RE2. |
| pillar | `-I` | `role:webserver` | Compiled pillar, hub side. |
| pillar regex | `-J` | `role:^web` | RE2. |
| subnet or IP | `-S` | `10.0.0.0/8`, `10.0.0.5` | Against `ipv4` and `ipv6` grains. |
| nodegroup | `-N` | `prod_web` | Named compound expression from configuration. |
| compound | `-C` | `G@os_family:Debian and not web5` | Section 8.2. |
| range | — | — | **Not supported.** Salt's SECO range needs an external service and library. Use nodegroups. |

Salt's `-R` range and `-A` (IP-based, deprecated in Salt) are absent. That is the entire list of
target types Salt has that this does not.

### 8.2 Compound expressions

The grammar is fully specified rather than left to a regex, because Salt's compound matcher has
had precedence bugs.

```
expr    := orExpr
orExpr  := andExpr ( "or" andExpr )*
andExpr := notExpr ( "and" notExpr )*
notExpr := "not" notExpr | primary
primary := "(" expr ")" | typed | glob
typed   := TYPE "@" VALUE
TYPE    := "G" | "P" | "I" | "J" | "L" | "S" | "E" | "N"
```

Precedence is `not`, then `and`, then `or`. Parentheses group. An unparseable expression is an
error that names the offending token and its column; it never degrades into a broader match. A
target that matches nothing is reported as matching nothing and is not an error, but the CLI exits
non-zero with `--require-match`.

Nodegroups may reference other nodegroups with `N@name`, to a depth of 10, and a cycle is a
configuration error detected at load rather than at use.

An expression is bounded in size, and over a bound it is refused at compile with an error that
says which bound, before any node is considered (DIVERGENCE 5.291, 5.559):

- nesting, to 100 levels of `(` and `not`;
- the whole expression, of any type, to 1 MiB;
- one glob, bare or the value of a `G@` or `I@` term, to 1 KiB, unless it has no `*`, `?` or `[`,
  in which case it is a literal and is not limited;
- the globs and regular expressions of one expression together, its nodegroups' included, to
  32 KiB. A grain or pillar term is read at every colon (5.537) and each reading counts.

The API refuses a `tgt` over 1 MiB with a 400 before the policy reads it.

### 8.3 Staleness

Hub-side targeting depends on cached grains, so staleness is a real hazard and is made visible
rather than hidden.

- Each node's grain cache carries a timestamp and the node's connection state.
- Targeting a node whose grains are older than `grain_stale_after` (default 1 hour) includes it but
  annotates the job result, and `halostat-hub run` prints a warning naming the stale nodes.
- `--fresh` forces a grain refresh on all connected candidates before evaluating the expression,
  at the cost of a round trip.
- A grain refresh happens on node start, on `notify`-driven change detection for the underlying
  source where available, and on a configurable interval, default 30 minutes with splay.

## 9. Remote execution

### 9.1 Job flow

1. The operator or the API submits a target expression, a function name, and arguments.
2. The hub authorizes the request against the RBAC policy in section 23.5. Deny by default.
3. The hub resolves the target to a node set and assigns a `jid`.
4. The hub writes the job to the job cache with state `dispatched` and the resolved node set, so
   that the expected respondent list is known and a missing return is detectable.
5. The hub writes the job message to each matched node's subscribe stream, through a bounded
   worker pool.
6. Each node validates the job (section 6.3), acknowledges, executes, and posts returns.
7. The hub records returns, fires events, and streams results to the caller.

### 9.2 Function dispatch

Function names keep Salt's `module.function` form. Arguments keep Salt's CLI conventions:
positional arguments, `key=value` keyword arguments, `key='["a","b"]'` for structured values, and
`--arg-json` for an unambiguous JSON argument vector when quoting becomes unreasonable.

Salt's YAML-parses-every-CLI-argument behaviour is not reproduced. It is the cause of a long tail
of surprises, such as a package version `1.0` becoming a float and `NO` becoming a boolean.
Arguments are strings unless a type is declared, and each module function declares its parameter
types in a machine-readable signature. `--legacy-arg-parse` restores the old coercion for a
transition period and logs each coercion it performs.

`halostat-hub run` output formats: `--out=nested` (default, Salt-compatible rendering),
`json`, `yaml`, `highstate`, `table`, `txt`, `quiet`, and `--out-diff` for state runs. The `json`
output schema is frozen and versioned, so downstream tooling can depend on it.

### 9.3 Batching and concurrency

| Control | Meaning |
|---|---|
| `--batch=N` or `--batch=25%` | Execute against at most N nodes at a time, waiting for returns before advancing |
| `--batch-wait=S` | Settle time between batches |
| `--batch-timeout=S` | How long each slice waits for its returns. The default is 5 minutes. A slice never waits past the expiry of the job |
| `--batch-safe-limit=N` | Abort the batch once N of the nodes it has delivered to have failed or have not answered when their slice's wait ends (DIVERGENCE 5.496) |
| `--subset=N` | Execute against a random N of the matched set |
| `--async` | Return the `jid` immediately |
| `--timeout=S` | Per-node return timeout |
| `--gather-timeout=S` | Overall gather window after the last return |
| `--progress` | Live progress, distinguishing dispatched, returned, failed, and unresponsive |

Batching is implemented on the hub, not in the CLI. In Salt, `--batch` is client-side, so closing
the terminal abandons the batch mid-flight. Here the batch is a hub-side job group with its own
record, so it survives client disconnection and is resumable with `halostat-hub jobs resume <jid>`.
The hub never delivers a slice to a job that has expired. It stops the batch and closes the job as
`aborted`. When the batch has delivered to every node but a return is still owed, the job shows state
`dispatched`, not `batching`.

### 9.4 Returns and the job cache

The return schema is deliberately Salt's, so existing dashboards and returners keep working:

```json
{
  "jid": "20260819T142211123456",
  "id": "web1.prod",
  "fun": "state.apply",
  "fun_args": ["webserver"],
  "success": true,
  "retcode": 0,
  "return": {},
  "out": "highstate",
  "start_time": "2026-08-19T14:22:11.123456Z",
  "duration_ms": 4182,
  "node_version": "1.0.0",
  "schema": "halite.ret/1"
}
```

The default job cache is a local append-only store under `/var/lib/halostat/jobs`, segmented by day,
with an index for lookup by `jid`, node, function, and time range. Retention is by age and by total
size, whichever binds first, and expiry is enforced by the hub rather than by an external cron job.
Salt's `local_cache` growth without bound is a common cause of a full disk on a master; this
design will not do that.

`halostat-hub jobs` subcommands: `list`, `show <jid>`, `lookup <jid>`, `missing <jid>`, `active`,
`resume <jid>`, `kill <jid>`, `prune`, `export`.

### 9.5 Offline nodes

Per-job policy, because there is no single correct answer:

| Policy | Behaviour |
|---|---|
| `skip` (default for ad-hoc) | Nodes not connected are reported as unresponsive and receive nothing |
| `queue` | The job is spooled for the node and delivered on its next connection, if `expires` has not passed |
| `require` | The job fails immediately if any matched node is not connected |

`queue` needs care and the design makes the hazard explicit: a node that returns after two weeks
should not apply a two-week-old job. The `expires` field bounds this, the default TTL for a queued
job is 1 hour, and a queued job that expires produces an event and an audit record rather than
silence. `--ttl` raises a queued job's lifetime up to `queue_max_ttl` (default one week) and no
further: a job asking for longer is refused when it is submitted, not shortened.

### 9.6 Concurrency on the node

A node executes jobs serially by default, which avoids two `apt` runs colliding. This is stricter
than Salt, whose agent runs every job at once and keeps only state runs apart.

- A named lock per module family (`pkg`, `service`, `file`) allows safe parallelism between
  families while serializing within one.
- `--parallel` marks a job as safe to run alongside others, and `parallel_jobs` makes that every
  job's default. A signed job's `--parallel` is ignored, because the signature does not cover it.
  An orchestration step or a reaction asks for it with `run_parallel` (sections 18.1 and 19.1).
- A state run always runs alone: it reaches every family at once. It waits for running jobs, and
  no job that arrives after it starts before it.
- The node's own schedule shares the queue with jobs from the hub.
- A long-running job does not block the subscribe stream; the stream reader and the executor are
  separate goroutines with a bounded queue between them.
- `halostat-node` refuses a job when its queue is full and says so, rather than growing memory. Salt's
  minion under a reactor storm does the latter.
- A quiesced node refuses every job and scheduled job whose function is not on its allowlist, matched
  exactly; Salt calls this blackout. The node's configuration sets `quiesce` and
  `quiesce_allowlist`, and so may its pillar, by those keys or by Salt's `minion_blackout` and
  `minion_blackout_whitelist`. <!-- lexicon:allow --> **A pillar may set quiesce and never lift one
  the configuration sets**: the node is quiesced if either says so, and when both do, only a function
  on every allowlist runs. Grains are not read. The agent reads its pillar again with every job, and
  before refusing a job for a pillar's quiesce, so a pillar lifts its own at the next job. A read
  that fails changes nothing: the last pillar's answer stands, and is kept on disk across restarts.

## 10. Renderers

An SLS file passes through a renderer pipeline named by a shebang-style first line, defaulting to
`#!jinja|yaml`. The pipeline is a template stage followed by a serializer stage, exactly as in Salt.

| Renderer | Support | Notes |
|---|---|---|
| `jinja` | Subset, section 10.2 | The default template stage |
| `yaml` | Subset, section 10.1 | The default serializer stage |
| `json` | Full | `encoding/json` |
| `mako` | Not supported | Rare in practice. Migration required. |
| `wempy`, `genshi`, `cheetah` | Not supported | Effectively unused. |
| `py` | Not supported | Requires Python. Migration path in section 28.4. |
| `pydsl`, `pyobjects` | Not supported | As above. |
| `yamlex` | Not supported | Salt-specific. `!aggregate` semantics are replaced by the state `aggregate` option. |
| `gpg` | Bridged, section 12.6 | Via the system `gpg` binary |
| `crypt` | New, section 12.5 | Native encrypted pillar |
| `text` | Full | Passthrough, no parsing |
| `stateconf` | Not supported | Rare; use `include` and `extend`. |
| `exec` | New, section 10.3 | Delegates rendering to a bridged process, which is the escape hatch for anything above |

### 10.1 The YAML subset

There is no YAML parser in the Go standard library, and importing one would breach section 4.2. A
parser is therefore specified and written. The subset is defined by what real Salt trees contain,
not by the YAML specification, and it is intentionally strict.

#### 10.1.1 Supported

- Block mappings and block sequences, at any nesting depth, with indentation-based structure.
- Flow mappings `{a: 1, b: 2}` and flow sequences `[1, 2, 3]`, including nested.
- Plain, single-quoted, and double-quoted scalars, with the full double-quoted escape set
  (`\n`, `\t`, `\\`, `\"`, and the numeric forms `\x41`, `\u0041`, `\U00000041`, plus `\0`,
  `\a`, `\b`, `\f`, `\r`, `\v`,
  `\e`, `\N`, `\_`, `\L`, `\P`, and escaped line folds).
- Block scalars `|` and `>`, with chomping indicators `-` and `+` and explicit indentation
  indicators. Correct folding semantics for `>`, including the "more-indented lines are not
  folded" rule, which naive implementations get wrong and which matters for `file.managed`
  `contents`.
- Anchors `&name`, aliases `*name`, and merge keys `<<:` with both a single alias and a sequence of
  aliases, with correct override precedence. Heavily used in pillar.
- Comments, including trailing comments after a value, with the rule that `#` starts a comment only
  at the start of a line or after whitespace.
- Multiple documents separated by `---`, with `...` terminators. An SLS file with more than one
  document is an error; multiple documents are permitted only where a caller asks for a stream.
- Explicit key indicator `? ` for simple keys.
- The tags `!!str`, `!!int`, `!!float`, `!!bool`, `!!null`, `!!seq`, `!!map`, `!!binary`, and
  `!!timestamp`.
- Byte order mark at the start of a stream, consumed and ignored.

#### 10.1.2 Rejected, with a diagnostic

- Any tag not in the list above, including all `!!python/...` tags. This is not an oversight but a
  security property: `yaml.load` with object construction is how a YAML file becomes code
  execution, and this parser has no code path that can construct anything but the nine types above.
- Complex mapping keys, that is a mapping or sequence used as a key.
- Duplicate keys in one mapping. An error naming both line numbers. PyYAML's silent last-wins is a
  frequent, invisible cause of a state that does nothing.
- Tab characters used for indentation.
- Non-UTF-8 input.
- Recursive anchors, alias depth beyond 100, and alias expansion whose total node count exceeds a
  configured budget. This closes the billion-laughs class of attack.
- YAML 1.1 sexagesimals such as `1:30` parsing as 90. Treated as a string, matching YAML 1.2 and
  matching operator intent.

#### 10.1.3 The scalar resolution rules, stated exactly

This is where a naive reimplementation breaks an existing tree, so the rules are fixed here.

| Input | Resolves to | Rationale |
|---|---|---|
| `true`, `True`, `TRUE`, `false`, `False`, `FALSE` | bool | YAML 1.1 and 1.2 agree |
| `yes`, `Yes`, `YES`, `no`, `No`, `NO`, `on`, `On`, `ON`, `off`, `Off`, `OFF`, `y`, `Y`, `n`, `N` | **bool** | YAML 1.1 only. PyYAML does this, so Salt does this, so existing trees depend on it. A lint warning is emitted every time, naming file and line, and `yaml_bool_11: false` switches the file or the tree to YAML 1.2 semantics after the tree has been audited. |
| `null`, `Null`, `NULL`, `~`, empty | null | |
| `0o17`, `017` | int, octal | Both forms, matching PyYAML |
| `0x1F` | int, hex | |
| `1_000` | int, 1000 | YAML 1.1 underscores |
| `.inf`, `-.Inf`, `.NAN` | float | Rejected on the wire per section 6.4; permitted in a local value |
| `2026-08-19`, `2026-08-19T14:22:11Z` | **string** | Salt does not want a timestamp type here, and a date silently becoming a struct breaks `file.managed` content |
| Anything else | string | |

Mapping order is preserved. This is not optional: Salt's state ordering follows declaration order in
the file, so the parser produces an ordered mapping type, and the state compiler consumes that
order. A Go `map` is never used to hold a parsed mapping.

#### 10.1.4 Diagnostics and source mapping

Every parsed node retains file, line, and column. The template stage emits a source map from
rendered output lines back to template source lines, and the YAML stage resolves errors through
that map. The result is that a YAML error in a heavily templated SLS file reports the position in
the `.sls` file the operator wrote, and shows both the source line and the rendered line.

Salt reports the rendered position or nothing at all, and diagnosing a templated highstate failure
is consequently a well-known misery. Fixing it is a stated goal of this design, not a nicety.

`halostat-node lint <path>` and `halostat-hub lint <tree>` render and parse without executing, and
report unsupported constructs, YAML 1.1 boolean coercions, duplicate keys, and unresolvable
`salt://` references.

### 10.2 The Jinja-compatible template engine

Existing SLS trees are full of Jinja. Requiring a rewrite to Go `text/template` would defeat the
primary goal, so a Jinja2-compatible engine is specified and written. It is a subset, and the
subset is large enough that a well-formed Salt tree renders unchanged.

#### 10.2.1 Syntax

- `{{ expression }}`, `{% statement %}`, `{# comment #}`.
- Whitespace control with `-` on either side of any delimiter, and the `trim_blocks`,
  `lstrip_blocks`, and `keep_trailing_newline` environment options with Salt's defaults.
- Configurable delimiters, since some SLS files that template a file containing `{{` need them.

#### 10.2.2 Statements

| Statement | Support |
|---|---|
| `if` / `elif` / `else` / `endif` | Full |
| `for` / `else` / `endfor`, with tuple unpacking and `recursive` | Full, including `loop.index`, `loop.index0`, `loop.revindex`, `loop.revindex0`, `loop.first`, `loop.last`, `loop.length`, `loop.cycle()`, `loop.depth`, `loop.previtem`, `loop.nextitem`, `loop.changed()` |
| `set`, including block `set` and namespace objects | Full |
| `macro` / `endmacro`, `call` / `endcall`, `caller()` | Full, including `varargs`, `kwargs`, `catch_kwargs`, `catch_varargs` |
| `include`, with `ignore missing` and `with`/`without context` | Full |
| `import` and `from ... import ... as ...` | Full |
| `extends`, `block`, `super()` | Full, single inheritance |
| `raw` / `endraw` | Full |
| `filter` / `endfilter` | Full |
| `do` | Full |
| `with` / `endwith` | Full |
| `autoescape` | Parsed; a no-op, because SLS output is not HTML. Escaping is available through explicit filters. |
| `trans`, `pluralize` | Not supported. i18n has no role here. |
| `{% load %}`, arbitrary extensions | Not supported |

#### 10.2.3 Expressions

Literals for string, integer, float, boolean, none, list, tuple, and dict. Attribute access `a.b`,
item access `a['b']` and `a[0]`, slicing `a[1:3:2]`, negative indices, function calls with
positional and keyword arguments, `*args` and `**kwargs` unpacking at a call site.

Operators: `+`, `-`, `*`, `/`, `//`, `%`, `**`, unary `-`, `~` for string concatenation, `==`, `!=`,
`<`, `<=`, `>`, `>=`, `and`, `or`, `not`, `in`, `not in`, `is`, `is not`, the conditional expression
`a if c else b`, and the pipe `|` for filters.

Python semantics are followed where they are unsurprising and documented where they are not.
Specifically: `/` is true division and `//` is floor division; `+` concatenates strings and lists
but raises on mixed types; truthiness matches Python for empty string, empty collection, zero, and
none; string multiplication by an integer repeats. Integer division by zero is an error naming the
template position, not a panic and not a silent empty string.

#### 10.2.4 Filters

Standard Jinja filters: `abs`, `attr`, `batch`, `capitalize`, `center`, `default` (and `d`, with the
`boolean` argument), `dictsort`, `escape`, `filesizeformat`, `first`, `float`, `forceescape`,
`format`, `groupby`, `indent`, `int`, `join`, `last`, `length`, `list`, `lower`, `map`, `max`, `min`,
`pprint`, `random`, `reject`, `rejectattr`, `replace`, `reverse`, `round`, `safe`, `select`,
`selectattr`, `slice`, `sort`, `string`, `striptags`, `sum`, `title`, `tojson`, `trim`, `truncate`,
`unique`, `upper`, `urlencode`, `wordcount`, `wordwrap`, `xmlattr`.

Salt-added filters that trees actually use, all implemented: `yaml_encode`, `yaml_dquote`,
`yaml_squote`, `json_encode_dict`, `json_decode_dict`, `json_decode_list`, `to_bool`, `quote`,
`regex_escape`, `regex_search`, `regex_match`, `regex_replace`, `uuid`, `unique`, `union`,
`intersect`, `difference`, `symmetric_difference`, `is_list`, `is_iter`, `md5`, `sha1`, `sha256`,
`sha512`, `hmac`, `base64_encode`, `base64_decode`, `hex_encode`, `random_hash`, `rand_str`,
`strftime`, `date_format`, `to_num`, `avg`, `stdev`, `zip`, `zip_longest`, `flatten`,
`combinations`, `permutations`, `human_to_bytes`, `sizeof_fmt`, `gen_mac`, `mac_str_to_bytes`,
`ipv4`, `ipv6`, `ipaddr`, `ip_host`, `network_hosts`, `network_size`, `cidr_merge`, `cidr_subnets`,
`is_ip`, `is_ipv4`, `is_ipv6`, `dns_check`, `path_join`, `which`, `dict_to_sls_yaml_params`,
`method_call`, `tojson`, `set_dict_key_value`, `update_dict_key_value`, `append_dict_key_value`,
`extend_dict_key_value`, `traverse`.

Not implemented, with the reason: `gpg_decrypt` as a filter (use the renderer), `http_query` as a
filter (use `salt['http.query']`, so the network call is visible as a module call rather than
hidden in a template), and anything that imports a Python module.

`random`, `shuffle`, `random_hash`, `rand_str` and `gen_mac` draw from a source that repeats for a
given node and template, so that a `test=True` run and the subsequent real run agree. Salt's
nondeterminism here produces phantom diffs. The source is AES-256-CTR keyed by HMAC-SHA-256 under a
32-byte key the node or hub keeps in `template-random.key` in its own directory under `pki_dir` (`node/` or `hub/`), over the node ID and the
template's path: anyone without the key cannot compute what a template draws, so a value made with
`random_hash` is a secret rather than a function of names anybody can know. The job ID is not in it,
because a `--test` run and the real run are two jobs (DIVERGENCE 1.6). A process with no key draws
from `crypto/rand`, as `random_seed: nondeterministic` does, which restores Salt's behaviour
(DIVERGENCE 5.799).

#### 10.2.5 Tests

`callable`, `defined`, `divisibleby`, `eq`, `escaped`, `even`, `ge`, `gt`, `in`, `iterable`, `le`,
`lower`, `lt`, `mapping`, `ne`, `none`, `number`, `odd`, `sameas`, `sequence`, `string`, `undefined`,
`upper`, plus Salt's `list`, `dict`, `match`, `equalto`.

#### 10.2.6 Undefined behaviour

The undefined type matters more than it appears. Salt builds its Jinja environment with
`jinja2.StrictUndefined` unless `allow_undefined: True` is set, in which case it uses Jinja's
default `Undefined`, and `{{ pillar_value_that_does_not_exist }}` renders as an empty string and
produces a state that silently does the wrong thing. (`salt/utils/templates.py`, read at
v3006.0, v3007.0 and v3008.0; not run.)

The default here is **strict**: referencing an undefined name is an error that names the file, the
line, and the identifier. `undefined: permissive` gives Salt's `allow_undefined: True` behaviour
per file or per tree, and every permissive resolution is logged at warning level with its position. Migration guidance is
to run permissive with warnings, fix them, then switch to strict.

`{{ x | default('y') }}`, `{% if x is defined %}`, and `pillar.get('a:b', 'fallback')` are the
supported ways to express an optional value, and they work identically in both modes.

#### 10.2.7 Template context

| Name | Contents |
|---|---|
| `salt` | The execution module dispatcher. `salt['cmd.run']('id')` and `salt.cmd.run('id')` both work. On the hub during pillar and orchestration rendering, the dispatcher is restricted to hub-safe modules; see section 25.5. |
| `grains` | The node's grains |
| `pillar` | The node's compiled pillar. Not available while compiling pillar, to prevent a self-reference cycle; `salt['pillar.get']` inside pillar rendering resolves against the partially built tree in declaration order, and a cycle is an error. |
| `opts` | The effective configuration, with secrets redacted |
| `env`, `saltenv` | The environment name. Both names work. |
| `pillarenv` | The pillar environment |
| `sls` | The dotted SLS name |
| `slspath`, `tplpath`, `tpldir`, `tplfile`, `slsdotpath`, `slscolonpath` | Path helpers, Salt-compatible |
| `id` | The node ID |
| `halostatversion`, `saltversion` | Version. `saltversion` reports the compatibility level this build targets, so that `{% if saltversion >= ... %}` guards in existing trees evaluate sensibly. |
| `dunder` | `__env__`, `__sls__`, `__opts__`, `__grains__`, `__pillar__` are bound for compatibility |

#### 10.2.8 Rendering limits

Templates are attacker-adjacent input, especially in gitfs-backed trees, so rendering is bounded:
maximum output size 64 MiB, maximum loop iterations per render 10,000,000, maximum recursion depth
100, maximum include and import depth 25, and a wall-clock deadline of 60 seconds by default. Every
limit produces a named error with a template position.

Parsing is bounded too, because a Go stack overflow ends the process rather than the render.
Statements nest at most as deep as the recursion depth (100), and one expression at most 1,000
levels, counting both brackets and the height of a chain such as `1 + 1 + ... + 1`. A single string
a builtin builds (`indent`, `center`, `zfill`, `*`) may be no larger than the output limit, and a
single list (`range`, `*`, `batch`, `slice`, `permutations`, `combinations`) may hold no more items
than the iteration limit, both checked before the value is built; so is the result of `replace`,
`join`, `format`, `~` and `+`. The lists `range`, `*`, `permutations` and `combinations` build are
also counted across the render, and together may hold no more items than the iteration limit;
`batch` and `slice` regroup a list that already exists and are not counted. The strings a render
builds are counted across it too, and together may be no larger than the output limit; a string an
operation was given or found, and what is written, are not counted again.

A value is measured before anything walks it: printing, comparing, encoding, sorting, using it as
a mapping key, or passing it to `salt[...]`. It may nest at most 10,000 deep, which is also the JSON
decoder's limit, and its rendering may be no larger than the output limit, which bounds a value
that holds one item many times. A value that contains itself is refused as too deep.

Rendering happens in the unprivileged sandbox subprocess described in section 25.4.

### 10.3 The `exec` renderer

`#!exec:my-renderer` passes the raw file and the full context to a bridged process (section 24) and
takes back the rendered result. This is the escape hatch for Mako, for `py`, and for anything a
site cannot migrate. The third-party or site-local code runs in a separate process with a defined
interface and no access to the agent's memory, which is a strictly better position than Salt's
in-process import.

### 10.4 Regular expressions: an honest limitation

Go's `regexp` package implements RE2. RE2 guarantees linear-time matching and therefore has no
backreferences, no lookahead, no lookbehind, no atomic groups, and no recursion. Python's `re`,
which Salt uses, has all of them.

| Consumer | Engine | Consequence |
|---|---|---|
| Targeting (`-E`, `-P`, `-J`) | RE2 only, permanently | A ReDoS-safe targeting engine is a security property worth keeping. Target expressions in practice do not use these constructs. |
| `file.replace`, `file.line`, `file.blockreplace`, `file.search` | RE2 by default | A pattern using an unsupported construct is a hard error at compile time naming the construct, not a silent non-match. |
| `file.*` with `regex_engine: backtrack` | An in-house backtracking engine covering backreferences and lookaround, with a step budget | Phase 6, section 32. Until it exists, migration is required. |

`halostat-hub lint` and `halostat-node lint` scan an existing tree for regex literals containing `(?=`,
`(?!`, `(?<=`, `(?<!`, `\1`, `(?>`, and named-group backreferences, and report each with its
location. This is the single most likely source of migration work in a mature Salt tree, and it is
made measurable before the migration starts rather than discovered during it.

## 11. The state system

State is the priority feature. The compiler reproduces Salt's semantics including the parts that
are surprising, because a tree that has been in production for years depends on the surprising
parts.

### 11.1 Declaration form

```yaml
include:
  - webserver.common

nginx_installed:
  pkg.installed:
    - name: nginx
    - version: 1.24.*

/etc/nginx/nginx.conf:
  file.managed:
    - source: salt://webserver/files/nginx.conf.jinja
    - template: jinja
    - user: root
    - group: root
    - mode: '0644'
    - require:
      - pkg: nginx_installed
    - context:
        worker_processes: {{ grains['num_cpus'] }}

nginx_running:
  service.running:
    - name: nginx
    - enable: True
    - watch:
      - file: /etc/nginx/nginx.conf
```

Every element above is supported: the ID declaration, the `module.function` state declaration, the
list-of-single-key-mappings argument form, the shorthand dictionary argument form, `name`
defaulting to the ID, `names` for expansion, and requisites by `module: id` or by `id` alone.

### 11.2 Compilation pipeline

1. **Top file resolution.** Read `top.sls` from every configured environment, render it, match the
   node against each target expression using the section 8 matchers, and produce the ordered list
   of SLS names per environment. `top_file_merging_strategy` supports `merge`, `same`, and
   `merge_all`, with `merge` as the default.
2. **Render.** Each SLS file goes through its renderer pipeline.
3. **Include expansion.** Depth-first, with cycle detection that reports the cycle path.
4. **High state assembly.** Merge all rendered SLS into one high data structure. A duplicate state
   ID across two SLS files is an error naming both files, matching Salt.
5. **`extend` application.** Applied after all includes, over the assembled high state. An `extend`
   naming an ID that does not exist is an error.
6. **`exclude` application.** Removes SLS files or state IDs.
7. **Name expansion.** `names` becomes one low state per name, with `name` set and the ID suffixed.
8. **Low state compilation.** Flatten to an ordered list of low chunks, each with `__id__`,
   `state`, `fun`, `name`, `__sls__`, `__env__`, and its arguments.
9. **Requisite resolution and ordering.** Section 11.4.
10. **Validation.** Every state module and function exists, every required argument is present,
    every argument type is correct, every requisite target resolves. All errors are collected and
    reported together, not one per run. Salt reports the first and stops, which makes fixing a
    large tree an iterative grind.

`halostat-node state.show_highstate`, `state.show_lowstate`, `state.show_sls`, `state.show_top`, and
`state.show_states` expose each stage, as in Salt. `state.show_lowstate --graph=dot` additionally
emits the resolved dependency graph, which Salt cannot do and which is the fastest way to
understand an unfamiliar tree.

### 11.3 Requisites

All of Salt's requisites, in both directions.

| Requisite | Semantics |
|---|---|
| `require` | The target must have run and succeeded |
| `require_any` | At least one target succeeded |
| `watch` | `require`, plus if the target reported changes, invoke this state's `mod_watch` |
| `watch_any` | As above, any target |
| `onchanges` | Run only if a target reported changes; otherwise skip with `result: True` |
| `onchanges_any` | As above, any target |
| `onfail` | Run only if a target failed |
| `onfail_any`, `onfail_all` | Any or all targets failed |
| `prereq` | Run only if the target *would* make changes. Section 11.5. |
| `use` | Inherit arguments from the target |
| `use_in` | Inverse of `use` |
| `listen` | Like `watch`, but the reaction runs at the end of the run rather than in place |
| `require_in`, `watch_in`, `onchanges_in`, `onfail_in`, `prereq_in`, `listen_in` | Inverse forms, resolved into the forward form during compilation |

Requisite targets may be written as `- pkg: nginx_installed`, as `- nginx_installed` (matching by ID
across all modules, and depending on every state that carries the ID, as Salt does), as `- sls:
some.sls` to depend on every state in an SLS, or as `- id: nginx_installed`. A target that is not an
exact ID or name may be a Salt glob (`*`, `?`, `[seq]`): `- pkg: 'nginx*'` depends on every `pkg`
state whose ID or name matches, `- 'nginx*'` on every state whose ID matches, and `- sls: 'web.*'`
on every state of every SLS it matches. A glob that matches nothing is a compilation error, as an
unknown name is (Salt 3008.3 ignores an `sls:` glob that matches nothing; DIVERGENCE 5.475).

An `_in` form may name `- sls: some.sls`, which adds the forward requisite to every state of that
SLS. An `_in` form naming a glob of any kind, or an SLS not in the run, is a compilation error. Salt
accepts the bare glob, the `sls:` glob and the missing SLS, and attaches nothing (DIVERGENCE 5.476).

`__id__` and `__sls__` scoping rules match Salt: an ID is global across the whole compiled state,
not scoped to its SLS. This is a design flaw in Salt and it is reproduced, because trees depend on
it. A lint rule flags cross-SLS ID references so that a site can migrate toward `sls:` requisites
if it chooses.

### 11.4 Ordering

Ordering is a stable topological sort over the requisite graph, with declaration order as the
tiebreak. Two consequences are specified explicitly:

- A state with no requisites runs in declaration order relative to other unconstrained states.
  Existing trees rely on this far more than they should.
- `order: <int>` and `order: last` set an explicit position and are honoured before the tiebreak.

A requisite cycle is a compilation error that prints the cycle as a path, for example
`a -> require -> b -> watch -> c -> require -> a`. Salt prints an unhelpful recursion message here.
A state that is its own requisite, by ID, by a glob or `sls:` that matches it, or through
`require_in`, is a cycle of one hop (`a -> require -> a`) and is refused the same way, as Salt
refuses it; `listen` constrains no order and is exempt.

`failhard: True` at the state level or globally aborts the run on the first failure. Without it, a
failure marks dependents as skipped with a comment naming the failed dependency, and the run
continues. Return code semantics: 0 all succeeded, 1 one or more failed, 2 succeeded with no
changes required and `--retcode-passthrough` semantics as configured, 3 compilation error.

### 11.5 `prereq`

`prereq` is the hardest requisite and it is specified in full because a partial implementation is
worse than none.

`B` declares `prereq: A`. The semantics are: run `B` only if `A` would report changes, and run `B`
*before* `A`.

Implementation is a two-phase run. During the first phase the compiler executes `A` in test mode
only, discarding its result except for the changes prediction. If changes are predicted, `B` is
scheduled immediately before `A` in the final order; otherwise `B` is skipped with
`result: True` and a comment. A state module that cannot honestly predict changes in test mode
declares `test_mode: unreliable` in its signature, and using it as a `prereq` target is a
compilation warning naming the risk.

### 11.6 Test mode

`test=True` is a first-class contract, not a suggestion. Every state module function must, in test
mode, make no change, return `result: None` when it would change something, populate `changes` with
the predicted change, and populate `comment` with a human sentence. Conformance is enforced by a
shared test harness that every state module must pass, which Salt does not have and which is why
`test=True` in Salt is unreliable for a nontrivial fraction of modules.

`--diff` renders a unified diff for file content changes in test mode.

### 11.7 State options

Per-state options, all Salt-compatible: `name`, `names`, `unless`, `onlyif`, `creates`,
`check_cmd`, `retry` (with `attempts`, `interval`, `until`, `splay`), `parallel`, `order`,
`failhard`, `reload_modules`, `reload_grains`, `reload_pillar`, `runas`, `runas_password`, `umask`,
`timeout`, `fire_event`, `prereq`, `listen`, and `aggregate`.

`unless` and `onlyif` accept a string command, a list of commands, or a structured form
`{fun: <module.function>, args: [...]}` that avoids a shell entirely. The structured form is
preferred and the string form is retained for compatibility.

### 11.8 Return schema

The per-state return keeps Salt's shape exactly, because every dashboard, returner, and report in
the estate parses it:

```json
{
  "pkg_|-nginx_installed_|-nginx_|-installed": {
    "__id__": "nginx_installed",
    "__sls__": "webserver.nginx",
    "__run_num__": 0,
    "name": "nginx",
    "result": true,
    "changes": {"nginx": {"old": "", "new": "1.24.0-2ubuntu1"}},
    "comment": "The following packages were installed: nginx",
    "duration": 8241.3,
    "start_time": "14:22:11.123456",
    "warnings": []
  }
}
```

The `state_|-id_|-name_|-function` key format is preserved. It is ugly and it is load-bearing.

### 11.9 Where the hub compiles versus the node

The node compiles and executes its own state, using pillar compiled by the hub and files served by
the hub. This matches Salt and keeps the hub from becoming a bottleneck.

`halostat-hub state.compile <target> <sls>` performs a compile-only run on the hub against a node's
cached grains and pillar, for use in CI. This gives a tree a syntax and dependency gate without
touching a node, which Salt has no clean way to do.

## 12. Pillar

Pillar is the second priority feature. It is the secret-bearing path, so its security properties get
as much attention as its compatibility.

### 12.1 Compilation location

Pillar is compiled **on the hub only**. A node cannot compile pillar for itself and cannot compile
pillar for another node. `halostat-node call pillar.items --local` compiles from a local pillar root
for development, and refuses to run against the hub's roots.

The node sends its grains with the pillar request. The hub therefore trusts node-supplied grains for
pillar targeting, which is a real trust boundary and is addressed in section 12.4 rather than
ignored.

### 12.2 Sources and top file

```
pillar_roots:
  base:
    - /srv/pillar
  prod:
    - /srv/pillar-prod
    - /srv/pillar-common
```

`top.sls` in each pillar root maps target expressions to pillar SLS files, using the same matchers
as section 8. Rendering uses the same pipeline as state, defaulting to `#!jinja|yaml`. `include` is
supported within pillar SLS.

Multiple roots for one environment are searched in order, and the first file found wins, matching
Salt's file server behaviour.

With `pillarenv` unset, a node's pillar is every environment's: each environment's top file is read,
the entries are merged (a later file's entry for the same environment heading and target replaces an
earlier one), and each SLS is rendered from the environment whose heading lists it. Environments are
read `base` first and the rest sorted. With `pillarenv` set, only that environment's top file is read
and only the entries under its own heading count. A heading naming an environment `pillar_roots`
does not serve is an error. Both are Salt's behaviour.

### 12.3 Merge strategies

`pillar_source_merging_strategy`, with Salt's four strategies and Salt's semantics:

| Strategy | Behaviour |
|---|---|
| `smart` (default) | `recurse` for mappings, replace for everything else |
| `recurse` | Deep merge mappings; later sources replace scalars and lists |
| `aggregate` | Deep merge mappings and concatenate lists. **Not Salt's:** Salt's is yamlex aggregation, which merges the top level and, below it, only values tagged `!aggregate` (DIVERGENCE 5.468) |
| `overwrite` | Later source replaces the key entirely |

`pillar_merge_lists` controls whether `recurse` concatenates lists, defaulting to `false` as in
Salt. There are no per-key merge directives: `__overwrite__`, `__replace__` and `__aggregate__`
are ordinary keys, kept in the merged data, because Salt has no such directives and keeps them too
(DIVERGENCE 5.468).

`pillar.get('a:b:c', default, merge=True, delimiter=':')` behaves as in Salt, including the
alternate delimiter argument, which matters for keys that contain a colon.

### 12.4 Grain trust in pillar targeting

A node controls its own grains. Therefore a node can, in Salt and here, claim
`role: database` and receive the database pillar. Salt's answer to this is a documentation note.
This specification treats it as a design requirement.

| Control | Behaviour |
|---|---|
| `pillar_trusted_grains` | An allowlist of grain names usable in pillar top targeting. Default: `id`, `os`, `os_family`, `osrelease`, `kernel`, `cpuarch`, `virtual`, `fips_mode`. Custom grains are excluded by default. |
| Hub-authoritative attributes | The hub maintains per-node attributes set by an operator or by the enrollment attestation, exposed to pillar targeting under `node:` rather than `grain:`. `node:role:database` cannot be forged by the node. |
| `-I` and `-J` targeting in pillar top | Rejected. Pillar cannot target on pillar. |
| `-S` (ipcidr) targeting in pillar top | Rejected. It reads the `ipv4` and `ipv6` grains, which the node reports, and which are not trusted; adding them to the allowlist would not make them so. |
| Audit | Every pillar compilation records which top entries matched and on what basis, so that an unexpected secret delivery is reconstructable. |

Migration is explicit: a tree that targets pillar on a custom grain keeps working if that grain is
added to `pillar_trusted_grains`, and the act of adding it is a recorded decision.

### 12.5 The `crypt` renderer

A native encrypted-pillar mechanism using only the standard library, so that an estate does not need
GPG on the hub.

- A recipient is an ECDH P-256 or RSA-3072 public key held by the hub, in
  `/etc/halostat/pki/pillar/`.
- A value is encrypted to one or more recipients. The envelope is: ephemeral ECDH key agreement or
  RSA-OAEP key transport, HKDF-SHA-256 to derive a content key, AES-256-GCM with the recipient list
  and the pillar key path bound as additional authenticated data.
- Binding the pillar key path into the AAD means a ciphertext cannot be moved from
  `test:db_password` to `prod:db_password` and still decrypt. GPG-based Salt pillar has no such
  protection.
- The ciphertext is armoured base64 in the YAML, delimited so that `halostat-hub lint` can find every
  encrypted value in a tree.
- `halostat-hub pillar encrypt`, `decrypt`, `rekey`, and `recipients` manage it. `rekey` re-encrypts a
  whole tree to a new recipient set, which is what makes key rotation actually happen.

Decryption occurs on the hub, in the pillar compiler, after rendering. Plaintext secrets exist in
hub memory for the duration of one compilation, are never written to the pillar cache in plaintext,
and are redacted from every log, event, and error message by a value-based redactor seeded with the
decrypted values.

### 12.6 GPG pillar compatibility

Existing GPG-encrypted pillar is supported by shelling out to the system `gpg` binary, which is
what Salt's `gpg` renderer does. No OpenPGP library is linked. The binary path, the home directory,
and the timeout are configured; the invocation passes ciphertext on stdin and never on the command
line. If `gpg` is absent, the renderer fails loudly at load time rather than at first use.
Only a message written in the file's own source is decrypted: one a template stage put into the
rendered value, such as a node's grain, fails the render, so that the hub is not a decryption
oracle for its nodes. Salt decrypts any message it finds; this is a deliberate departure.

`halostat-hub pillar migrate-gpg` converts a GPG pillar tree to the `crypt` renderer in place, one
value at a time, with a dry-run mode.

### 12.7 External pillar

Salt's `ext_pillar` is a list of Python callables. Here it is a list of bridged processes plus a
small set of compiled-in sources.

| Source | Support |
|---|---|
| `cmd_json`, `cmd_yaml` | Full. Compiled in; runs a command and parses its output. |
| `git` | Full, via the system `git` binary. Section 13.3. |
| `s3` | Full, via in-house SigV4. Section 13.4. |
| `file_tree` | Full. Compiled in. |
| `http_json`, `http_yaml` | Full. Compiled in, with mandatory TLS verification, a timeout, and a size limit. |
| `stack` (PillarStack) | Subset. The YAML-and-Jinja layering model is reimplemented, since it is widely used and needs no third-party code. |
| `consul`, `etcd`, `vault`, `redis`, `mysql`, `postgres`, `mongo`, `nodegroups`, `netbox`, `ldap` | Bridged. Section 24. A reference bridge for Vault ships in-tree because it is the common secret store; the others are documented interfaces. |
| `reclass`, `pepa`, `varstack` | Bridged, or migrate to `stack`. |

An external pillar failure is, by default, a **hard error** that fails the compilation, rather than
Salt's default of logging and continuing with a partial pillar. A partial pillar is worse than no
pillar: it silently applies a state with a missing value. `ext_pillar_fail: ignore` is available per
source for cases where a source is genuinely optional.

### 12.8 Caching and refresh

The compiled pillar is cached on the hub per node, keyed by a digest over the node's trusted grains,
the hub-authoritative attributes, the pillar environment, and the content hash of every source file
that contributed. Any change to any of those invalidates the entry. Salt's pillar cache, which is
keyed loosely and is a known source of stale-secret incidents, is not reproduced.

A node with a hub asks for its pillar on every run, and keeps the last one it received on disk so
that it can go on converging when no hub answers (section 20.1). The copy is sealed with AES-256-GCM
under a key derived from the node's private key with HKDF-SHA-384, is bound to the node and the
pillar environment, and survives a service stop, because a restart during an outage is when it is
needed. It is used only when no hub answered: a hub that refuses, a hub whose certificate does not
verify, and a hub that fails to compile are answers, and the run fails. A refusal of the node
(401 or 403) and a revocation remove the copy, and `pillar_cache_disk: false` both removes it and
stops it being kept. Salt writes pillar to `/var/cache/salt/minion/pillar.cache` in plaintext when
caching is enabled, which puts every secret that node receives on its disk.

`saltutil.refresh_pillar` is `pillar.refresh`, with the old name aliased.

## 13. The file server

### 13.1 URIs and environments

`halostat://path/to/file` is the canonical form. `salt://path/to/file` is accepted permanently, not as
a deprecation, because it appears in tens of thousands of lines of existing SLS and there is no
value in churning it. `halostat://file?env=prod` and `salt://file?saltenv=prod` both select an
environment.

`file_roots` mirrors `pillar_roots` in structure and search order.

### 13.2 Backends

| Backend | Support |
|---|---|
| `roots` | Full. Local directories. The default and the only one enabled by default. |
| `git` | Full, via the system `git` binary. Section 13.3. |
| `s3` | Full, via in-house SigV4. Section 13.4. |
| `minionfs` / `nodefs` | Subset. Files pushed by nodes with `cp.push`, served back. Disabled by default; it is a node-to-node data path and needs a deliberate decision. |
| `azurefs`, `svnfs`, `hgfs`, `webdav` | Bridged or unsupported. `hgfs` and `svnfs` are unsupported outright. |

### 13.3 Git backend

Implemented by invoking the system `git` binary. This replaces `pygit2` and `libgit2`, which
together are a large C dependency with its own CVE history, and it inherits the operating system's
`git` patching cadence.

- Bare mirrors under `/var/cache/halostat/gitfs/<remote-digest>`, updated by `git fetch`.
- Branch and tag to environment mapping, with `gitfs_base` naming the branch that becomes `base`,
  and `gitfs_ref_types`, `gitfs_saltenv_allowlist`, and `gitfs_saltenv_denylist` controlling
  exposure. The Salt names `gitfs_saltenv_whitelist` and `..._blacklist` are read by the
  compatibility shim.
- `gitfs_root` for a subdirectory, and per-remote configuration overrides.
- Authentication through SSH keys, an HTTPS credential helper, or a token in the environment, never
  in a command line where it would appear in the process table.
- **Commit signature verification.** `gitfs_verify_signatures: true` requires that the tip commit or
  tag of a served ref carries a valid signature from a key in a configured keyring, checked with
  `git verify-commit` or `git verify-tag`. A ref that fails verification is not served, and the
  failure is an event. Salt cannot do this, and it is the single control that turns the file server
  from a code-delivery path into a signed code-delivery path.
- **A remote that serves nothing keeps its last good tree, while that tree still verifies.** A
  remote that cannot be reached, or whose every ref is refused, goes on serving what it served
  before rather than emptying the file server. With `gitfs_verify_signatures: true` the kept tree
  is verified again, against the keyring as it is at that update, every time it would be carried
  forward. A tree whose signer has been removed from the keyring (or whose signature gpg no longer
  accepts for any other reason) is dropped: the remote then serves nothing, the hub logs the remote,
  ref and commit by name, and `fileserver.update` reports it under `withdrawn`. This is what a hub
  restarted with the same keyring does, since it has no tree to keep, and a key is most often
  withdrawn because it was compromised, when the kept tree is the one most likely to be an
  attacker's. The keyring is not watched: a withdrawal takes effect at the next update, periodic at
  `gitfs_update_interval` or on demand, and with the interval at `0` only on demand.
- Fetch is periodic with jitter, plus on demand through `halostat-hub files update`, plus on a
  webhook to `halostat-api` at `/v1/hook/gitfs` with an HMAC-authenticated body.

### 13.4 S3 backend and SigV4

AWS SigV4 request signing is implemented directly. The whole of what is needed — a canonical
request, a string to sign, a derived signing key over four HMAC-SHA-256 rounds, and an
`Authorization` header — is a few hundred lines against `crypto/hmac`, `crypto/sha256`, and
`net/http`. Importing the AWS SDK would add hundreds of packages to satisfy this.

Credentials resolve in this order: explicit configuration, environment variables, the EC2 or ECS
instance metadata service using IMDSv2 with a token, and the web identity token file for IRSA on
EKS. The container credential endpoint's full-URI form, which EKS Pod Identity uses, carries the
token from `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`, and over plain HTTP is reached only at a
loopback address or the ECS and EKS agents' link-local ones. `AssumeRole` and `AssumeRoleWithWebIdentity` are implemented as two signed `sts` calls, which
is the only STS surface needed. Regions, custom endpoints, path-style addressing, dual-stack, and
the GovCloud and China partitions are configuration, and ARNs are constructed from a partition
value rather than hardcoded to `aws`.

### 13.5 Semantics

- File hashing with SHA-256 by default. `hash_type` accepts `sha256`, `sha384`, `sha512`, and
  `sha3-256`. MD5 and SHA-1 are available for `source_hash` verification against an upstream that
  publishes only those, and their use emits a warning naming the file. In FIPS mode they are
  refused (27.4). The default stays SHA-256 for compatibility with Salt; a deployment following
  the CNSA 1.0 profile sets `hash_type: sha384` on the hub and its nodes together. A node checks a
  transfer against the algorithm the hub names, so a node not yet changed still verifies, but its
  entity tag never matches and it is sent every file in full until both agree (DIVERGENCE 5.983).
- A manifest endpoint returns the path list with hashes and sizes for a subtree, so a node
  performs one round trip instead of one per file. `file.recurse` over a large tree is
  consequently much faster than in Salt.
- `Range` requests and resumable transfer for large files.
- Transfers are integrity-checked against the manifest hash after write and before the file is
  moved into place. Every file write in the file module is atomic: write to a temporary file in the
  target directory, `fsync`, then `rename`.
- `file_ignore_regex` and `file_ignore_glob` apply to all backends.
- Path containment is enforced by resolving the requested path and confirming the result is inside
  the configured root after symlink resolution. Every file server request is checked, including the
  manifest and the list endpoints. Salt's CVE-2020-11652 was a directory traversal in exactly this
  code path, so it gets a dedicated fuzz target and a property test asserting that no input escapes
  the root.
- Symlinks inside the served tree are followed only when `fileserver_follow_symlinks` is true, and
  never outside the root.
- `_halite/` at the root of an environment is reserved for the signed manifest and its signature of
  section 25.8, `manifest.json` and `manifest.sig`, as regular files. The hub refuses to serve an
  environment whose `_halite/`, in any of its roots, holds anything else: the listing and every
  file are answered 409, naming the file, and the hub logs the refusal once per environment.
- Modules: `cp.get_file`, `cp.get_template`, `cp.get_dir`, `cp.get_url`, `cp.list_master`,
  `cp.list_master_dirs`, `cp.hash_file`, `cp.cache_file`, `cp.cache_dir`, `cp.push`,
  `cp.is_cached`. `cp.get_url` supports `http`, `https`, `ftp` (via the system client), and
  `halostat`/`salt` schemes.

## 14. Grains

Grains are gathered on the node at start, on refresh, and on demand. Everything below comes from the
operating system directly, with no third-party code.

### 14.1 Core grains

| Group | Grains |
|---|---|
| Identity | `id`, `host`, `fqdn`, `fqdns`, `domain`, `nodename`, `localhost` |
| OS | `os`, `os_family`, `osfullname`, `osrelease`, `osrelease_info`, `osmajorrelease`, `oscodename`, `osfinger`, `osarch`, `lsb_distrib_id`, `lsb_distrib_release`, `lsb_distrib_codename` |
| Kernel | `kernel`, `kernelrelease`, `kernelversion`, `kernelparams` |
| CPU | `cpuarch`, `num_cpus`, `cpu_model`, `cpu_flags`, `num_gpus`, `gpus` |
| Memory | `mem_total`, `swap_total` |
| Virtualization | `virtual`, `virtual_subtype`, `container` |
| Network | `ipv4`, `ipv6`, `ip_interfaces`, `ip4_interfaces`, `ip6_interfaces`, `hwaddr_interfaces`, `dns`, `ip4_gw`, `ip6_gw`, `ip_gw` |
| Hardware | `manufacturer`, `productname`, `serialnumber`, `biosversion`, `biosreleasedate`, `uuid`, `chassis`, `efi`, `disks`, `ssds`, `nvme` |
| Platform | `init`, `systemd`, `shell`, `path`, `systempath`, `locale_info`, `zmqversion` (absent), `saltversion`, `halostatversion`, `halostatversioninfo` |
| Security | `selinux`, `apparmor`, `fips_mode`, `secure_boot`, `tpm`, `lockdown` |
| Storage | `zfs_support`, `zpool`, `lvm`, `mdadm` |
| Cloud, opt-in | `cloud`, `instance_id`, `instance_type`, `region`, `availability_zone`, `account_id`, `image_id`, `vpc_id`, `subnet_id`, `tags` |

Sources by platform: `/proc`, `/sys`, `/etc/os-release`, `/sys/class/dmi/id`, and `getifaddrs` on
Linux; `sysctl` and `system_profiler` on macOS; `sysctl` and `kenv` on FreeBSD; the registry and the
Win32 API through `golang.org/x/sys/windows` on Windows. No `dmidecode`, `lscpu`, or `ip` binary is
required on Linux, so grain collection works on a minimal image.

Cloud grains are opt-in with `cloud_grains: true`, because collecting them costs a metadata round
trip on every refresh and because Salt's habit of probing every cloud's metadata endpoint on every
platform is both slow and noisy. When enabled, EC2 uses IMDSv2 exclusively.

`fips_mode` is the operating system's FIPS state and nothing else: on Linux
`/proc/sys/crypto/fips_enabled`, on Windows the `FipsAlgorithmPolicy` setting, and `false` on the
BSDs and macOS. The kernel is the authority. Ubuntu Pro's package state is not read, because the
kernel is what enforces FIPS mode, and Pro follows the kernel too: on a host booted with `fips=0`
and the FIPS packages still installed, `pro status` reported `fips-updates` as disabled
(DIVERGENCE 5.282). An earlier version of this section said `fips_mode` also read Pro's state, and
no build ever did. Whether the node's own build is a FIPS build is separate grains, `fips_build`,
`fips_enabled` and `fips_module`, and this estate needs that distinction (SPEC 27.4).

### 14.2 Custom grains

| Mechanism | Behaviour |
|---|---|
| Static file | `/etc/halostat/grains`, YAML, merged last so it can override |
| Config file | A `grains:` block in the node configuration |
| Set at runtime | `grains.setval`, `grains.append`, `grains.delval`, persisted to `/etc/halostat/grains` |
| Bridged grain provider | A process that emits a JSON object, run at refresh with a timeout and an output size limit. Section 24. This replaces `_grains/` Python modules. |
| Executable directory | Files in `/etc/halostat/grains.d/` that are executable are run and their JSON output merged; files that are not executable are parsed as YAML. This is the low-ceremony path that most `_grains/` modules actually needed. |

A grain provider that times out, exits non-zero, or emits invalid JSON is skipped with a warning and
does not prevent the rest of the grains from being collected. A single bad grain script taking down
a Salt minion's grain collection is a familiar failure and is not reproduced.

`grains.get`, `grains.item`, `grains.items`, `grains.has_value`, `grains.filter_by`, `grains.equals`
are all present with Salt's semantics, including `filter_by`'s `merge`, `default`, and `base`
arguments, which SLS trees use heavily for per-platform maps.

## 15. Modules

Feature parity across Salt's roughly 400 execution modules is neither achievable nor desirable. The
set that ships is chosen by what a FreeBSD, Ubuntu, Debian, RHEL, Amazon Linux, Windows, and macOS
estate actually applies, and everything else has a defined path.

### 15.1 Tiers

| Tier | Meaning | Support |
|---|---|---|
| **Core** | Compiled in, cross-platform, conformance-tested including test mode | Ships in v1.0 |
| **Platform** | Compiled in, one platform family | Ships in v1.0 for the platforms named |
| **Extended** | Compiled in, lower assurance, may lag | Ships in v1.1 and later |
| **Bridged** | A separate process implementing the section 24 protocol | Interface is v1.0; specific bridges ship as needed |
| **Dropped** | Not implemented and not planned | Named in section 28.2 |

### 15.2 Core execution modules

`test`, `cmd`, `file`, `pkg`, `pkgrepo`, `service`, `user`, `group`, `shadow`, `cron`, `at`,
`mount`, `disk`, `blockdev`, `network`, `hosts`, `dnsutil`, `sysctl`, `hostname`, `timezone`,
`locale`, `system`, `status`, `ps`, `archive`, `git`, `ssh_auth`, `sudo`, `acl`, `selinux`,
`apparmor`, `firewall`, `kernelpkg`, `reboot`, `saltutil`, `state`, `grains`, `pillar`, `mine`,
`event`, `schedule`, `beacons`, `config`, `sys`, `http`, `x509`, `random`, `hashutil`, `data`,
`environ`, `logrotate`, `tls`, `nfs`, `swap`, `tmpfs`, `sysrc`.

Notes on the ones that carry the most weight:

- **`pkg`** is a virtual module with platform providers: `apt` for Debian and Ubuntu, `dnf` and
  `yum` for RHEL, Rocky, Alma, and Amazon Linux, `zypper` for SUSE, `apk` for Alpine, `pacman` for
  Arch, `pkgng` for FreeBSD, `brew` and `macpkg` for macOS, `winrepo` and `choco` for Windows.
  Functions: `install`, `remove`, `purge`, `upgrade`, `refresh_db`, `list_pkgs`, `version`,
  `latest_version`, `available_version`, `upgrade_available`, `hold`, `unhold`, `list_holds`,
  `list_upgrades`, `info_installed`, `owner`, `file_list`, `file_dict`, `mod_repo`,
  `del_repo`, `list_repos`, `list_downloaded`, `download`, `autoremove`, `version_cmp`.
  Interaction is through the package manager binary with a machine-readable output mode and a
  non-interactive environment, never through a C library binding. `version_cmp` implements Debian
  and RPM version comparison directly, including epochs and tildes, with a differential test
  against `dpkg --compare-versions` and `rpmdev-vercmp` in CI.
- **`service`** is virtual with providers: `systemd`, `sysvinit`, `upstart`, `openrc`, `launchd`,
  `freebsd_rc`, `smf`, `windows`. Functions: `start`, `stop`, `restart`, `reload`, `force_reload`,
  `status`, `enable`, `disable`, `enabled`, `disabled`, `available`, `missing`, `get_all`, `mask`,
  `unmask`, `masked`, `execs`. systemd is spoken to over its D-Bus API where available, falling back
  to `systemctl`; the D-Bus client is a direct implementation of the wire protocol over a unix
  socket, since D-Bus marshalling is well-specified and small.
- **`file`** is the largest module and the most security-sensitive: `managed`, `directory`, `copy`,
  `move`, `remove`, `symlink`, `readlink`, `hardlink`, `touch`, `stats`, `chown`, `chgrp`, `chmod`,
  `access`, `find`, `replace`, `line`, `blockreplace`, `search`, `contains`, `append`, `prepend`,
  `comment`, `uncomment`, `patch`, `sed`, `get_hash`, `check_hash`, `get_diff`, `read`, `write`,
  `grep`, `mkdir`, `makedirs`, `rmdir`, `set_selinux_context`, `get_selinux_context`,
  `extract_hash`, `apply_template_on_contents`, `join`, `basename`, `dirname`, `is_link`,
  `list_backups`, `restore_backup`, `truncate`, `seek_read`, `seek_write`.
  All writes are atomic. All paths are cleaned and, where a root is configured, contained.
  `patch` uses the system `patch` binary.
- **`cmd`**: `run`, `run_all`, `run_stdout`, `run_stderr`, `retcode`, `script`, `script_retcode`,
  `shell`, `exec_code`, `which`, `has_exec`, `run_chroot`, `run_bg`. Default execution is
  **through a shell**, as Salt's is, so an existing tree's call sites mean what they meant.
  `shell` takes either form: `shell=True` selects the platform's own interpreter, and
  `shell=/bin/bash` names one, which is Salt's spelling. Every run through a shell is logged as
  such. `cmd_default_shell: false` takes an **argument vector** instead — `name` is the program and
  `args` its arguments — and is the hardened setting, because an argv cannot be reinterpreted by
  anything and most of Salt's injection findings begin with a line that a shell re-read. An estate
  moves to it once its call sites are quoted or converted; `shell: true` opts a single state back
  in, and `shell: false` opts one out. This inverted Salt's default until 2026-09-14, which is
  recorded rather than removed because trees were written against it. `runas` uses `setuid` and
  `setgid` with the target's full supplementary group set, not `su -c`.
- **`x509`** covers certificate and key generation, CSR creation, signing, and inspection using
  `crypto/x509` directly, replacing the M2Crypto and `cryptography` dependencies that make Salt's
  `x509` module notoriously hard to install. It and `tls` generate keys to CNSA 1.0 rather than to
  Salt's defaults: an EC key is P-384 when no curve is named and P-256 is refused, an RSA key is
  4096 bits when no size is named and under 3072 is refused, an RSA key signs over SHA-384, and
  `subjectKeyIdentifier: hash` is RFC 7093's truncated SHA-256. Salt makes P-256 and 2048-bit keys
  by default and signs over SHA-256, so a Salt tree that names either size is refused here by name,
  and a key already on disk under no named size is replaced at the next run (DIVERGENCE 5.798).
  A P-256 or 2048-bit key that exists is still read and still signs.
- **`http`**: `query`, with mandatory certificate verification, a default timeout, a maximum
  response size, a redirect limit, and a denylist for link-local and metadata addresses unless
  explicitly permitted. Salt's `http.query` will happily fetch `169.254.169.254` on request from a
  templated state.

### 15.3 Platform modules

| Platform | Modules |
|---|---|
| Debian, Ubuntu | `aptpkg`, `debconf`, `dpkg`, `debbuild`, `apt_key`, `ufw`, `netplan`, `apparmor`, `snap`, `pro` (Ubuntu Pro attach, FIPS enablement, USG) |
| RHEL family | `yumpkg`, `dnfpkg`, `rpm`, `firewalld`, `subscription_manager`, `dnf_module`, `chattr` |
| SUSE | `zypperpkg` |
| Windows | `win_pkg`, `win_service`, `win_file`, `win_dacl`, `win_task`, `win_useradd`, `win_groupadd`, `win_shadow`, `win_network`, `win_firewall`, `win_registry`, `win_disk`, `win_system`, `win_timezone`, `win_wua` (Windows Update), `win_certutil`, `win_dsc` (bridged), `win_lgpo` (bridged) |
| macOS | `mac_brew_pkg`, `mac_service`, `mac_user`, `mac_group`, `mac_shadow`, `mac_power`, `mac_softwareupdate`, `mac_defaults`, `mac_keychain`, `mac_assistive` |
| FreeBSD | `freebsdpkg`, `freebsd_service`, `freebsd_sysctl`, `pf`, `jail` |
| Common Linux | `systemd_service`, `journald`, `iptables`, `nftables`, `lvm`, `mdadm`, `quota`, `udev`, `modprobe`, `pam`, `openssl_cert`, `authselect` |
| ZFS, on every platform that has it | `zfs`, `zpool` |

`zfs` and `zpool` have a row of their own because they belong to a filesystem rather than to an
operating system. ZFS is native on FreeBSD and on illumos and is OpenZFS on Linux, and the command
line is the same on all three; filing them under Linux would say that a FreeBSD node cannot manage
its own pools, which is the platform where they were first implemented and verified. A module in
this row is available wherever the kernel module is, and refuses by name where it is not — which is
the same contract every other row has, stated against a subsystem instead of a distribution.

### 15.4 Language and runtime modules

These wrap a system binary and are Core where the binary is ubiquitous: `pip`, `virtualenv`, `npm`,
`gem`, `cargo`, `go`, `composer`, `cpan`, `maven`. They shell out and parse machine-readable output.
No language runtime is embedded.

`docker`, `podman`, `kubernetes`, `helm` are Extended, implemented against the container runtime's
HTTP API over a unix socket or against the Kubernetes API over HTTPS, both of which are plain JSON
over HTTP and need no SDK. Kubernetes API interaction is limited to a defined, documented set of
resource operations rather than a generic client.

### 15.5 Core state modules

Matching states for the Core and Platform execution modules: `file`, `pkg`, `pkgrepo`, `service`,
`user`, `group`, `cron`, `at`, `mount`, `host`, `sysctl`, `timezone`, `locale`, `hostname`,
`ssh_auth`, `ssh_known_hosts`, `sudo`, `selinux`, `apparmor`, `firewall`, `archive`, `git`,
`cmd`, `module`, `test`, `x509`, `logrotate`, `kernelpkg`, `reboot`, `schedule`, `beacon`,
`environ`, `acl`, `pip`, `npm`, `gem`, `nftables`, `iptables`, `lvm`, `zfs`, `zpool`, `win_dacl`,
`win_task`, `win_wua`, `mac_defaults`, `pro`.

`file.accumulated`, which is Salt's mechanism for building a file from contributions across many
SLS files, is supported because trees use it, despite being a poor pattern; it is flagged by lint
with a pointer to the `file.managed` plus template alternative.

### 15.6 Module signatures

Every module function declares a machine-readable signature: parameter names, types, whether
required, defaults, whether it mutates the system, whether it supports test mode reliably, which
platforms it applies to, and which privileges it needs. The signature drives argument validation,
`sys.doc`, `sys.argspec`, shell completion, the API's schema endpoint, and the state compiler's
validation pass. Salt derives this by Python introspection at runtime; here it is generated at build
time and is therefore available without executing anything.

`sys.doc`, `sys.list_modules`, `sys.list_functions`, `sys.argspec`, `sys.state_doc`,
`sys.state_argspec`, and `sys.list_state_modules` are all present.

## 16. Beacons

A beacon watches something on the node and fires an event when it changes. Beacons are the input
side of the automation loop and reactors are the output side.

### 16.1 Configuration

```yaml
beacons:
  inotify:
    - files:
        /etc/nginx/nginx.conf:
          mask:
            - modify
            - delete
      disable_during_state_run: True
    - interval: 5
  diskusage:
    - /: 85%
    - /var: 90%
    - interval: 60
  service:
    - services:
        nginx:
          onchangeonly: True
          delay: 10
```

The configuration schema is Salt's, including the list-of-single-key-mappings form, `interval`,
`disable_during_state_run`, `onchangeonly`, `delay`, and `emitatstartup`. Beacons may be configured
in the node configuration file, in `/etc/halostat/beacons.d/`, or delivered through pillar, and they
are managed at runtime with `beacons.add`, `beacons.modify`, `beacons.delete`, `beacons.enable`,
`beacons.disable`, `beacons.list`, `beacons.save`, and `beacons.reset`.

### 16.2 Beacon inventory

| Beacon | Platform | Implementation |
|---|---|---|
| `inotify` | Linux | Raw `inotify` syscalls through the standard library's `syscall` package, in the configuration and event shape of Salt's `inotify` beacon (pyinotify's event names, its `auto_add` listing of a new directory), with recursive watch management, a watch the kernel refuses reported as `watch_limit`, and queue overflow reported as a gap rather than silently missing events |
| `fanotify` | Linux | Whole-filesystem watching where `inotify` cannot scale: `FAN_MARK_FILESYSTEM` on each configured path's filesystem, events reported for paths under it, named through `FAN_REPORT_DFID_NAME`, so Linux 5.9 or later and `CAP_SYS_ADMIN`. `mounts` maps each path to `mask` and `exclude`. Notification events only: a permission event holds the process that caused it until the listener answers, and a node that answers once an interval could hang the host (left to the owner, issue 1270). A full queue is reported as `overflow` |
| `filechanges` | All | Portable polling on hash and metadata, for platforms without a native notifier |
| `watchdirs` | Windows | `ReadDirectoryChangesW`, with overflow detection that reports a gap, and a check on every poll that the path still names the directory being watched |
| `kqueue` | FreeBSD, macOS | `EVFILT_VNODE` through the standard library's `syscall` package, in the configuration shape of Salt's `inotify` beacon: a descriptor per watched file and directory, directories rescanned on their note for created and deleted entries, and a watch that cannot be opened reported as `watch_limit` rather than skipped. It replaces an `fsevents` row: the FSEvents framework needs cgo, and this build has none (decided 2026-12-26, issue 1271) |
| `diskusage` | All | Filesystem statistics |
| `load` | Linux, BSD, macOS | Load average with `1m`, `5m`, `15m` thresholds and comparison operators |
| `memusage` | All | Percentage or absolute thresholds |
| `swapusage` | All | |
| `cpuusage` | All | |
| `network_info` | All | Interface counters with thresholds |
| `network_settings` | Linux, Windows | Interface attribute change detection, including IP and MTU changes |
| `service` | All | Service state change |
| `proc` | All | Process presence or absence by name or pattern |
| `ps` | All | Process resource thresholds |
| `pkg` | Linux | Available package updates, including a security-only mode |
| `journald` | Linux with systemd | Journal match filters, read from the journal's native export protocol over a socket rather than by parsing `journalctl` output |
| `log` | All | Log file tail with a regex match, with correct handling of rotation and truncation |
| `wtmp`, `btmp` | Linux | Login and failed-login records, parsed from the binary format directly |
| `eventlog` | Windows | Windows Event Log subscription |
| `cert_info` | All | Certificate expiry within a window |
| `status` | All | Periodic emission of selected status fields, for pull-style monitoring |
| `sh` | Linux | Shell command execution auditing |
| `avahi_announce`, `bonjour_announce`, `twilio_txt_msg`, `telegram_bot_msg`, `salt_monitor`, `adb`, `haproxy`, `sensehat`, `smartos_imgadm`, `napalm_beacon` | — | Dropped. Bridged if a site needs one. |

`watchdirs` takes the schema of Salt's `watchdog` beacon under its own name: `directories`, a mapping
of absolute path to an optional `mask` (`create`, `modify`, `delete`, `move`; all four by default).
halostat adds `recurse`, off by default as Salt's watch is. An event carries Salt's `path` and `change`
(`created`, `modified`, `deleted`, `moved`), and `dest` for a move. A `gap` event names a directory
whose changes may have been missed, and why.

`watchdirs` reports changes rather than a condition, so its controls differ.
`onchangeonly` is not applied, `delay` is refused, and `disable_during_state_run` is decided when the
change happens rather than when it is collected. Changes over the rate limit wait, up to `queue_depth`,
instead of being dropped. A repeat is folded only into the change just before it on the same
path, so that changes arrive in the order they happened, and `coalesce_window` is not used.

### 16.3 Guarantees and backpressure

Beacon events are the classic source of a self-inflicted denial of service: a file that changes in a
loop fires a beacon that fires a reactor that changes the file. The design addresses it at the
source.

| Control | Behaviour |
|---|---|
| Per-beacon rate limit | A token bucket, default 10 events per second per beacon instance, configured |
| Coalescing | Events with the same tag and the same significant payload within `coalesce_window`, default 1 second, collapse into one carrying a count |
| Bounded queue | Per-beacon queue depth, default 1000. On overflow, the oldest are dropped and a single `halostat/beacon/<name>/overflow` event is emitted carrying the drop count. Loss is reported, never silent. |
| `disable_during_state_run` | Suppresses a beacon while a state run is in progress, which prevents the state run from triggering itself. With `onchangeonly`, a beacon that watches what states write (`filechanges`) is also read as the run starts, which reports what others changed, and again after it in silence, so that the run's own edit is not reported at the next poll either. A beacon the kernel tells of changes (`kqueue`, `inotify`, `fanotify`, `watchdirs`) forgets each change that arrives while a run is in progress, as it arrives |
| Loop detection | The hub tracks reactor-to-beacon causality chains by a correlation ID carried through the event and breaks a chain that exceeds `max_causality_depth`, default 5, with an alert |

## 17. The event bus

### 17.1 Tag namespace

Tags are `/`-delimited strings. The root is `halostat`. The structure mirrors Salt's so that reactor
SLS translates mechanically.

| Tag | Fired when |
|---|---|
| `halostat/job/<jid>/new` | A job is published |
| `halostat/job/<jid>/ret/<node_id>` | A return arrives |
| `halostat/job/<jid>/prog/<node_id>/<n>` | A state run reports progress |
| `halostat/node/<node_id>/start` | A node connects |
| `halostat/node/<node_id>/stop` | A node disconnects, with a reason |
| `halostat/node/<node_id>/enroll/<state>` | Enrollment state change |
| `halostat/node/<node_id>/evidence/conflict` | A reported evidence head contradicts one the hub recorded (section 25.7) |
| `halostat/beacon/<node_id>/<beacon>/...` | A beacon fires |
| `halostat/state/<jid>/<node_id>/<result>` | A state run completes |
| `halostat/presence/change` | The connected set changes |
| `halostat/auth` | An authentication attempt on the API |
| `halostat/key/<node_id>/<action>` | A key lifecycle action |
| `halostat/run/<jid>/...` | A runner or orchestration step |
| `halostat/error/...` | A structured error worth reacting to |
| `halostat/cloud/...`, `halostat/fileserver/...`, `halostat/pillar/...` | Subsystem events |

`event_tag_compat: true` additionally emits each event under its `salt/...` equivalent, for a
transition period where an existing consumer cannot be changed at the same time. A table mapping
every Salt tag to its Halostat equivalent ships with the documentation.

Every event carries `_stamp` (RFC 3339 with microseconds), `_tag`, `_node` where applicable,
`_correlation` (a ID propagated through causally related events), and `_schema`.

### 17.2 Hub bus

The hub's bus is a durable append-only log rather than Salt's in-memory ZeroMQ IPC bus.

- Segmented files under `/var/lib/halostat/events`, each capped by size, with an index by timestamp
  and a tag-prefix index.
- Retention by age and total size, whichever binds first, enforced by the hub.
- Durability is configurable per class: `fsync: always` for security-relevant tags such as `auth`
  and `key`, `fsync: interval` for the rest.
- Subscribers register a set of tag globs and a starting position, which may be `latest`, `earliest`,
  or a specific offset. A subscriber that falls behind is disconnected with an explicit
  `subscriber_lag` error rather than causing the bus to buffer without bound.
- Replay from an offset is supported, which makes a reactor restart lossless and makes incident
  reconstruction possible. The reactor records the position before its oldest unfinished event, not
  the end of what it has read, so an event still debouncing, queued or mid-reaction when it stops is
  read again at the next start: restart is **at least once**, and the events that finished after that
  one are repeated (DIVERGENCE 5.495). Salt's event bus is lossy by construction, and every mature Salt estate
  has learned this during an incident.

### 17.3 Node bus

The node has a local bus on a unix domain socket, `node.sock` in the socket directory of section
27.3 (`/run/halostat/` on Linux, `/var/run/halostat/` on a BSD), with mode `0600`
and owner root, or a named pipe with an equivalent ACL on Windows. It carries local events and is
the path for `event.send`.

`event.send` from a node forwards to the hub, subject to a per-node rate limit and a tag prefix
restriction: a node may not fire an event under `halostat/job/`, `halostat/key/`, `halostat/auth`,
`halostat/run/`, or any tag the reactor treats as privileged, unless the hub's configuration
explicitly permits that node to do so. In Salt, a minion can fire an arbitrary tag onto the master's
bus, and if a reactor is listening on that tag, any minion can trigger any reaction. That is a
privilege escalation path and it is closed here by default.

### 17.4 Interfaces

`halostat-hub event listen --tag 'halostat/job/*/ret/*'` streams to a terminal or to a pipe as NDJSON.
`halostat-api` exposes the same as Server-Sent Events at `/v1/events` and as a WebSocket at
`/v1/ws/events`, both filtered by the caller's RBAC policy so that a caller cannot subscribe to
events about nodes it may not see. A job's creation and a runner call's, which carry
arguments and name no node, are filtered by what they are about: a job reaches a caller only when every
node it reached is in the caller's scope, and a runner call reaches only its caller (DIVERGENCE 5.754).

## 18. Reactors

A reactor maps an event tag glob to a reaction SLS, which declares what to run.

### 18.1 Configuration and syntax

```yaml
reactor:
  - 'halostat/node/*/start':
      - /srv/reactor/start.sls
  - 'halostat/beacon/*/inotify/etc/nginx/nginx.conf':
      - /srv/reactor/nginx_changed.sls
```

```yaml
# /srv/reactor/nginx_changed.sls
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

Reaction types, matching Salt: `local` (a remote execution job), `runner` (a hub runner),
`wheel` (a hub management function such as key acceptance), and `caller` (a local execution on the
node that fired the event, used from a node's own reactor). A `local` or `caller` reaction may set
`run_parallel: true`, which asks for section 9.6's `--parallel` on the job it sends. The value is a
boolean or the reaction is refused, as it is on a `runner` or `wheel` reaction, which sends no job,
and as `true` is on a state run, which always runs alone. The template context provides `data`,
`tag`, `id`, `grains`, `pillar`, and `salt` with the hub-safe module set.

### 18.2 Execution model

Salt's reactor is single-threaded and serialized, so a burst of events becomes a backlog and the
backlog becomes an outage. This is the most common scaling failure in a Salt estate. The design here
is explicit about it.

| Property | Behaviour |
|---|---|
| Concurrency | A worker pool, default `2 × NumCPU`, configured |
| Ordering | Events with the same correlation ID, or the same node ID where configured, are processed in order by hashing to a fixed worker. Unrelated events proceed in parallel. |
| Queue | Bounded, default 10,000. Overflow drops the oldest, emits `halostat/reactor/overflow` with a count, and increments a metric. Never unbounded. |
| Debounce | Per tag glob, `debounce: 5s` collapses a burst into one reaction after quiescence |
| Deduplication | Per tag glob, `dedupe_window: 30s` with a key expression over the event payload |
| Rate limit | Per tag glob, a token bucket, so one noisy source cannot starve the rest |
| Timeout | Per reaction, default 60 s for rendering and dispatch; the dispatched job has its own timeout |
| Failure | A reaction that fails to render or dispatch emits `halostat/reactor/error` with the tag, the file, and the position. It never fails silently, which Salt does. |
| Dry run | `halostat-hub runner reactor.test tag=<tag> data=<json>` renders a reaction and prints what it would dispatch without dispatching it |

### 18.3 Authorization

A reactor runs with an identity and is subject to the RBAC policy in section 23.5, exactly like a
human caller. This is a deliberate departure: Salt's reactor runs with full master privilege, so a
node that can fire the right event onto the bus can cause arbitrary fleet-wide execution. Here each
reactor entry names a `principal`, defaulting to a restricted built-in, and a reaction that exceeds
that principal's permissions is refused and logged.

## 19. Orchestration and runners

### 19.1 Orchestration

Orchestration runs on the hub and coordinates work across nodes. The SLS syntax is Salt's.

```yaml
{% set version = pillar['release']['version'] %}

drain_lb:
  salt.function:
    - name: lb.drain
    - tgt: 'lb*.prod'
    - kwarg:
        backend: web

deploy_web:
  salt.state:
    - tgt: 'web*.prod'
    - sls:
      - webserver.deploy
    - pillar:
        version: {{ version }}
    - batch: 20%
    - batch_safe_limit: 2
    - require:
      - salt: drain_lb

verify:
  salt.function:
    - name: http.query
    - tgt: 'web*.prod'
    - kwarg:
        url: http://localhost/healthz
        status: 200
    - require:
      - salt: deploy_web

rollback:
  salt.state:
    - tgt: 'web*.prod'
    - sls:
      - webserver.rollback
    - onfail:
      - salt: verify
```

Supported step types: `salt.state`, `salt.sls`, `salt.highstate`, `salt.function`, `salt.runner`,
`salt.wheel`, `salt.parallel`, and `salt.wait_for_event`. Full requisite support between steps,
including `onfail`, which is what makes a rollback step expressible. `batch`, `subset`,
`fail_minions` (renamed `tolerate_failures`, old name accepted), `queue`, `pillar`, `pillarenv`,
`saltenv`, `timeout`, `retry`, and `parallel` are all supported per step.

`run_parallel: true` on a `salt.function` step asks for section 9.6's `--parallel` on the job the
step sends. It is named apart from `parallel`, which is about running steps at once rather than
how a job shares a node. Salt has no such key. A state run always runs alone, so `true` on
`salt.state`, `salt.sls`, `salt.highstate`, or a `salt.function` step that names a `state.*`
function, is refused when the orchestration compiles.

`salt.wait_for_event` is a step that blocks until a matching event arrives or a timeout expires,
which turns orchestration into something that can coordinate with an external system rather than
only pushing work outward.

Orchestration state runs are recorded as a first-class object with a `jid`, a step-by-step timeline,
and per-step per-node results. `halostat-hub orch show <jid>` prints the timeline, and
`halostat-hub orch resume <jid> --from <step>` restarts a failed run from a named step, which Salt
cannot do and which is what makes a long deployment orchestration usable in practice.

`halostat-hub orch run` and `orch resume` wait for a run for as long as it takes. They make the runner
call with `async`, which the hub answers as soon as the run is recorded, with its `jid`, and print
that `jid` before they wait; the hub answers the runner call's own job with the run's outcome when
the run ends, and the command polls that job as `run` polls a node job. A run refused before its
first step is the call's answer, as without `async`. Stopping the command does not stop the run,
and a command that stops waiting exits 3, not 1.

The record is written as the run goes: when it starts, when each step that runs has its result,
and when a fleet step is about to send its job and again once it has, so a hub that stops mid-run
leaves a record of every step that finished and of the one that was out. A resume carries the
finished steps forward. A step that was out is decided by its job's record: carried forward with
the outcome its returns make when every node has answered, and refused, naming the job, while any
has not, or when the hub stopped before the step had a job to name. Resuming at that step runs it
again.

On nodes that require signed jobs (section 25.6), an orchestration runs from a **plan**: the
operator compiles it off the hub with `halostat-hub orch plan`, from their own checkout and with the
hub's compiler, and every step that sends a job is signed as an ordinary signed job, with an
identifier and an expiry the plan chooses. `orch run --plan` and `orch resume --plan` give the plan
to the hub, which compiles the orchestration again and refuses the whole run before any step if a
step, the pillar override, test mode, the environment or the tree revision differs, if the plan has
expired, or if it has already sent one of its jobs. A planned orchestration may not read the hub's
configuration, target a nodegroup, or `retry` a fleet step. A resume always needs a new plan, which
signs the step it resumes at and every fleet step after it. The steps the resume carries forward
need no signature, including one that was out whose job every node has answered; any other step
before the resume point that the record does not hold as finished would run again, and the hub
refuses the run naming it.

A plan authorises a set of jobs, not their order. A hub can send a plan's steps in another order,
skip some, or send none, and each step it sends is still exactly what was signed; batch, subset,
`tolerate_failures` and `run_parallel` are outside the signature. Where order matters, make the
dependent actions one step. Steps that run on the hub (`salt.runner`, `salt.wheel`,
`salt.wait_for_event`) are listed in the plan and compared by an honest hub, and are not signed.

### 19.2 Runner inventory

| Runner | Functions |
|---|---|
| `jobs` | `active`, `lookup_jid`, `list_jobs`, `list_job`, `print_job`, `exit_success`, `missing`, `prune` |
| `manage` | `status`, `up`, `down`, `alived`, `not_alived`, `present`, `versions`, `list_state`, `list_not_state`, `safe_accept`, `bootstrap` |
| `state` | `orchestrate`, `orch`, `single`, `event`, `pause`, `resume`, `orchestrate_show_sls` |
| `saltutil` | `sync_all` (see section 24.5), `refresh_pillar`, `refresh_grains` |
| `fileserver` | `dir_list`, `file_list`, `symlink_list`, `envs`, `update`, `clear_cache`, `clear_lock`, `lock`, `versions` |
| `pillar` | `show_pillar`, `show_top`, `clear_cache` |
| `cache` | `grains`, `pillar`, `mine`, `clear_all`, `clear_grains`, `clear_pillar`, `clear_mine` |
| `key` | `list`, `accept`, `reject`, `delete`, `finger`, `gen_signature`, `token` |
| `event` | `send`, `listen`, `replay` |
| `mine` | `get`, `update`, `flush`, `delete`, `valid` |
| `queue` | `insert`, `delete`, `list_queues`, `list_length`, `list_items`, `process_queue` |
| `error` | `error` |
| `net` | `find`, `interfaces`, `arp` (node-data aggregation only, not device drivers) |
| `nodegroups` | `list`, `show`, `expand` |
| `survey` | `hash`, `diff` |
| `smtp`, `slack`, `http` | Notification and webhook helpers, stdlib only. SMTP over `net/smtp` with STARTTLS or implicit TLS. Slack and any other webhook target through a generic signed-webhook runner rather than a vendor client. |
| `virt`, `cloud`, `napalm`, `vsphere`, `bgp`, `spacewalk`, `pagerduty`, `salt` | Dropped or bridged |

### 19.3 Wheel functions

Wheel is hub management: `key.list_all`, `key.accept`, `key.reject`, `key.delete`, `key.finger`,
`config.values`, `config.apply`, `file_roots.list_env`, `file_roots.read`, `file_roots.write`,
`pillar_roots.*`, and `minions.connected` (renamed `nodes.connected`).

`file_roots.write` and `pillar_roots.write` are **disabled by default**. Salt exposes them through
the API by default, and CVE-2021-25281 and its neighbours turned that into remote code execution:
writing into `file_roots` writes code that nodes will fetch and run. Enabling them requires an
explicit configuration key, an RBAC grant, and produces an event on every call.

### 19.4 Queues

The `queue` runner backs the orchestration `queue` option, giving a durable work queue on the hub so
that a long orchestration processes items across restarts. The backend is the local durable store;
external queue backends are bridged.

### 19.5 Mine and the peer interface

The mine lets a node publish data for other nodes to consume, which is how a load balancer's state
learns its backend list.

- `mine.send`, `mine.update`, `mine.get`, `mine.delete`, `mine.flush`, `mine.valid`.
- Mine functions are configured in the node configuration or in pillar, with `mine_interval` and
  `mine_functions`, including the `allow_tgt` restriction that limits which nodes may read a given
  mine entry.
- A node's own `mine.get` target may not read pillar: an `I@` or `J@` term anywhere in it, nodegroups
  expanded, is refused. Whether an entry is returned would answer the term against the publisher's
  pillar, which is another node's pillar: section 12.1 gives a node no way to obtain one.
- What a node publishes is what its configuration names. `mine.update`'s `mine_functions` argument
  selects from the configured functions and may not add one or redefine one, its `allow_tgt`
  included. `mine.send` publishes a function its caller names, so it declares `arbitrary_code` and no
  wildcard grants it (section 23.5; DIVERGENCE 5.847).
- The peer interface, `peer` and `peer_run` in Salt, is deny-by-default here and is expressed in the
  RBAC policy rather than in a separate configuration dialect. A node granted peer access may call
  only the named functions against only the target patterns granted, and every peer call is
  recorded as a job with the calling node as the principal.

## 20. Scheduler

### 20.1 Schedule definitions

Schedules run on the node, configured in the node configuration, in `/etc/halostat/schedule.d/`, or
through pillar, and managed at runtime with `schedule.add`, `schedule.modify`, `schedule.delete`,
`schedule.enable`, `schedule.disable`, `schedule.enable_job`, `schedule.disable_job`,
`schedule.list`, `schedule.run_job`, `schedule.save`, `schedule.reload`, and `schedule.show_next_fire_time`.

```yaml
schedule:
  nightly_highstate:
    function: state.apply
    cron: '17 3 * * *'
    splay: 900
    maxrunning: 1
    return_job: True
    kwargs:
      queue: True

collect_inventory:
  every: 15m
  function: grains.items
  return_job: False
  run_on_start: True
```

Supported timing forms: `seconds`, `minutes`, `hours`, `days`, `when` (a single time or a list of
times), `cron` (a standard five-field expression), `once` with `once_fmt`, `every` as a duration
string, `range` with `start` and `end` and an `invert` option, `after`, `until`, `skip_during_range`,
and `skip_explicit`. Modifiers: `splay` as an integer or a `start`/`end` range, `maxrunning`,
`jid_include`, `return_job`, `run_on_start`, `enabled`, `metadata`, and `offset`.

The cron parser is written directly: five fields, ranges, steps, lists, names for months and
weekdays, `*`, and the `@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly`, and `@reboot`
shorthands. It does not implement seconds fields, `L`, `W`, `#`, or `?`, and it says so in an error
rather than misinterpreting them.

Time handling is specified because it is a common source of missed runs: schedules evaluate in the
node's local time zone by default with `timezone: <IANA name>` to override, using Go's embedded
time zone database so the node needs no `tzdata` package. A daylight-saving transition that skips an
hour causes a `cron` job in that hour to run once at the transition; a transition that repeats an
hour causes it to run once, not twice. A missed run because the node was off does not backfill by
default; `catchup: true` runs it once on start.

A schedule does not need the hub. A scheduled state run during an outage uses the last known good
pillar (section 12.8) and the tree in the node's file cache, and logs how old the pillar is. A file
the node never fetched is not available, so a state that needs one fails, and a node that has never
reached its hub has nothing to run from.

### 20.2 The node's own reactor and self-healing

A node may run a local reactor against its own event bus, so that a beacon can trigger a local state
run without a hub round trip. This keeps self-healing working during a hub outage, which is a
material gap in Salt where all reaction requires the master.

### 20.3 Returners

| Returner | Support |
|---|---|
| `local` | Full. The default. Append-only NDJSON on the node. |
| `local_cache` | Full. The hub's job cache. |
| `syslog` | Full. Local socket and RFC 5424 over TLS. |
| `file` | Full. NDJSON with rotation. |
| `webhook` | Full. HTTP POST with HMAC body signing (SHA-256, or SHA-384 by `returner_webhook_hash`), retry with backoff, and a durable spool so a returner outage does not lose returns. |
| `smtp` | Full. `net/smtp`. |
| `mysql`, `postgres`, `sqlite`, `redis`, `elasticsearch`, `influxdb`, `mongo`, `carbon`, `splunk`, `sentry`, `slack`, `pagerduty`, `kafka`, `sqs`, `sns`, `cloudwatch` | Bridged. Section 24. A reference bridge for `postgres` and one for `sqs` ship in-tree as worked examples. |

The `event_return` mechanism, which writes the whole event stream to a returner, is supported for the
Full returners and is the recommended path for shipping to a SIEM.

## 21. Agentless mode

`halostat-hub ssh` replaces `salt-ssh`, and it is simpler and more reliable than the original because
it has a static binary to work with.

### 21.1 Mechanism

1. Read the target list from a roster.
2. Connect using the **system `ssh` binary**, not a linked SSH library. This inherits the user's
   `ssh_config`, `ProxyJump`, `ProxyCommand`, certificate authentication, agent forwarding policy,
   `known_hosts` handling, and the operating system's OpenSSH patch level. It removes `paramiko`,
   which is the largest single dependency in `salt-ssh` and the source of its most persistent bugs.
3. Push a single static `halostat-node` binary for the target's platform and architecture to a
   temporary directory, verifying its digest after transfer. This is where the design wins: Salt has
   to ship a Python "thin" tarball and then find or bootstrap a compatible Python on the target,
   which is the root of most `salt-ssh` failures. A static binary has no such problem.
4. Send the job as JSON on stdin, execute in a one-shot local mode, receive the return as JSON on
   stdout with a framed delimiter that separates it from any stray target output.
5. Cache the binary on the target under `/var/tmp/halostat-thin/<version>-<digest>` so that
   subsequent runs skip the transfer, and remove it on `--clean`. A cached binary is executed only
   when nobody but root and the connecting account could have written it: it, the cache directory,
   and every directory above that are owned by one of the two and writable by no other account,
   except that a parent may be a sticky directory such as `/var/tmp`. Anything else is refused.

Pillar and file server content are compiled on the hub and sent inline with the job, or fetched by
the pushed binary through a reverse tunnel that the `ssh` invocation sets up. Inline is the default
for small payloads and the tunnel is used above a size threshold.

### 21.2 Roster

Roster backends: `flat` (a YAML file, the default), `scan` (a CIDR sweep, opt-in), `cache` (from the
hub's known nodes), `cloud` (from cloud APIs through a bridge), `ansible` (read an Ansible inventory
file, including its INI and YAML forms, because many estates have one), `terraform` (read a state
file), and `sshconfig` (derive from `~/.ssh/config`).

Roster fields: `host`, `port`, `user`, `passwd` (discouraged, and warned about), `priv`,
`priv_passwd`, `sudo`, `sudo_user`, `tty`, `timeout`, `thin_dir`, `minion_opts` (renamed
`node_opts`), `set_path`, `tunnel`, `identities_only`, `proxy_jump`, and arbitrary `grains` to
attach.

### 21.3 Limitations, stated

Agentless mode has no persistent connection, so beacons, the scheduler, the mine, presence, and
node-initiated events do not exist for an agentless target. Reactors can act on agentless targets
but cannot be triggered by them. This matches `salt-ssh` and is inherent to the model.

## 22. The HTTP API

`halostat-api` is a separate binary and a separate process identity. It is a client of the hub, not a
component of it.

### 22.1 Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/v1/login` | POST | Exchange credentials for a token |
| `/v1/logout` | POST | Revoke the presented token |
| `/v1/token` | GET | Introspect the presented token: principal, permissions, expiry |
| `/v1/run` | POST | Synchronous execution; the request carries target, function, arguments, and client type |
| `/v1/jobs` | POST | Asynchronous execution; returns a `jid` |
| `/v1/jobs` | GET | List jobs, with filters and pagination |
| `/v1/jobs/{jid}` | GET | Job detail and returns |
| `/v1/jobs/{jid}` | DELETE | Signal or kill a job |
| `/v1/nodes` | GET | List nodes with grains, connection state, and last-seen |
| `/v1/nodes/{id}` | GET | One node |
| `/v1/nodes/{id}/state` | POST | Apply state to one node |
| `/v1/keys` | GET, POST, DELETE | Enrollment management, subject to RBAC |
| `/v1/events` | GET | Server-Sent Events stream, filtered by RBAC |
| `/v1/ws/events` | GET | WebSocket equivalent, implemented against the standard library |
| `/v1/hook/{path}` | POST | Webhook ingress; the body is placed on the event bus under `halostat/hook/{path}` |
| `/v1/orch` | POST | Start an orchestration |
| `/v1/orch/{jid}` | GET | Orchestration timeline |
| `/v1/pillar/{id}` | GET | Compiled pillar for a node, subject to a distinct high-privilege permission |
| `/v1/schema` | GET | Machine-readable module signatures, from section 15.6 |
| `/v1/healthz`, `/v1/readyz` | GET | Health, unauthenticated, no state disclosed |
| `/v1/metrics` | GET | Prometheus text exposition, authenticated by default |

Salt's `netapi` client types are preserved as a `client` field: `local`, `local_async`,
`local_batch`, `runner`, `runner_async`, `wheel`, `wheel_async`, and `ssh`.

### 22.2 Webhook ingress

`/v1/hook/{path}` is how an external system triggers automation, and in Salt it is a well-known
weak point because it can be configured without authentication. Here:

- Every hook path must declare an authentication method: an HMAC-SHA-256 signature over the raw body
  with a per-path shared secret, mutual TLS, or a bearer token. There is no unauthenticated hook,
  and no configuration key produces one.
- The signature is verified against the raw bytes before any parsing, with a constant-time compare.
- A body size limit, a content-type allowlist, and a per-path rate limit apply.
- A replay window using a timestamp header and a nonce cache.
- The event placed on the bus is tagged with the hook path and the authenticated principal, so a
  reactor can authorize on the principal rather than trusting the payload.

### 22.3 Transport and hardening

TLS 1.3 only. HTTP/2 and HTTP/1.1. Security headers on every response. No directory listing, no
default credentials, no debug endpoint, and no stack trace in a response body. Request bodies are
size-limited before parsing. Timeouts on read, write, and idle. A structured access log with the
principal, the target expression, the function, and the outcome for every request, which is the
audit record for the estate.

## 23. Authentication and authorization

### 23.1 Principals

| Principal type | Authenticated by |
|---|---|
| Operator | An external authentication method, section 23.2 to 23.4 |
| Node | Its enrollment certificate, section 7 |
| Service or automation | mutual TLS with a client certificate, or a scoped long-lived token |
| Reactor | A named principal in the reactor configuration, section 18.3 |
| Relay | Its own certificate, with a permission set covering only proxying for its subordinate nodes |

### 23.2 Local accounts

A local account file with PBKDF2-HMAC-SHA-512 password hashing using `crypto/pbkdf2`, which entered
the standard library in Go 1.24 and is FIPS-approvable. Parameters are stored per record so the cost
can be raised without invalidating existing hashes. Minimum iteration count is enforced and is
raised on each release.

`POST /v1/login` takes no credential before the password, so it is throttled two ways. Password
checks in flight are bounded at half the CPUs, and a login past that is refused with 503 before any
hash is computed. A failed login holds its name *from that source* — any name, whether an account
by it exists or not, so the answer is no oracle for which do — to a window refused with 429 and
`Retry-After`, doubling from one second to fifteen minutes and cleared by a success. The source is
the connection's peer address (an IPv6 peer by its /64), never a forwarded header. It is keyed by
source and name rather than by name, because a window on the name alone lets anybody who knows the
break-glass account's name keep its owner out of it from somewhere else. And a source's failures
across every name share a budget of thirty, draining one every thirty seconds, past which every
login from it is refused with 429. A username over 256 bytes is refused with 400 before anything
keeps or logs it. The LDAP path is held to the same limits.

Local accounts are intended for break-glass and for automation identities, not as the primary
operator path. TOTP second-factor support is included, HMAC-SHA-1 over a time counter per RFC 6238,
which is entirely standard library.

### 23.3 LDAP and Active Directory

A bind-only LDAP client written against `encoding/asn1` and `crypto/tls`. This is a deliberately
narrow surface: BindRequest, BindResponse, SearchRequest, SearchResultEntry, SearchResultDone,
and UnbindRequest, with simple bind over LDAPS or StartTLS. That is enough to authenticate a user
and resolve their group memberships, which is all the product needs. Anonymous bind is refused,
plain LDAP without TLS is refused, and referral chasing is not implemented.

Group membership resolution supports both the `memberOf` attribute and a group search with
`member` matching, including nested groups to a configured depth, which Active Directory needs.
Both are held to a configured group base: a `memberOf` group outside it grants nothing, because
the role map names groups by their bare names and a group can be created elsewhere in the tree.

### 23.4 OIDC and JWT

The modern path and the recommended one. Authorization Code with PKCE for interactive operators, and
Client Credentials for automation. ID and access token verification uses `crypto/rsa` and
`crypto/ecdsa` against a JWKS document fetched over HTTPS and cached with respect for its cache
headers, with key rotation handled by key ID lookup and a bounded refresh on an unknown `kid`.

Accepted algorithms: `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`, `PS256`, `PS384`, `PS512`.
`none` is refused. `HS*` is refused for tokens from an external issuer, which closes the algorithm
confusion class of attack. Issuer, audience, expiry, not-before, and nonce are all verified, and a
token without an `exp` is refused.

The PKCE verifier is held by the service, not the client, so it binds the code to the service and
not to the operator's client. Starting a login therefore also returns a login secret, which the
callback must present beside the code and state: a party that sees the provider's redirect has the
code and state, not the secret, and cannot finish the login.

Group and role claims map to Halostat roles through a configured claim path and a mapping table.

### 23.5 Authorization

RBAC, deny by default, in one file with one grammar. Salt has `publisher_acl`, `external_auth`,
`peer`, `peer_run`, and `client_acl` as five overlapping mechanisms with different syntaxes and
different failure modes, which is why Salt authorization is so often wrong in practice.

```yaml
roles:
  webops:
    - target: 'web*.prod'
      functions:
        - 'state.apply'
        - 'service.*'
        - 'pkg.installed'
      args:
        'state.apply':
          allow_sls: ['webserver.*']
          deny_kwargs: ['pillar']
    - target: 'web*.prod'
      functions: ['test.ping', 'grains.items']

  readonly:
    - target: '*'
      functions: ['test.ping', 'grains.items', 'grains.item', 'grains.get', 'grains.has_value', 'grains.equals', 'grains.filter_by',
                  'sys.*', 'state.show_*']

  deployer:
    - runners: ['state.orchestrate']
      args:
        'state.orchestrate':
          allow_mods: ['deploy.*']

  api-service:
    - act_for: ['oidc:*', 'local:*']

bindings:
  - principal: 'oidc:group:sre'
    roles: ['webops', 'readonly']
  - principal: 'cert:CN=ci-pipeline'
    roles: ['deployer']
  - principal: 'node:lb*.prod'
    roles: ['lb_peer']
  - principal: 'cert:CN=api'
    roles: ['api-service']
```

Properties that are requirements, not suggestions:

- **Deny by default.** An empty policy grants nothing, including to a local root user invoking the
  CLI, unless a bootstrap administrator binding exists.
- **Target and function are authorized together.** Salt's `publisher_acl` grants a function against
  a target pattern, but its interaction with `external_auth` has surprising precedence. Here one
  rule names both, and a request must match at least one rule entirely.
- **Argument-level constraints.** A role may be permitted `state.apply` but restricted to a set of
  SLS names, and may be forbidden from passing `pillar` on the command line, which is otherwise a
  trivial way to bypass pillar-based authorization. A restriction to SLS names excludes the
  highstate: a request that names no SLS, or `state.highstate`, is refused under `allow_sls`.
  An argument constraint holds every function that takes the same names, not only the one it is
  written under: one written for any of `state.apply`, `state.sls`, `state.highstate` or the
  `state.show_*` functions holds all of them, and one written for any of the `state.orchestrate`,
  `state.orch` or `state.orchestrate_show_sls` runners holds all three, and holds
  `state.orch_resume` too, which is judged on the names of the run that it resumes. Several in one
  rule all hold. Otherwise a rule granting `state.*` with `allow_sls` on `state.apply` would leave
  `state.sls` free to apply any SLS (DIVERGENCE 5.586, 5.599).
  A role may also require a keyword with `require_kwargs: {test: true}`: the call must carry each named
  keyword with exactly that value (a bool, a string or a number, compared by type), and a call that
  omits it is refused, which is how a credential is held to a dry run. The dry-run flag counts as the
  keyword `test`, because that is what the node receives (DIVERGENCE 5.493).
  A role may also limit the environment with `allow_env` and `deny_env` (patterns). They judge the
  `saltenv` of a job and the `env` of an orchestration, and a resume on the environment of the run
  that it resumes. A job with an empty environment is not judged, because the node runs it in its
  own environment, and an orchestration with no `env` is judged as `base` (DIVERGENCE 5.601).
  A key that a rule or an argument constraint does not know is refused at load, naming it: a
  misspelt constraint would otherwise be one that is not there, and a hub older than the policy
  would enforce it without the constraints it does not know (DIVERGENCE 5.602).
- **`cmd.run` is a distinct permission** from every other function and is never granted by a
  wildcard. `functions: ['*']` does not include `cmd.run`, `cmd.script`, `cmd.shell`, `module.run`,
  `file.write`, `file.replace`, the language package installers `pip.install`, `npm.install`,
  `gem.install`, `cargo.install`, `go.install`, `composer.require`, `cpan.install`,
  `virtualenv.create` and `maven.run`, the deferred-execution functions `at.at`, `cron.present` and
  `win_task.create`, or any function whose signature declares `arbitrary_code: true`.
  Nor does it include a function the hub's build does not ship, which is how an extension's
  function is seen from the hub: the node marks every one `arbitrary_code`, and the hub cannot know
  which a node has loaded (DIVERGENCE 5.564). Granting them requires naming them. Salt's `.*` grants everything, and everybody's Salt ACL grants
  `.*`. `file.*` other than `file.write` and `file.replace`, and the `ssh_auth.present` and
  `sudo.present` states, write content that can become code. A wildcard grants them, by decision
  (DIVERGENCE 5.600).
- **Reading a node's pillar is a distinct permission** (section 22.1), and is never granted by a
  wildcard either: `functions: ['*']` does not include `pillar.items`, `pillar.raw`, `pillar.get` or
  `config.get`, and `runners: ['*']` does not include `pillar.show_pillar` or `cache.pillar`. It is
  the function's property, not the route's: the same call through `/v1/pillar`, `/v1/run`, the hub's
  runner endpoint, a reactor or an orchestration is decided the same way. `pillar.keys` and
  `pillar.show_top`, which return names rather than values, are not on the list (DIVERGENCE 5.563).
- **Targeting on pillar is reading it.** Which nodes `I@db:password:h*` matches says what their pillar
  holds, so a target with a pillar term (`-I`, `-J`, `I@`, `J@`, or one inside a nodegroup) needs a
  rule whose target covers it and that names one of the pillar readers above, in `functions` or
  `runners`. A wildcard does not count. Only a rule of `'*'` covers such a target, so this asks
  nothing of a principal that could read every node's pillar already. It holds for a job on every
  route and for a runner's target argument (`mine.get`). A node may not target on pillar at all
  (sections 12.4, 19.5) (DIVERGENCE 5.839).
- **Wildcards are explicit.** `'*'` matches; a missing field does not. A pattern in a principal,
  `functions`, `runners`, a keyword list, `deny_sls`, `allow_sls` or `allow_mods` is a glob as
  Salt's fnmatch reads it: `*`, `?`, `[seq]` and `[!seq]`, with `*` crossing `/` and no escape
  character. It is not also tried as a regular expression, as Salt's ACLs try it (DIVERGENCE 5.472).
- **A runner reaches the nodes its rule's target covers.** A runner runs on the hub with the hub's
  reach over every node's pillar, cache, key and job returns, so a runner rule may name a `target`,
  and a runner that reads or changes what the hub holds about a node -- `pillar.show_pillar`,
  `key.delete`, `cache.grains`, `jobs.lookup_jid` -- is refused for a node outside it and lists
  only the nodes inside it. A runner rule with no target grants the runner and reaches no node. A
  runner that acts on every node at once (`cache.clear_all`, `jobs.prune`) needs `target: '*'`;
  one that reaches nodes only by sending jobs is held to them by the jobs' own authorization; one
  that touches no node needs no target. Salt grants a runner with no target and runs it with the
  master's whole reach, so this is stricter than Salt. Through the API, a runner is held to the
  operator's scope as well as the API's own.
- **A caller acting for an operator is judged as both.** The API calls the hub with its own
  certificate, and tells it whom it acts for: the operator and the roles their token was issued
  with (section 23.6). The hub asks every question twice, of the certificate and of the operator,
  and either refusing refuses: the runner, each job it sends, and a kill, which is judged against
  the job's own target and function. A runner call or orchestration made this way belongs to the
  certificate and the operator together, and is shown and resumed only for that pair. The hub
  accepts the claim only from a principal whose role has `act_for` matching the operator, a list of
  principal patterns that grants nothing else, and refuses the call from any other. Without it, the
  hub had only the API's grant to judge, and an operator held to `web*` reached every node the API
  could (DIVERGENCE 5.582).
- **Every decision is logged**, allowed or denied, with the rule that matched.
- **`halostat-hub policy test`** evaluates a hypothetical request against the policy and prints the
  matching rule or the reason for denial, so a policy can be tested in CI rather than in production.

### 23.6 Token handling

Tokens are opaque random 256-bit values, stored as a SHA-256 digest, with an absolute expiry, an
idle expiry, a bound principal, a bound role set frozen at issue time, and an optional bound source
CIDR. A token is revocable individually and by principal. Token material never appears in a log, in
an event, in an error message, or in a URL query parameter.

A token for a local account is honoured only while the account is. The API reads the account file
again when it changes on disk, and refuses a login, a token and an open event stream whose `local:`
account has been removed or set `disabled: true`; such a token is revoked, so that restoring the
account does not restore it. An account file that will not parse refuses every local login and local
token, revoking nothing, until it is fixed. The roles a token carries stay those frozen at issue
(DIVERGENCE 5.842).

## 24. The extension model

This section replaces Salt's dynamic module loading and is central to the supply chain goal.

### 24.1 The problem being solved

Salt's extensibility is that a site puts a Python file in `_modules/`, `_states/`, `_grains/`,
`_beacons/`, `_returners/`, `_pillar/`, or `_runners/` in the file server, runs
`saltutil.sync_all`, and the minion imports it. That is a code distribution channel where the
minion executes arbitrary code fetched from the master, in-process, as root, with no signature
requirement. It is also how third-party Salt formulas ship helper modules, so it is load-bearing.

A compiled binary cannot do this, and should not.

### 24.2 The bridge protocol

An extension is a separate executable implementing a JSON-over-stdio protocol.

- The host starts the process with a controlled environment, a working directory, and no inherited
  file descriptors beyond stdio.
- Handshake: the host writes a `hello` frame naming the protocol version and the extension kind; the
  extension replies with its name, version, and the machine-readable signatures of the functions it
  provides, in the format of section 15.6.
- Invocation: one length-prefixed JSON request, one length-prefixed JSON response. Concurrency is by
  process pool, not by in-process threading, so a hung extension cannot hang the agent.
- Streaming: an extension may emit `log`, `progress`, and `event` frames before its response frame.
- The process is terminated on timeout, on protocol violation, and on host shutdown, and its
  resource use is bounded by the sandbox in section 24.3.

Extension kinds: `module`, `state`, `grain`, `beacon`, `returner`, `pillar`, `runner`, `renderer`,
`auth`, `roster`, `fileserver`, and `signer`.

**The framing.** A frame is four bytes of unsigned big-endian length followed by that many bytes of
one JSON object. Length-prefixed rather than newline-delimited, so that a frame boundary does not
depend on no implementation ever emitting a newline inside a string: an encoder that pretty-prints
would otherwise break the stream in a way that reads as a protocol error in the host. A frame
larger than 16 MiB is refused before anything is allocated for it, in both directions.

**Stdout is the protocol.** Anything else an extension writes there is a frame the receiver cannot
read. Diagnostics go to stderr, which the host captures and attributes to the extension, or to a
`log` frame.

**Exactly one `result` per `call`,** carrying the `id` the call carried, after any streaming frames.
A handler that answers twice puts the stream out of step and every later answer goes to the wrong
call; one that never answers is indistinguishable from a hang.

| Frame | Sent by | Carries |
|---|---|---|
| `hello` | host | `protocol`, `extension_kind` |
| `hello_ok` | extension | `name`, `version`, `functions` (section 15.6), `declares` (section 24.3) |
| `call` | host | `id`, `function`, `args`, `kwargs`, `context` |
| `log`, `progress`, `event` | extension | `id`, and the fields of that kind |
| `result` | extension | `id`, and either `ok` with `value` or `error` |
| `shutdown` | host | nothing |

### 24.3 Isolation

| Control | Linux | Windows | macOS, BSD |
|---|---|---|---|
| Process boundary | Yes | Yes | Yes |
| Reduced identity | `setuid`/`setgid` to a dedicated account where the extension does not need root | Restricted token | `setuid`/`setgid` |
| Filesystem restriction | Landlock where available, otherwise a mount namespace | Job object plus an ACL'd working directory | `unveil` on OpenBSD; directory ACLs elsewhere |
| Syscall restriction | seccomp-bpf allowlist | — | `pledge` on OpenBSD |
| Resource limits | `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `RLIMIT_NPROC`, and a cgroup where available | Job object limits | `setrlimit` |
| Network | Denied by default; granted per extension by configuration | Denied by default | Denied by default |
| Timeout | Enforced by the host, with `SIGTERM` then `SIGKILL` | Terminate | As Linux |

An extension that needs root, or the network, or write access outside its working directory, must
declare it, and the declaration is visible in `halostat-node call sys.list_extensions`.

### 24.4 Distribution and trust

- An extension is a signed bundle: the executable or a directory of platform executables, a manifest,
  and a detached signature over a root that covers both the Merkle root of the contents and every
  other field of the manifest (name, version, kind, executables, declares, description). The
  declarations the sandbox is built from are therefore signed, and a pin's root fixes them too.
  The signature is ECDSA P-384 over SHA-384, and the file digests, the Merkle tree and the root are
  SHA-384. From a hybrid key, which `extensions key create` makes since DIVERGENCE 5.802, an ML-DSA-87
  signature over the domain and the root follows the ECDSA one in `manifest.sig`; a node that trusts
  any ML-DSA-87 extension key requires both, from one publisher, the rule of section 25.6. Until
  DIVERGENCE 5.791 they were Ed25519 and SHA-256; a bundle, a pin, a trust key or a
  signing key from before then is refused by name and must be made again.
- `extension_trust_keys` lists the keys a node will accept. An unsigned or badly-signed extension is
  refused. `extension_require_signature: false` exists for development and logs a warning on every
  load.
- Extensions are delivered through the file server under `_ext/`, cached under
  `/var/lib/halostat/ext/<name>/<version>`, verified on every load, and pinned by version and digest
  in configuration or pillar so that a file server change cannot silently swap an extension.
- An extension is never fetched at execution time. It is synchronized explicitly and the running
  version is reported in `sys.list_extensions`.

This is materially better than Salt: code delivered to a node must be signed by a key the node
trusts, must be pinned, runs out of process, runs sandboxed, and often runs unprivileged.

### 24.5 `saltutil.sync_all`

`saltutil.sync_all` and its per-kind variants map to extension synchronization, which fetches, but
does not load, and reports what changed. Old names are aliased. The important behavioural difference
is stated plainly: synchronization no longer means "the agent will now execute new code from the
file server", it means "the agent has fetched signed, pinned extension bundles and will use them
out of process".

### 24.6 The formula problem

Salt formulas from the community frequently carry `_modules/` and `_states/` directories. A formula
that does is not portable to this system without conversion, and there is no way around that. The
migration tool in section 28.5 detects them, reports them, and generates a bridge skeleton in Go with
the function signatures filled in, which turns an unbounded porting problem into a bounded one.

Formulas that are pure state, pillar, and Jinja — which is the majority — work unchanged.

### 24.7 Protocol versioning

The protocol is a published interface. An extension may be written by somebody who has never read
this implementation, in a language it was not written in, and shipped without either side knowing
about the other. That is the point of section 24.1, and it is what makes the version a promise
rather than a constant.

**One version, offered, not negotiated.** The host names a single integer in its `hello`. An
extension either speaks it or refuses and exits non-zero. There is no range and no fallback: a host
that negotiates down is a host with a path in it that nothing tests, and an extension that answers
a version it has never seen is agreeing to a contract it cannot have read.

**Unknown fields are ignored, in both directions.** This is the property that makes the protocol
extensible at all, and it is required of every implementation rather than left to whatever a JSON
library does by default. A receiver that refused a field it did not recognise would break every
extension already written the first time anything was added.

**Unknown frame kinds are refused, in both directions.** A receiver that skipped a kind it did not
know would also skip a misspelt one, leaving the sender waiting for an answer to a frame that was
silently dropped. Refusal is a protocol violation and the process is terminated.

These may be done within a version, and an extension built against an earlier one keeps working:

- adding an optional field to an existing frame;
- adding an extension kind, a parameter type name, or a value to an existing enumerated field — a
  receiver that does not know the name treats the thing as untyped rather than refusing it;
- adding a function to an extension, or a parameter to a function;
- anything that only changes what a host does with what it already receives.

These require a new version:

- changing the framing, the length prefix, or the size limit;
- adding, removing, or renaming a frame kind;
- removing or renaming a field, or changing what one means;
- making an optional field required;
- changing the order of the handshake, or what either side may send when.

Adding a **declaration** under section 24.3 is deliberately in neither list. An extension that
declares something an older host does not know is refused by it, which is the correct outcome — the
host cannot grant what it cannot enforce, and running as though it had is the failure the
declaration exists to prevent. The extension does not run there, and that is not a compatibility
break to be fixed but a permission the older host is right to withhold.

A version is a number in this specification and in `ext.ProtocolVersion`, and the two are the same
number. Changing it is a decision recorded here, not an implementation detail.

## 25. Security model

### 25.1 Threat model

| Adversary | Capability assumed | Primary controls |
|---|---|---|
| Unauthenticated network attacker reaching the hub port | Can send arbitrary TCP bytes | TLS 1.3 in the standard library, refusing a peer that does not offer `halite/1` or presents a revoked certificate; one port. A client certificate is verified when presented but not required at the handshake, because enrollment must reach a node that has none; each route checks it instead. Every route but two refuses a peer without one before its handler runs. `/v1/health` returns the build's version. `POST /v1/enroll` is application parsing before authentication by design: it reads a bounded JSON body, parses a CSR, checks a token and may write a pending record, under the bounds of 6.5. A test reads the hub's router and fails on a third such route |
| Unauthenticated network attacker reaching the API port | Can call the endpoints that issue a token | TLS 1.3; one answer for every failed login; a per-source-and-name login backoff that does not reveal which names exist, and a per-source budget of failed logins; a bound on password checks in flight and on OIDC logins in flight (section 23.2) |
| Compromised node | Full control of one node, its key, its grains | Hub-side targeting so it sees only its own jobs; trusted-grain allowlist for pillar; event tag restrictions; deny-by-default peer access; rate limits; its certificate is revocable and short-lived; its evidence chain anchored at the hub, so a rewrite of anything it had reported contradicts the hub's record |
| Compromised hub | Full control of the hub process | Optional detached job signing by an operator key the hub does not hold; node-side job expiry and replay caches; signed and pinned extensions; append-only local evidence on the node, holding receipts the hub signed for the heads it anchored. Not signed gitfs refs: that check runs on the hub (`internal/gitfs`, imported only by `halostat-hub`), so a compromised hub skips it; node-verified state content is issue 764 |
| Malicious or compromised state tree | Can put arbitrary SLS, templates, and files in the file server | gitfs signature verification; strict undefined; render sandbox; template resource limits; no YAML object construction; `cmd.run` as a distinct permission; optional signed state trees |
| Malicious insider with API access | A valid operator credential | Deny-by-default RBAC with target, function, and argument scoping; separate permission for `cmd.run` and the wheel write functions; full decision logging; token binding |
| Supply chain attacker | Can publish a malicious library version | Section 4: near-zero third-party code, vendored, digest-pinned, offline builds, reproducible builds, SBOM from the linked binary, signed provenance |
| Local unprivileged user on a node | Can read and write where permitted | Mode and ownership on every path; pillar not written to disk in plaintext; the node socket is `0600` root; no secret in a command line or in the environment of a child process |

### 25.2 The Salt CVEs this design is shaped by

Recorded because the design decisions above are answers to specific, real failures, and a reviewer
should be able to check the answer against the question.

| Class | Salt example | Answer here |
|---|---|---|
| Pre-authentication authentication bypass on the master | CVE-2020-11651 | Every route but two requires a client certificate the standard library verified, checked before the handler runs. The two are health, which reads nothing, and enrollment, which reads a bounded request and can at most create a pending record that an operator, or a token minted in advance, must decide (7.3, 25.1). |
| Directory traversal in the file server | CVE-2020-11652 | Path containment after symlink resolution on every request, with a dedicated fuzz target and a property test |
| Writing to `file_roots` through the API leading to code execution | CVE-2021-25281 and neighbours | Wheel write functions disabled by default, separately permissioned, and event-logged |
| Unauthenticated or weakly authenticated webhook ingress | Repeated `salt-api` findings | No unauthenticated hook path is expressible |
| Arbitrary object construction from YAML | The `yaml.load` class of flaw generally | The parser can construct nine scalar and collection types and nothing else |
| A minion executing unsigned code fetched from the master | By design in Salt | Signed, pinned, out-of-process, sandboxed extensions |
| Insufficient authorization granularity leading to `cmd.run` for everyone | `publisher_acl` with `.*` | `arbitrary_code` functions are never granted by wildcard |
| Secrets on disk in plaintext | The minion pillar cache | The last known good pillar is encrypted at rest under a key derived from the node's private key, and `pillar_cache_disk: false` keeps none |

### 25.3 Cryptographic inventory

Every cryptographic primitive used, so that a FIPS assessment has one table to read.

| Purpose | Primitive |
|---|---|
| Transport | TLS 1.3: `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, and outside FIPS mode `TLS_CHACHA20_POLY1305_SHA256`, which Go chooses when a side lacks AES hardware; key exchange X25519MLKEM768 (a hybrid post-quantum group, which a default build negotiates), SecP384r1MLKEM1024, ML-KEM-1024 or P-384; in FIPS mode SecP384r1MLKEM1024, ML-KEM-1024 or P-384, and a FIPS hub and node negotiate SecP384r1MLKEM1024. X25519 and P-256 are not offered in either build. One list holds on the hub port, the node's connections and enrolment, the API listener and `metrics_listen` (DIVERGENCE 5.783). halostat's clients of other services (LDAP, OIDC, SMTP, syslog, webhooks, remote sources, OTLP, AWS) take Go's defaults outside FIPS mode, which include X25519 and P-256 for a server that offers nothing better, and the FIPS list in it (DIVERGENCE 5.796). A default refusing those was set and taken out again: it cut off GitHub (DIVERGENCE 5.981, 5.981.1) |
| Peer identity | X.509 with ECDSA P-384 keys; an enrollment CA made before DIVERGENCE 5.724 may itself be P-256 until `keys rotate-ca` replaces it (section 7.1); or RSA-3072 and RSA-4096 with RSA-PSS. The hub's port also presents an ML-DSA-87 chain, an ML-DSA-87 CA and serving certificate, to a client that trusts that CA and asks for it, and nodes and operators hold an ML-DSA-87 certificate from that CA beside their P-384 one, presented on that chain (section 7.6, DIVERGENCE 5.804 to 5.804.7). `halostat-hub` and `halostat-api` refuse P-256 and Ed25519 certificates from any peer by default (`tlsauth=no256ecc`, section 7.1, DIVERGENCE 5.804.10) |
| File and content integrity | SHA-256 default; SHA-384, SHA-512, SHA3-256 available. A deployment following the CNSA 1.0 profile sets `hash_type: sha384` (section 13.5, DIVERGENCE 5.983) |
| Message authentication | HMAC-SHA-256 for inbound webhooks and bootstrap tokens; returner signing HMAC-SHA-256 by default, or HMAC-SHA-384 with `returner_webhook_hash: sha384` |
| Password storage | PBKDF2-HMAC-SHA-512 |
| Key derivation | HKDF-SHA-384, for the last known good pillar below, the only HKDF in the tree; the encrypted pillar row names HKDF-SHA-256, for code not yet built |
| Last known good pillar on a node | HKDF-SHA-384 from the node's private key, AES-256-GCM with bound AAD |
| Encrypted pillar | ECDH P-256 or RSA-OAEP for key establishment, HKDF-SHA-256, AES-256-GCM with bound AAD |
| Signatures on jobs and tree manifests | ECDSA P-384 over SHA-384, and beside it ML-DSA-87 (FIPS 204, pure, empty context) over the same message unhashed; a node that trusts any ML-DSA-87 key requires both, from one signer (section 25.6, DIVERGENCE 5.801). A P-384 signature over SHA-256 is refused (DIVERGENCE 5.786), and so is a P-256 key, as a trusted key or a key to sign with (5.789), and an ML-DSA-44 or -65 key (5.801). Extension bundles are ECDSA P-384 over SHA-384 too, over a SHA-384 root (section 24.4, DIVERGENCE 5.791), with ML-DSA-87 beside it under the same rule (5.802), and release artifacts ECDSA P-384 over SHA-384 from a KMS key (section 4.3, DIVERGENCE 5.789) |
| Evidence anchor receipts | ECDSA by the enrollment CA key over the hash that key takes, SHA-384 for the default P-384 CA, of a domain-separated text payload (section 25.7). A node still accepts the SHA-256 receipts it filed before 5.786. A hub with an ML-DSA-87 CA (section 7.6) adds ML-DSA-87 by that CA's key over the same payload, pure and with an empty context, for a node that says it reads it; a node that holds that CA requires both, and in a stored chain every receipt after the first with both (DIVERGENCE 5.805) |
| TOTP | HMAC-SHA-1 per RFC 6238, where the RFC requires it; off in FIPS mode |
| SHA-1 a standard fixes | RFC 6455's WebSocket accept key and RFC 9562's version 5 UUID behind the `uuid` filter. Neither rests on collision resistance, and both are computed in FIPS mode too (DIVERGENCE 5.796). The x509 module's subject key identifier was the third, RFC 5280's SHA-1 method, until DIVERGENCE 5.798 moved it to RFC 7093's truncated SHA-256, which is what Go writes |
| Random | `crypto/rand`, and for the repeatable template draws of section 10.2.4 an AES-256-CTR stream keyed from a `crypto/rand` key. `math/rand` appears nowhere, and CI enforces this by import check; the template seed was its one use until DIVERGENCE 5.799. |

MD5 and SHA-1 as digests an operator chooses exist only to verify a `source_hash` published by an
upstream that offers nothing better (and as `hashutil.md5`, `hashutil.sha1` and the `md5` and
`sha1` filters, for comparing against one), and each `source_hash` use emits a warning naming the
file. In FIPS mode all of these are refused (27.4, DIVERGENCE 5.796).

### 25.4 Privilege reduction on the node

The node runs as root because package and service management require it. Inside the process:

- The **render sandbox** is a child process running as an unprivileged account, with no network, with
  read access to the cached tree and nothing else. All YAML parsing and all template rendering happen
  there. This matters because the parser and the template engine are the largest and most
  attacker-adjacent code in the system, and they need no privilege at all.
- As built, the sandbox is off unless `render_sandbox` is set, and what it applies depends on the
  platform: the account on any unix when the node is root, the network on Linux only, and no
  narrowing of the filesystem anywhere. `render_sandbox_require` lists the controls a render must be
  under, checked against the child's own report of itself; when one does not hold, every render is
  refused with the reason and `doctor` says so (DIVERGENCE 5.701).
- Module execution happens in the privileged parent, but only after the compiled low state has been
  validated against module signatures. The sandbox returns data, never a callable and never a
  command to run without validation.
- On Linux, the privileged parent applies a seccomp allowlist covering the syscalls its compiled
  modules need, and drops capabilities it does not use.
- Child processes spawned by `cmd` and by bridged extensions receive a clean environment: no hub
  credentials, no pillar values in the environment, and an explicit `PATH`.

### 25.5 The hub's module surface

Templates rendered on the hub — pillar SLS, reactor SLS, orchestration SLS, and top files — get a
restricted `salt` dispatcher. Hub-safe modules are those with no side effect on the hub host and no
arbitrary execution: `grains.*` read-only, `pillar.get` within the rules of section 10.2.7,
`hashutil.*`, `random.*`, `data.*`, `network` calculation helpers, `http.query` if explicitly
enabled, and the runners the caller is permitted. `cmd.*`, `file` write functions, and `module.run`
are absent from the hub dispatcher, because a pillar template that can run a command on the hub is a
privilege escalation from "can edit the pillar tree" to "root on the hub", and in Salt it is exactly
that.

### 25.6 Optional detached job signing

For estates where hub compromise must not equal fleet compromise:

- An operator or a CI signer holds an ECDSA P-384 key and, since DIVERGENCE 5.801, an ML-DSA-87 key
  beside it, in one file. The public keys are distributed to nodes as part of their configuration,
  not through the file server: one line each, under the signer's name.
- A signature is the P-384 one and, from a signer with both keys, the ML-DSA-87 one over the same
  canonical bytes. A node checks the P-384 signature always, and once it trusts any ML-DSA-87 key
  it also requires an ML-DSA-87 signature by the key of the same name: of every signer, not only of
  those it has an ML-DSA key for, or a forger of P-384 would choose a signer without one. A bridged
  signer is handed a digest for the P-384 signature and, when it reports an ML-DSA-87 key, μ (FIPS 204
  section 6.2, pure, empty context) for the ML-DSA-87 one, which the hub verifies over the message
  before sending it (DIVERGENCE 5.806).
- A job, or an orchestration, is signed over a canonical encoding of `jid`, target, function,
  arguments, environment, and expiry. An orchestration is signed as a plan made off the hub
  (section 19.1): every step that sends a job is a signed job, and a node verifies each one as it
  verifies any other, knowing nothing of plans. A plan authorises those jobs and not their order,
  and its expiry bounds the whole run: every step expires together, so an orchestration longer
  than the nodes' `job_signature_max_ttl` is split into plans signed one after another, or runs on
  nodes whose cap is raised, which lengthens the life of every signed job they accept.
- The canonical encoding writes each argument with its type, so that values of different types
  never encode alike: a node honours a dry run only for the boolean `test`, and an encoding in
  which `true` and `"true"` were the same bytes let a hub turn a signed dry run into a real one.
- A signed job must carry an expiry, and a node refuses one whose expiry lies further ahead than
  its `job_signature_max_ttl` when the job arrives: a signature without a bounded expiry is a
  standing authorisation that a compromised hub can hold and deliver when it chooses.
- `require_job_signature: true` on a node causes it to refuse any job without a valid signature from
  a trusted signer, and to report the refusal.
- A node accepts a signed job only if it is one the signed target selects, judged from what the
  node knows without the hub: its ID and grains, and pillar only where it renders that pillar
  itself. A target that names a nodegroup, or that reads pillar the hub compiles, is refused,
  because the hub could otherwise aim a signature at nodes its signer did not choose
  (DIVERGENCE 5.874).
- Signing keys may be held in a hardware token, and the signer may be a bridged `signer` extension
  backed by a KMS.

The cost is that ad-hoc operator commands need a signing step, so the recommended configuration is
to require signatures for `arbitrary_code` functions and for state application while leaving
read-only functions unsigned. This is expressible per function class.

### 25.7 Node-side evidence

Each node keeps an append-only, hash-chained local record of every job it accepted, its principal,
its result, and every configuration and extension change. The chain is verifiable with
`halostat-node verify-evidence`. This gives an investigator a node-local record that a compromised hub
cannot rewrite.

A hash chain detects editing and not rewriting: anything with root on the node can recompute the
chain from its first record. So the chain is anchored at the hub. The node reports its head
(`seq`, `hash`) to `/v1/evidence/anchor` when its stream opens and after every job, and never holds
up a job to do it. The hub keeps an append-only record per node under
`<state_dir>/evidence-anchors/`, under the identity in the node's certificate, and answers a head
numbered above everything it holds with a receipt: a signature by the enrollment CA's key over the
node identity, the head and the time it was recorded, and beside it a signature by the ML-DSA-87 CA's
key when the hub has one and the node's report says it reads it (DIVERGENCE 5.805). The node checks
the receipt against the CAs it pinned, requiring the ML-DSA-87 half once it holds that CA, and files
it in its own chain. A head that contradicts the record — the same number with
another hash, or a number below the highest — is recorded as a conflict, answered with 409 and no
receipt, logged, counted, and raised as `halostat/node/<node_id>/evidence/conflict`. Reports are
rate-limited per node (`evidence_anchor_rate`, `evidence_anchor_burst`); one over the rate is
refused with 429 and nothing recorded, and the node's next report covers its head.
`halostat-hub evidence anchors <node>` prints the hub's record as stored, and
`halostat-node verify-evidence --anchors <file>` checks a chain against it; the receipts in a chain
are checked against the CA certificate on every run.

What that establishes: a compromised node cannot rewrite anything up to its last accepted report
without contradicting the hub's record, and a compromised hub cannot deny an anchor without
contradicting a receipt it signed. What it does not: records written after the last report the hub
accepted are not protected, and a node and hub compromised together are not covered. The conflict
check at the hub is a prompt rather than the guarantee — a rewritten chain padded past the highest
recorded number before it is next reported is accepted there — and the guarantee is the comparison
`verify-evidence --anchors` makes against every accepted line.

### 25.8 Signed state content

For estates where a compromised hub must not be able to change what a node applies. A node with
`require_state_signature` applies only files that a signer the hub does not hold a key for
published, for the environment being read, no older than the newest revision that node has
already accepted, and all from one revision within a run.

- A signer outside the hub lists an environment's tree (`halostat-hub tree manifest`, with the same
  listing rule the hub serves from) into `_halite/manifest.json`: schema `halite.tree/1`, the
  environment, an `issued` time in UTC with nanoseconds, an optional `expires`, a `source` that is
  signed and decides nothing, the `hash_type`, and every file but `_halite/` itself with its
  digest, size and permission bits. `_halite/manifest.sig` holds base64 signatures, one per line:
  ASN.1 DER ECDSA over SHA-384 with a P-384 key, and ML-DSA-87 over the bytes unhashed, of
  `halite-tree-v1\x00` followed by the manifest's exact bytes. A hybrid signer writes one line of
  each (DIVERGENCE 5.801). The domain is not the job signature's, and the keys, `state_signer_keys`, are not
  `job_signer_keys`: a tree signer and a job signer are different authorities.
- One valid signature from one trusted key is enough: a P-384 one, and once the node trusts any
  ML-DSA-87 key an ML-DSA-87 one by the same signer as well, the rule of section 25.6. The file holds
  sixteen lines at most and 128 KiB, which is sixteen ML-DSA-87 lines. The signature file already takes several
  lines, so that requiring two signers later needs no change of format and does not make an older
  node refuse a manifest that carries two.
- The node verifies the signature before it parses the bytes, then parses strictly: an unknown
  field or schema, an unsorted or duplicated path, a path that is not clean and relative or is under
  `_halite/`, or MD5 or SHA-1 is refused rather than repaired. The manifest's environment must be
  the one being read. A manifest past its `expires`, issued longer ago than
  `state_manifest_max_age` (thirty days by default), or issued in the node's future is refused,
  with a minute of clock difference tolerated.
- Each environment has a high-water mark under `<state_dir>/tree-revisions`: the newest manifest
  accepted, by `issued` and by the SHA-256 of its bytes. An older manifest is a rollback and is
  refused; one with the same `issued` and different bytes is refused as an equivocation. A newly
  accepted manifest is recorded, and synced, before any file of its revision is read.
- For the rest of a run, every read and every listing of that environment is answered from the
  manifest. A path it does not name is not found, whatever the hub serves. A path it names is
  fetched with the manifest's digest as the entity tag, and a body that does not hash to the
  manifest's digest is refused, whatever digest the hub published beside it. Verified bodies are
  kept by digest under `<cache_dir>/objects`, keeping the file's base name, so two runs at
  different revisions cannot overwrite each other's file.
- When the hub cannot be reached, the last accepted revision is applied if every file the run
  needs is already verified on the node, and refused otherwise. It ages like any other manifest:
  a hub outage longer than `state_manifest_max_age` stops state runs on every node that requires
  signatures.
- `warn` checks everything the same way, logs and counts in `halostat_node_tree_refusals_total`
  each refusal that `true` would have made, and applies the tree as `false` does.
- `state_signature_local`, on by default, holds the node's own `file_roots` to the same rule, so
  that a file server unreachable at startup, or `--local`, is not a way round it.
- An empty `state_signer_keys` with the requirement on does not stop the node: it starts, and
  refuses every read of the tree saying so, because a node whose configuration is managed by that
  tree could otherwise be repaired only at its console.

**Pillar is outside this guarantee.** Pillar is compiled by the hub, per node, and a node never sees
its sources, so a signed state that puts a pillar value into a command, a file's contents or a
package name is still steered by a compromised hub through that value. Signed state content
narrows what a hub can make a node do to what a signed tree does with data the hub supplies.
Which job runs, and when, is section 25.6's question. Agentless mode is not covered.

## 26. Observability

### 26.1 Logging

Structured JSON to stderr, to a file, or to the journal, one object per line. Fields on every
record: `ts` (RFC 3339 with microseconds), `level`, `msg`, `component`, `node_id` or `hub_id`, and
where applicable `jid`, `principal`, `correlation`, `sls`, `state_id`, `file`, `line`.

Levels are `error`, `warn`, `info`, `debug`, `trace`, configurable globally and per component, so
that `--log-level-component fileserver=debug` is possible without turning on trace everywhere.
Salt's `garbage`, `quiet`, and `profile` levels are mapped on input for familiarity.

A value-based redactor is seeded with every decrypted pillar value, every token, and every
configured secret, and scrubs them from every log record, event, and error message. Redaction is
applied at the sink, so a value cannot escape through a path that forgot to redact.

`halostat-node call --log-fmt=console` gives human-readable output for interactive use.

### 26.2 Metrics

Prometheus text exposition format, written directly. The format is a documented, stable text format
and generating it needs no client library; that is roughly 100 lines against `fmt` and `net/http`.

| Metric family | Examples |
|---|---|
| Connections | `halostat_hub_nodes_connected`, `halostat_hub_node_connect_total`, `halostat_hub_node_disconnect_total{reason}` |
| Jobs | `halostat_jobs_dispatched_total{fun}`, `halostat_job_duration_seconds{fun}`, `halostat_job_returns_total{result}`, `halostat_jobs_missing_returns` |
| State | `halostat_state_run_duration_seconds`, `halostat_state_states_total{result}`, `halostat_state_changes_total`, `halostat_state_compile_duration_seconds` |
| Pillar | `halostat_pillar_compile_duration_seconds`, `halostat_pillar_cache_hits_total`, `halostat_pillar_ext_failures_total{source}` |
| File server | `halostat_fileserver_requests_total{backend,code}`, `halostat_fileserver_bytes_total`, `halostat_gitfs_fetch_duration_seconds`, `halostat_gitfs_signature_failures_total` |
| Event bus | `halostat_events_published_total{tag_prefix}`, `halostat_event_subscriber_lag_seconds`, `halostat_events_dropped_total{reason}` |
| Reactor | `halostat_reactor_queue_depth`, `halostat_reactor_dropped_total`, `halostat_reactor_duration_seconds{tag_prefix}` |
| Beacons | `halostat_beacon_events_total{beacon}`, `halostat_beacon_dropped_total{beacon}` |
| Authorization | `halostat_authz_decisions_total{result}`, `halostat_auth_attempts_total{method,result}` |
| Extensions | `halostat_ext_invocations_total{name,result}`, `halostat_ext_duration_seconds{name}`, `halostat_ext_timeouts_total{name}` |
| Build | `halostat_build_info{version,commit,go_version,fips}` |
| Process | `process_resident_memory_bytes{component}`, `process_open_fds{component}`, `process_max_fds{component}`, `process_cpu_seconds_total{component}`, `process_start_time_seconds{component}`, `go_goroutines{component}`, `go_threads{component}`, `go_memstats_sys_bytes{component}`, `go_memstats_heap_inuse_bytes{component}`, `go_memstats_heap_released_bytes{component}` |

Every bounded queue and every drop path in this specification has a corresponding counter. That is
the rule that makes the backpressure design auditable rather than aspirational.

The Process family keeps the names Prometheus client libraries use, so that existing dashboards and
alerts for Go services read it, with a `component` label because halostat-api merges the hub's
exposition into its own. A process family is exported only on a platform where it can be read; one
that cannot be read is absent, not zero.

### 26.3 Tracing

W3C Trace Context propagation, with a span per job, per state, and per file transfer, exported in
OTLP over HTTP with JSON encoding — which is a documented protobuf-equivalent JSON schema over HTTP
and needs no OpenTelemetry SDK. Tracing is off by default and sampled when on.

### 26.4 Diagnostics

`halostat-node doctor`, `halostat-hub doctor` and `halostat-api doctor` check configuration validity,
clock skew against the
hub, certificate validity and expiry, connectivity, file server reachability, pillar compilation,
quiesce, disk space, queue depths, extension signatures, state signatures, module verification, evidence chain, FIPS mode consistency, render isolation, and state directories,
and print a pass or fail per check with a remediation line.
Each command runs the subset that applies to it: a check that does not apply to the role is not run
at all rather than skipped. `halostat-api` holds three certificates — the one it presents to callers, with an
ML-DSA-87 one beside it when `tls_cert_mldsa87` is set, the operator certificate it presents to the
hub, and the CA it verifies the hub with — and until it had a `doctor` nothing checked any of them, because they are named in its configuration and not in
the hub's. Most operational tickets on a Salt estate are one of these
checks, and making them a single command is worth more than it appears.

### 26.5 Profiling

The hub and the node agent serve Go's runtime profiles — CPU, heap, goroutines, mutex and block
contention, and execution traces, through the standard library's `net/http/pprof` handlers — when
`debug_socket` names a path. It is off by default. The endpoint is a Unix socket of mode 600, not a
port, so that only the serving account and root can open it: a goroutine dump carries the requests in flight, which
is more than the metrics exposition says, and that is served only behind a certificate. The socket is
bound in a private directory and made 600 before it is renamed into place, so it is never
connectable by another account. `debug_mutex_fraction` and `debug_block_rate` turn on the mutex and
block profiles, which are empty without them; either one without `debug_socket` stops the hub at
startup. A node does not stop over a diagnostic setting, because its configuration arrives from the
hub and a node that will not start is one no highstate can reach to take the setting out: it logs a
warning, does not apply the rates, and runs; a `debug_socket` it cannot bind is reported the same
way and not served. A node serves the socket from `halostat-node connect` for as long as the agent
runs, and removes it on the way out; a one-shot `halostat-node call` has none. It is not built on
Windows, where the socket's mode is not what decides who may open it. The API has no profiling
endpoint.

## 27. Packaging and platforms

### 27.1 Support tiers

| Tier | Platforms | Meaning |
|---|---|---|
| 1 | Ubuntu 22.04, 24.04, 26.04; Debian 12, 13; RHEL, Rocky, Alma 8 and 9; Amazon Linux 2023; FreeBSD 14 and 15; Windows Server 2019, 2022, 2025; all on amd64 and arm64 | Full CI, functional tests, and packages |
| 2 | SUSE 15, Alpine 3.19 and later, macOS 14 and later on Apple silicon | Built and unit-tested; functional tests on a subset |
| 3 | OpenBSD, NetBSD, Solaris and illumos, Linux on riscv64, ppc64le, s390x | Compiles and is published as binaries only, with no packages; community-supported |

The hub and the API are supported on tier 1 Linux and FreeBSD. Nodes are supported on everything.

Windows stays node-only, decided by the owner on 2026-12-31. Both binaries build for Windows and
their unit suites run there, but a hub on Windows would have no unprivileged account to own its
files, no confinement for extensions, no lock on the job cache across processes, no clean stop
under the service manager, and gpg, gitfs and agentless runs that were never tried there. Supporting
it is a feature with its own work, not a matter of declaring it.

FreeBSD is tier 1 because it is where this project is developed: it has both CI legs, the unit
suite and the live suite, and `jail`, `pf`, UFS quotas, `sysrc` and the rc.d scripts are exercised
against the real tools on a real machine, several of them on no other platform at all. Both legs run
FreeBSD 15.1 only; FreeBSD 14 has been run in the lab, and in CI it runs the integration scenario
and nothing else. ZFS is not in that list: its
reading was checked on FreeBSD, and its writing has been run only on Linux. The tier is a statement
about what is tested, not about how many people run it.

Three honest qualifications. **CI covers part of tier 1, not all of it.** The unit suite runs on
Ubuntu 24.04, on Windows Server 2022 and on FreeBSD 15.1 in an emulated virtual machine, and the
live legs drive the modules on Debian 12, Rocky 9 and Alma 8 in containers, which run on the Ubuntu
runner's kernel. Every Linux tier 1 distribution, RHEL through its Universal Base Image, runs one
thing in a container: the integration scenario of section 31, on amd64 and on arm64. That is a
hub, its API, three nodes and an agentless target on one container's loopback, not the unit suite
or the live legs, and no init system. FreeBSD 14.5 and 15.1 run the same scenario in a virtual machine,
on amd64 under KVM and on arm64 translated by QEMU. Windows Server 2019 and 2025 have no CI.
**The architecture clause is a goal, not a description**: the unit suite and the live legs run on
amd64 only, arm64 runs the integration scenario on Linux and FreeBSD and the unit suite on macOS, and the only
arm64 machine this project has for a tier 1 platform is a single Ubuntu host. **Packages are
unbuilt for every tier 1 platform**, FreeBSD included; section 27.2 describes what a release will
carry. The release workflow verifies reproducibility and attests provenance for the binaries its two
builders agreed on, and keeps them and the per-platform archives briefly as a workflow artifact. On a
`v*` tag it publishes a GitHub release of the archives and their checksum manifest; a manual run
publishes nothing. Two tags have been cut, both published as pre-releases: `v0.1.0` on 2026-10-10 and
`v0.1.1` on 2026-10-12.

### 27.2 Artifacts

| Artifact | Contents |
|---|---|
| `.deb`, `.rpm` | Per binary: systemd unit, sysusers, tmpfiles, logrotate, the manual page, default configuration under `/etc/halostat/`, and a postinstall that creates the account and directories but does not start a service with a default configuration |
| `.msi` | Windows service registration, an event log source, and configuration under `%PROGRAMDATA%\Halostat` |
| `.pkg` | macOS with a launchd plist and the manual page |
| FreeBSD package | rc.d script and the manual page |
| Tarball | Static binaries plus example configuration and the manual pages, for air-gapped and container use. One per platform in section 27.1, tier 3 included: `halostat-<version>-<os>-<arch>.tar.gz`, or `.zip` for Windows, holding `LICENSE`, `EVIDENCE.md` (the evidence report), `bin/`, `examples/`, `handbook/` (the HTML Handbook, built from the same commit and checked against the code), `service/` (the rc.d scripts, the systemd units, and the node's OpenRC and sysvinit scripts) and `man/man5/`, `man/man7/` and `man/man8/` under a directory of the same name. Every entry's time is `SOURCE_DATE_EPOCH`, owner and group are 0 with no names, modes are 0755 for binaries, directories and the files git records as executable (the rc.d, OpenRC and sysvinit scripts) and 0644 otherwise, and entries are sorted, so two builders produce the same bytes. The `-fips` set of section 27.4 is a further archive per FIPS target, `halostat-<version>-linux-<arch>-fips.tar.gz`, with the same contents but `bin/` holding the `-fips` binaries; it is separate from the ordinary archive so that no one installs a FIPS binary by taking the wrong file |
| Container image | `FROM scratch` with the static binary, CA bundle, and time zone data. No shell, no package manager. Separate images per binary. |
| SBOM and provenance | Per artifact, section 4.3 |
| Manual pages | `halostat-node(8)`, `halostat-hub(8)` and `halostat-api(8)`, in mdoc. Section 8 because each command administers a machine and most need root. They are a deliverable in their own right and not only a package's contents: a machine built from source and installed with `make install` gets them and does not get `docs/`. Every subcommand appears in the page for its binary, held there by a test. |

**Which platforms get which artifacts.** Native packages — `.deb`, `.rpm`, `.msi`, `.pkg` and the
FreeBSD package — are built for tier 1 and tier 2 platforms only. Tier 3 platforms are published as
binaries, in the tarball and the checksum manifest, and get no package. A package is a promise
about install layout, service integration and upgrades on that platform. Tier 3 promises that the
code compiles and nothing more, and a package would be a promise nobody has tested. Decided
2026-09-25.

**This table specifies contents, not tooling.** What a `.deb` or a container image must *contain*
is a promise to whoever installs it; which program assembles it is an implementation choice, and
naming one here would freeze a decision that should stay open as better tools appear or the
constraints change. Section 4.3's requirements — reproducibility, no cgo, no network at build time,
an SBOM taken from the shipped binary, a signature and an attestation per artifact — bind whatever
is used, and are the part that is not negotiable.

### 27.3 Filesystem layout

| Path | Contents |
|---|---|
| `/etc/halostat/hub.yaml`, `node.yaml`, `api.yaml` | Primary configuration |
| `/etc/halostat/hub.d/`, `node.d/`, `api.d/` | Drop-in fragments, merged in lexical order |
| `/etc/halostat/pki/` | The root of the key material: `hub/` for the hub and the API (CA, hub and operator certificates, signer keys), `node/` for a node |
| `/etc/halostat/grains`, `grains.d/` | Static and executable grains |
| `/etc/halostat/policy.yaml` | RBAC policy |
| `/var/lib/halostat/` | The hub's and the API's durable state: job cache, events, key store, extension cache |
| `/var/cache/halostat/` | gitfs mirrors and the other caches of the hub (section 13.3); discardable |
| `/var/lib/halostat-node/` | The node's durable state: evidence, the signed-job replay record, the pillar cache, extension cache. Root's, apart from the hub's, because the node runs as root and trusts it and the hub runs as another account |
| `/var/cache/halostat-node/` | File server cache on the node; discardable |
| `/var/log/halostat/` | Logs when not using the journal |
| `/run/halostat/` | Sockets and PID files |
| `/srv/halostat/states/`, `/srv/halostat/pillar/` | Default state and pillar roots, with `/srv/salt` and `/srv/pillar` also read by default so an existing tree needs no move |

Every packaged file and directory has an explicit mode and owner. No file is created with a
mode derived from the process umask, which is a lesson recorded in the break-glass work in this
estate.

### 27.4 FIPS builds

A parallel artifact set, suffixed `-fips`, built with `GOFIPS140=v1.26.0` so that all cryptography
routes through the Go Cryptographic Module, and running with `GODEBUG=fips140=on` enforced by the
service unit. In FIPS mode: TLS is restricted to approved cipher suites and to key exchange whose
every part is approved, SecP384r1MLKEM1024, ML-KEM-1024 or P-384, on every listener of 25.3's
transport row (X25519 is not approved for key exchange, so X25519MLKEM768 is not offered; P-256 was
until DIVERGENCE 5.783); a connection halostat makes to a service it does not run, LDAP, OIDC, SMTP,
syslog, a webhook, a remote source, OTLP or AWS, offers the same three groups and so refuses a
server that offers none of them; AWS is reached at its `-fips` endpoints (`kms-fips`, `sts-fips`,
`secretsmanager-fips`, `s3-fips`), and where a region has none the request fails rather than
falling back, unless `AWS_USE_FIPS_ENDPOINT=false` says to use the standard one or an endpoint is
named; MD5 and SHA-1 are refused wherever an operator chooses the digest (`source_hash`,
`hashutil.md5` and `hashutil.sha1`, the `md5` and `sha1` filters) and TOTP, which needs HMAC-SHA-1,
is disabled; and `halostat-*-fips version` reports the module version and self-test status. Before
DIVERGENCE 5.796 this section said SHA-1 was unavailable, and it was available everywhere: the
outbound groups, the AWS endpoints and the digest refusals are that entry's. The two uses of
SHA-1 that a standard fixes stay (25.3). Ed25519 *is* available: FIPS 186-5 (2023) approves it for signatures, and the Go
Cryptographic Module certifies EdDSA, v1.0.0 (CMVP #5247) and v1.26.0 (CMVP #5581, CAVP A8028)
alike. ML-DSA-44, -65 and -87 are available as well, which they were not before DIVERGENCE 5.800:
v1.26.0 is the first certified module that has them (key generation, signing and verification,
pure and with an external μ, CAVP A8028), and v1.0.0's `crypto/mldsa` only returns an error. An earlier version of this section said
Ed25519 was unavailable, and the x509 module refused it on that word (DIVERGENCE 5.723). A FIPS peer
built on an older OpenSSL FIPS provider may still not accept an Ed25519 key. The
`fips_mode` grain reports the host's FIPS state, `fips_build`, `fips_enabled` and `fips_module`
report the binary's own, and a mismatch is a `doctor` warning.

**`fips140=on` is the one supported setting.** `on` refuses nothing by itself, which is why the
restrictions above are halostat's own (DIVERGENCE 1.10). `GODEBUG=fips140=only` refuses every
non-approved algorithm, by panicking, and so breaks the two uses of SHA-1 a standard fixes (25.3):
the API's WebSocket event stream and the `uuid` filter. `doctor`'s FIPS check warns when a process
runs `only`, and `make fips-test` runs the suite as the service units do, under `on`. Measured, and
decided, on 2026-12-10 (DIVERGENCE 5.809).

**What is certified is a snapshot of the module, not its version.** The security policy for v1.26.0
(CMVP #5581, section 11.1) names the source as `lib/fips140/v1.26.0-cd900eea.zip`, with SHA-256
`9d85129ac28dfceee1634777673d2f712557d16da31534e608dd36a507be2912`, and says a correctly built
binary shows `build GOFIPS140=v1.26.0-cd900eea` in `go version -m`. go1.27.5 is the first toolchain
that carries that snapshot; until DIVERGENCE 5.800 the pin was v1.0.0 (CMVP #5247),
`v1.0.0-c2097c7c.zip`, SHA-256 `daf3614e0406f67ae6323c902db3f953a1effb199142362a039e7526dfb9368b`. The build makes both of those
checks on every `-fips` artifact, native and cross-compiled, and refuses the set if either fails
(`tools/fipssnapshot`). The module version a binary reports cannot tell two snapshots apart: go1.27.4's
`GOFIPS140=v1.26.0` reports "module v1.26.0, self-tests passed" and is not the snapshot CMVP #5581
certifies. Moving the pin moves the version, the snapshot and the digest together, from the new
module's security policy, on a toolchain that carries that snapshot.

**The `-fips` set is Linux only, for now: `linux/amd64` and `linux/arm64`.** Linux is where a
kernel FIPS mode exists for the `fips_mode` grain to report and compare against the binary's own
mode, and it is where this estate's FIPS requirement lives. A `-fips` binary for FreeBSD, Windows
or macOS would still route its cryptography through the Go Cryptographic Module, but nobody has
assessed it on those platforms, and publishing one would imply that somebody had. Widening the set
is a change to this paragraph and to `FIPS_TARGETS` in the Makefile, which a test holds together.
Every release carries the set as one archive per target, with its own SBOM, listed in `SHA256SUMS`, attested and signed like the rest (`make dist` builds it with `make fips-cross`).
Decided 2026-09-25.

The older `boringcrypto` route is superseded by the native module and is not used here. It required
cgo, which section 4.3 forbids outright.

### 27.5 Configuration compatibility

`halostat-node serve --config /etc/salt/minion` reads a Salt minion configuration file, applies the
key mapping from section 2.3 and section 28.3, reports every key it ignored and every key it
translated, and runs. The same holds for a Salt master configuration. This means the first step of a
migration does not require rewriting configuration management for the configuration management.

## 28. Compatibility with Salt

### 28.1 Support levels

| Level | Meaning |
|---|---|
| **Full** | Behaviour matches Salt, including edge cases, and is covered by a differential test |
| **Subset** | Common cases match; specific documented cases differ |
| **Bridged** | Available through an out-of-process extension |
| **Changed** | Deliberately different, with a compatibility switch |
| **Dropped** | Not available, migration required |

### 28.2 Matrix

| Area | Level | Notes |
|---|---|---|
| SLS state syntax and structure | Full | Section 11 |
| Requisites, all forms including `prereq` and `listen` | Full | Section 11.3, 11.5 |
| State ordering and `order` | Full | Section 11.4 |
| `include`, `extend`, `exclude` | Full | |
| State return schema and key format | Full | Section 11.8 |
| Top file and environments | Full | |
| Pillar, top file, merge strategies | Full | Section 12 |
| YAML dialect | Subset | Section 10.1.2 lists rejections. Duplicate keys and Python tags become errors. |
| Jinja templating | Subset | Section 10.2. Undefined is strict by default. Python-importing constructs are unavailable. |
| Salt Jinja filters | Subset | Section 10.2.4 names what ships and what does not |
| `py`, `pydsl`, `pyobjects`, `mako`, `stateconf`, `yamlex` renderers | Dropped | The `exec` renderer bridge of section 10.3 is the migration path; it is not built, so there is no migration path in this build |
| Targeting: glob, list, regex, grain, pillar, subnet, nodegroup, compound | Full | RE2 semantics for regex |
| Targeting: SECO range | Dropped | |
| Remote execution, batching, async, job cache | Full | Batching moves hub-side, which is an improvement |
| CLI argument YAML coercion | Changed | Section 9.2, `--legacy-arg-parse` |
| `cmd.run` shell by default | Full | Section 15.2; `cmd_default_shell: false` is the hardened opt-out |
| Grains, core set | Full | Section 14.1 |
| Custom grains from Python `_grains/` | Bridged | Executable grains directory covers most cases |
| Execution modules | Subset | Section 15. About 130 modules named across sections 15.2 to 15.4, plus the Extended set, against Salt's roughly 400, covering the mainstream estate. |
| State modules | Subset | Section 15.5 |
| `_modules/`, `_states/` in the file server | Changed | Section 24. Signed, pinned, out of process. |
| Beacons | Subset | Section 16.2 names the inventory and the drops |
| Event bus, tags, `event.send` | Subset | New tag root with a mapping table and a compatibility emitter. Node event tags are restricted. |
| Reactors | Full syntax, Changed execution | Section 18. Concurrent, bounded, authorized. |
| Orchestration | Full, plus resume | Section 19.1 |
| Runners | Subset | Section 19.2 |
| Wheel | Subset, Changed | Write functions off by default |
| Mine | Full | |
| Peer and `peer_run` | Changed | Expressed in RBAC, deny by default |
| Scheduler | Full | Section 20.1, with a documented cron subset |
| File server `roots` | Full | |
| gitfs | Subset, plus signature verification | Via the `git` binary |
| s3fs | Full | In-house SigV4 |
| azurefs, svnfs, hgfs | Dropped | |
| Returners | Subset, rest Bridged | Section 20.3 |
| `salt-ssh` | Subset, more reliable | Section 21 |
| `salt-api` | Subset, hardened | Section 22 |
| eauth: pam | Dropped | PAM needs cgo. Use OIDC, LDAP, or local accounts. This is the one authentication regression and it is deliberate. |
| eauth: ldap, file, rest, sharedsecret | Full or Subset | Sections 23.2 to 23.4 |
| eauth: OIDC | New | |
| `publisher_acl`, `external_auth` ACL | Changed | One RBAC grammar, deny by default |
| Salt Python API | Dropped | Use the HTTP API |
| Salt Cloud | Dropped | Use Terraform, which this estate already uses |
| Salt Virt, proxy minions for network devices, `napalm`, vendor cloud modules | Dropped | |
| Syndic | Changed | Relay, with a durable spool |
| ZeroMQ transport, Salt message envelope | Dropped | Section 6 |
| msgpack wire format | Dropped | JSON, section 6.4 |

### 28.3 The configuration compatibility shim

One module maps Salt configuration keys to Halostat keys. It is a table, it is generated into
documentation, it emits one warning per translated key per process start, and it carries a removal
date. Notable mappings:

| Salt key | Halostat key |
|---|---|
| `master` | `hub` |
| `master_port` | `hub_port` |
| `master_finger` | `hub_fingerprint` |
| `id` | `node_id` |
| `minion_id_*` | `node_id_*` |
| `auto_accept` | Refused. Section 7.3 requires `enrollment_mode: token` or `attested` with an explicit configuration. |
| `state_whitelist`, `state_blacklist` | `state_allowlist`, `state_denylist` |
| `gitfs_saltenv_whitelist`, `..._blacklist` | `gitfs_env_allowlist`, `..._denylist` |
| `saltenv`, `pillarenv` | `env`, `pillarenv`. `saltenv` remains a permanent alias in templates and targeting. |
| `file_roots`, `pillar_roots` | Unchanged |
| `publisher_acl`, `external_auth`, `peer`, `peer_run` | Not translated. Kept under `legacy_acl`, which nothing reads and which grants nothing, with a warning per key saying the RBAC policy of section 23.5 is written by hand. Salt's regex targets and `.*` grants -- which here would include `cmd.run` -- differ enough that a mechanical translation would be a new claim rather than a translation. |

`auto_accept` being refused rather than translated is the one place the shim declines to be helpful,
because silently reproducing it would undo section 7.3.

### 28.4 Migration of unsupported renderers

A `py` renderer SLS file returns a Python dictionary. The migration paths, in order of preference:
rewrite as `jinja|yaml`, which covers most cases since most `py` renderers exist to do a loop or a
lookup that Jinja can express; move the logic into a bridged module and call it from Jinja; or keep
it as a bridged `exec` renderer if the site has Python available on the hub and accepts the
dependency at that boundary only.

### 28.5 The migration tool

`halostat-hub migrate <salt-tree>` produces a report, not a rewritten tree, because a tool that
silently rewrites a production state tree is not trustworthy.

| Check | Output |
|---|---|
| Renderer inventory | Every file's renderer line, with unsupported renderers listed by path |
| Module usage | Every `module.function` referenced in state and in `salt[...]` calls, marked Core, Platform, Extended, Bridged, or Dropped |
| Regex constructs | Every pattern using a construct RE2 lacks, with file and line. Section 10.4. |
| YAML issues | Duplicate keys, Python tags, YAML 1.1 boolean coercions, tab indentation |
| Undefined references | Every name that would fail under strict undefined, with file and line |
| `_modules/` and friends | Every custom Python module, with its function signatures, plus a generated Go bridge skeleton |
| Pillar grain targeting | Every pillar top entry targeting an untrusted grain, so section 12.4 can be configured deliberately |
| Configuration | Key-by-key translation with an unmapped list |
| ACL | `publisher_acl`, `external_auth`, `peer`, and `peer_run` each reported as not translated, needing the RBAC policy written by hand. No draft policy is generated. |
| Effort estimate | A count by category, so a migration can be scoped before it is committed to |

The report is machine-readable JSON plus a rendered summary, and it is intended to be run in CI
against the existing Salt tree from day one of the project, so the compatibility target is measured
continuously rather than guessed.

### 28.6 Coexistence

A node may run `salt-minion` and `halostat-node` at the same time, against the same state tree, with
`halostat-node` in a read-only posture: `state.apply test=True` only, enforced by a node-level
configuration switch. This is the recommended migration pattern. Divergence between the Salt result
and the Halostat result for the same tree on the same host is the acceptance signal, and
`halostat-hub runner survey.diff jid=<jid>` over a fleet's job turns that comparison into a number.

## 29. Non-goals

Stated so that scope arguments have a reference.

- Not a Salt fork and not wire-compatible with Salt. A Halostat hub does not serve a Salt minion and a
  Salt master does not serve a Halostat node.
- Not a Python-compatible runtime. There is no path by which arbitrary Python from a Salt estate runs
  here.
- Not an Ansible, Puppet, or Chef replacement, and not a Terraform replacement. Infrastructure
  provisioning stays in Terraform, which this estate already standardizes on.
- Not a general-purpose remote shell. `cmd.run` exists and is deliberately harder to grant than
  everything else.
- Not a monitoring system. Beacons feed reactors; metrics feed Prometheus. There is no dashboard.
- Not a secret manager. The `crypt` renderer and the Vault bridge exist; the system of record for
  secrets is elsewhere.
- Not a container orchestrator.
- No web UI in scope for the versions this document covers.

## 30. Performance targets

Targets, with the measurement method, so they can be tested rather than asserted.

| Metric | Target | Method |
|---|---|---|
| Nodes per hub | 20,000 connected, 25,000 hard limit | Simulated node harness on one 16-core hub |
| Nodes per estate with relays | 100,000 | Two relay tiers |
| `test.ping` to 10,000 nodes | 95% of returns within 10 s | Harness |
| `state.apply` dispatch to 10,000 nodes | Full dispatch within 30 s | Harness |
| Highstate compile, 500 states, 50 SLS files, heavy Jinja | Under 2 s on the node | Benchmark against a representative tree |
| Pillar compile, 200 pillar SLS | Under 500 ms on the hub, cold; under 5 ms cached | Benchmark |
| Hub memory at 20,000 nodes | Under 4 GiB resident | Harness |
| Node memory, idle with 10 beacons | Under 40 MiB resident | Long-running soak |
| Node CPU, idle | Under 0.5% of one core | Soak |
| Reactor throughput | 5,000 events per second sustained, with bounded queue behaviour beyond it | Harness |
| File server throughput | Saturate a 10 Gb link on `roots` with a warm page cache | Harness |
| Cold start to first highstate | Under 15 s including enrollment | Integration test |

For reference, a Salt master is generally held to around 5,000 minions with a substantial tuning
effort, its reactor is a known serialization point, and its highstate compile time on a large tree
is measured in tens of seconds. The targets above are set to be a clear improvement, not a marginal
one, because the transport and the compiler are being rewritten anyway.

## 31. Testing and validation

| Layer | Requirement |
|---|---|
| Unit | Every package. The YAML parser, the template engine, the state compiler, and the targeting matcher are held to branch coverage above 90%, because they are the correctness core. |
| Conformance, YAML | The parser runs against the YAML test suite, with the expected-failure set for the constructs section 10.1.2 rejects recorded explicitly rather than skipped silently. |
| Conformance, templates | A corpus of Jinja templates with expected output, including the Jinja project's own test cases where they apply to the supported subset. |
| Differential, against Salt | The primary correctness gate. A corpus of real SLS and pillar trees from this estate is compiled by both Salt and Halostat, and the low state, the pillar, and the state results are compared. A difference is a defect in one of them, and which one is a decision that gets recorded. |
| Differential, version comparison | `pkg.version_cmp` against `dpkg --compare-versions` and RPM's comparison over a generated corpus. |
| Conformance, state modules | Every state module passes a shared harness asserting the test-mode contract of section 11.6, idempotence on a second run, and correct `changes` reporting. |
| Property | Path containment never escapes a root; the compiler's topological sort is stable; requisite resolution terminates; the YAML parser never panics; targeting is monotonic under grain addition. |
| Fuzz | Continuous fuzzing of the YAML parser, the template lexer and parser, the compound target parser, the wire message decoder, the cron parser, the roster parser, and the bridge protocol decoder. A panic is a release blocker. |
| Integration | Containerized hub plus nodes across every tier 1 platform, exercising enrollment, highstate, pillar, beacons, reactors, orchestration, agentless mode, and the API. |
| Scale | The simulated node harness for section 30, run on hosts raised for it rather than in the release pipeline, after any change that could move one of its rows. Each run is recorded in `docs/DIVERGENCE.md` with the commit, the hosts, and what it did not cover, and a row counts as met only as far as a recorded run shows. A release does not wait on it. |
| Upgrade | Hub at version N with nodes at N-1 and N+1; state and job cache format migration; certificate rotation across an upgrade. |
| Chaos | Hub restart mid-job, network partition, disk full, clock skew, certificate expiry mid-run, extension hang, event bus at retention limit, reactor queue overflow. Each has a defined, tested, documented behaviour. |
| Security | Static analysis, `govulncheck`, the import checks of section 25.3, a build-time assertion that the dependency graph matches section 4.2, and an external review of the transport, the enrollment flow, the RBAC evaluator, and the sandbox before 1.0. |
| Reproducibility | Two independent builders per tag must produce identical digests. |

## 32. Delivery phases

Sequenced so that each phase is independently useful and the highest-priority features land first.

| Phase | Contents | Exit criterion |
|---|---|---|
| **0. Foundations** | Repository, build and release pipeline with section 4.3 controls in place from the first commit, dependency assertion in CI, the YAML parser, the template engine, the ordered data model, the module signature system, the configuration loader with the compatibility shim, the migration tool's report skeleton | The migration tool produces a report against this estate's real Salt tree, and the YAML and template conformance suites pass |
| **1. Local state and pillar** | `halostat-node` standalone: local file roots and pillar roots, the state compiler with all requisites, Core execution and state modules for Linux, grains, `--local` operation, `test=True` conformance harness | A representative production SLS tree applies correctly with `halostat-node call state.apply --local`, and differential testing against Salt shows no unexplained difference |
| **2. Hub, transport, enrollment** | `halostat-hub`: transport, enrollment CA, targeting, remote execution, job cache, file server `roots`, hub-side pillar compilation, RBAC, the event bus | A fleet is enrolled and a highstate is driven from the hub against it |
| **3. The automation loop** | Beacons, the node scheduler, reactors with the section 18.2 execution model, orchestration with resume, runners, the mine | The estate's existing reactor and orchestration workloads run |
| **4. API and integration** | `halostat-api`, OIDC, LDAP, local accounts, webhooks, SSE and WebSocket events, returners, the bridge protocol and its sandbox, reference bridges | The estate's automation and CI integrations are ported |
| **5. Breadth** | gitfs with signature verification, s3fs, Windows and macOS node parity, agentless mode, relays, Extended modules, the FIPS artifact set | Tier 1 platform matrix is green and the FIPS build passes its self-tests |
| **6. Hardening to 1.0** | Scale harness against the section 30 targets, chaos suite, external security review, detached job signing, signed state trees, the backtracking regex engine, documentation | Targets met, review findings closed, migration report shows zero blocking items for the estate |

Phases 1 and 2 are the point of the project. A `halostat-node` that correctly compiles and applies this
estate's existing state and pillar, with nothing else, is already worth shipping, because it can be
validated against Salt in place under section 28.6 before any hub exists.

## 33. Open questions

Recorded rather than resolved, because each needs a decision from someone other than the author.

1. ~~**Project name.**~~ **Answered 2026-12-30: Halostat**, replacing the provisional Halite, whose
   name is a registered mark for software and had been the name of Salt's own web interface. A
   knockout search of the USPTO and TMview registers and the package registries was done for the
   new name the same day; it is not legal clearance.
2. **Compatibility horizon.** How long does the section 28.3 shim live? A date is needed, because a
   shim without a removal date is permanent. **Partly answered 2026-12-31:** the date is set once
   post-quantum TLS is available across the tier 1 platforms, and not before. The trigger is decided;
   the date is still open.
3. ~~**The `cmd.run` default.**~~ **Answered 2026-09-14: follow Salt.** Section 15.2 inverted
   Salt's shell default, and the inversion broke existing states in a way a migration could not
   absorb — an estate's `cmd.run` call sites are all shell lines, and reading them as program names
   fails loudly at best and, where a program of that name exists, quietly runs the wrong one. The
   default is Salt's, and `cmd_default_shell: false` is the hardened setting an estate moves to once
   its call sites are quoted or converted to `name` plus `args`. The security argument for the
   inversion was not wrong and is not withdrawn; what changed is which way round the default and the
   opt-in sit.
4. **Strict undefined.** Section 10.2.6 defaults to strict. Confirm the estate is willing to fix the
   warnings, since permissive-forever means inheriting Salt's silent failures.
5. **PAM authentication.** Dropping PAM means no local Unix account authentication for the API
   without cgo. Confirm OIDC and LDAP cover every operator path, including break-glass, or accept a
   bridged PAM helper as the exception.
6. **Detached job signing.** Section 25.6 is optional. Is it required for production, and if so for
   which function classes?
7. **`golang.org/x/sys`.** Section 4.2 admits two modules, `golang.org/x/sys` and
   `golang.org/x/term`. Confirm the `x/sys` exception, or accept
   hand-written syscall bindings per platform and the maintenance that implies.
8. ~~**The regex gap.**~~ **Answered 2026-12-31: a 1.0 requirement.** Section 10.4 defers the
   backtracking engine to phase 6, and it stays there: it is not moved after 1.0, whatever the
   migration report counts.
9. ~~**Windows scope.**~~ **Answered 2026-12-31: the section 15.3 Windows set is required for 1.0**,
   as are the section 27.2 packages.
