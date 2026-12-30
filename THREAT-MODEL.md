# Threat model: halostat
<!-- threat-model-format: 1 -->

## System
Salt reimplemented in Go: `halostat-hub` (control plane, CA, pillar, file server, events, reactor),
`halostat-node` (root agent per host), `halostat-api` (REST/SSE/WebSocket/webhooks; separate unprivileged
client of the hub), bridged extensions (`cmd/halostat-ext-*`). Nodes dial the hub over mutual TLS 1.3 on
one port (SPEC 5.1). Manages a production fleet as root; FreeBSD is tier 1 (SPEC 27.1). Does not ship:
`*_test.go`, `internal/{chaos,perf,saltdiff,specaudit,docsaudit,buildpolicy}`, `contrib/`, `docs/`,
`tools/` (release tooling only, S10). Hub port reachable from all node networks; API reached by
operators and webhook senders, optional reverse proxy (docs/handbook/32-install-api.md); neither
internet-facing; single-tenant. Defaults: `manual` enrollment (SPEC 7.3),
`render_sandbox` off (SPEC 25.4), job and state signing off (SPEC 25.6, 25.8).

## Principals
- P1 Unauthenticated network peer. Controls: TLS ClientHello, `POST /v1/enroll` body and CSR on the hub;
  `/v1/login*` and `/v1/hook/{path}` on the API. Trusted for: creating a pending enrollment record.
- P2 Webhook sender with a per-path HMAC secret, bearer token or client cert. Controls: hook body and
  headers. Trusted for: an event under `halostat/hook/{path}`.
- P3 Enrolled node, possibly compromised. Controls: grains, returns, events, mine data, evidence heads,
  file and pillar requests, renewal CSRs. Trusted for: its own pillar, the served tree, facts about itself.
- P4 Relay (`--relay`, own certificate). Controls: traffic proxied for its nodes. Trusted for: proxying
  for those nodes only (SPEC 23.1).
- P5 API token holder (local account, LDAP, OIDC). Controls: target, function, args, client type,
  orchestration, pillar reads. Trusted for: what RBAC grants its frozen role set.
- P6 Operator certificate on the hub port (CLI, and `halostat-api` itself). Controls: submissions, runner
  calls, delegation claims. Trusted for: what RBAC grants that principal.
- P7 State/pillar tree author (`file_roots`, `pillar_roots`, gitfs, S3). Controls: SLS, templates, files,
  pillar tops. Trusted for: node configuration; not code execution on the hub (SPEC 25.5).
- P8 Hub host and operator, possibly compromised. Controls: jobs, served tree, pillar. Trusted for:
  everything that job, state and extension signing and node evidence do not deny it (SPEC 25.1).
- P9 Extension, job and tree signers; release maintainers. Trusted for: code that runs as root on nodes.

## Assets
- A1 Root on every managed node. A2 Per-node pillar secrets; one node must not read another's.
- A3 Enrollment CA keys (P-384, ML-DSA-87) and hub serving key: impersonate the hub, mint identities.
- A4 Operator credentials: API tokens, password hashes, operator certs, job-signing keys.
- A5 The hub host (holds A2, A3). A6 Audit integrity: decision log, node evidence chain, anchor receipts.
- A7 Release artifacts and provenance: what every fleet installs as root.

## Wanted
- W1 A peer without a valid, unrevoked certificate reaches hub application code other than health and
  enrollment, or enrollment issues a certificate without an operator decision or a valid token. Where: S1.
- W2 A node obtains another node's pillar, or forges a grain or attribute to match a pillar top entry.
  Where: S4, S1. Why: A2.
- W3 A node or webhook sender causes jobs on other nodes: events and reactors, mine, returns or relay
  traffic impersonating another node. Where: S1, S7, S3.
- W4 RBAC bypass: a principal runs a function, target, argument, runner or pillar read its roles do not
  grant, including `arbitrary_code` via wildcard. Where: S2, S3.
- W5 File server traversal or symlink escape, or a tree/pillar author reaching command execution on the
  hub through rendering. Where: S5, S4, S6. Why: CVE-2020-11652, SPEC 25.5.
- W6 A node accepts a replayed or expired job, an unsigned or wrongly signed job or tree under the
  signature requirements, or an unsigned, unpinned or tampered extension. Where: S8, S5, S9.
- W7 Unsafe parsing of node- or author-controlled data: YAML object construction, template resource
  exhaustion, allocation before a limit. Where: S6, S1.
- W8 A release artifact differs from what both builders agreed, or an unpinned action or dependency
  enters the release path. Where: S10.

## Not wanted
- N1 Defects that need the hub and a node compromised together, or that rewrite node evidence written
  after the last report the hub accepted. Reason: outside the stated guarantee. Source: SPEC.md 25.7.
- N2 A compromised hub steering a signed state through pillar values; agentless mode not covered by
  signed state content. Reason: outside the stated guarantee. Source: SPEC.md 25.8.

## Validation
- V1 A finding names the principal, the request or file it controls, and the path from entry point to
  sink with file and symbol per step; an authz finding names the rule that should refuse it.
- V2 A platform-sensitive finding (sandbox, modes, identity) names the platform; FreeBSD behaviour is not
  inferred from a Linux shell, and a fix's test must fail when the fix is reverted. Source: CLAUDE.md.
- V3 Check with `go test -count=1 ./internal/<pkg>/...` (`GOFLAGS=-mod=vendor GOPROXY=off`) or
  `make check`; live tests need `HALOSTAT_SYSTEM_LIVE=1` and root, and a skip is not a pass. Fuzz targets:
  `internal/yaml`, `internal/template`, `internal/target`, `internal/rendersandbox`.

## Surfaces
### S1 Hub node transport and enrollment
- paths: `internal/hub/server.go`, `internal/hub/listen.go`, `internal/hub/subscribe.go`,
  `internal/hub/jobs.go`, `internal/hub/grains.go`, `internal/hub/anchors.go`, `internal/hub/relay.go`,
  `internal/hub/enrolllimit.go`, `internal/hub/connlimit.go`, `internal/hub/returnscrub.go`,
  `internal/transport/**`, `internal/keystore/**`, `internal/pki/**`, `internal/renewal/**`,
  `internal/relay/**`, `cmd/halostat-hub/**`
- reached by: P1, P3, P4
- input: TLS handshake, enrollment CSR and token, renewal CSR, returns, grains, evidence heads, relay data.
- invariants:
  - I1 The hub listener is TLS 1.3 only with ALPN `halite/1`, client certs verified if given, and
    revoked serials refused at handshake. Enforced: `internal/transport/tls.go` `ServerConfig`,
    `verifyNotRevoked`.
  - I2 Every route except `GET /v1/health` and `POST /v1/enroll` is wrapped in `authenticated` or
    `operator`, which read the node or operator identity from the certificate and re-check the
    denylist per request. Enforced: `internal/hub/server.go` `Handler`, `authenticated`, `operator`;
    held by `internal/hub/anonymous_test.go`.
  - I3 A node's identity is the certificate's URI SAN, never a body field; a body naming another node
    is refused (relays excepted by `relayMayReturn`). Enforced: `internal/pki/pki.go` `NodeIDFromCert`;
    `internal/hub/jobs.go` `returned`; `internal/hub/pillar.go` `pillarFor`.
  - I4 Enrollment bounds body, read time, CSR size, pending count and per-source rate; a token is
    stored as a digest, scoped by node glob and CIDR, TTL-bound, and spent once.
    Enforced: `internal/hub/server.go` `enroll`; `internal/keystore/authority.go` `checkCSRSize`,
    `roomForPending`, `TokenAdmits`; `internal/keystore/token.go` `SpendToken`, `refuses`.
  - I5 Issuance happens only via operator `Accept`, a spent token, or `Renew` on a live certificate,
    and only for P-384 keys. Enforced: `internal/keystore/authority.go` `Accept`, `enroll`, `issue`,
    `Renew`.
- sinks: certificate issuance by the CA key; job queue; event bus; anchor store; node cache.

### S2 Hub operator routes and RBAC
- paths: `internal/hub/jobs.go`, `internal/hub/runner*.go`, `internal/hub/delegation.go`,
  `internal/hub/dispatch.go`, `internal/hub/batch.go`, `internal/hub/orch*.go`,
  `internal/hub/queue.go`, `internal/policy/**`, `internal/target/**`, `internal/orchplan/**`
- reached by: P6, P5 (through `halostat-api`), P8
- input: target expression and kind, function, args, kwargs, runner name, delegation claim.
- invariants:
  - I6 Every job submission, job read, resume and kill is decided by `Policy.Authorize` with the
    target kind, and the decision is logged. Enforced: `internal/hub/jobs.go` `submit`, `jobStatus`;
    `internal/policy/policy.go` `Authorize`, `AuthorizeAs`, `targetCovered`.
  - I7 A wildcard grant never covers a function that declares `arbitrary_code`. Enforced:
    `internal/policy/policy.go` `wildcardGrants`, `UseCatalog`.
  - I8 Acting for another operator needs an `ActFor` grant, and the hub judges both the caller and the
    operator named. Enforced: `internal/hub/delegation.go` `checkDelegation`, `authorizeFor`;
    `internal/policy/policy.go` `MayActFor`.
- sinks: `Dispatch` to nodes (A1); runner execution on the hub.

### S3 HTTP API and webhooks
- paths: `internal/api/**`, `internal/apitoken/**`, `internal/account/**`, `internal/ldap/**`,
  `internal/oidc/**`, `internal/websocket/**`, `internal/ratelimit/**`, `cmd/halostat-api/**`
- reached by: P1, P2, P5
- input: credentials, OIDC callbacks, bearer tokens, job and orchestration requests, hook bodies.
- invariants:
  - I9 Every API route but health, readiness, login and hook requires a bearer token from the
    `Authorization` header only, redeemed against its digest, expiry and bound source. Enforced:
    `internal/api/server.go` `authenticated`, `bearer`.
  - I10 Each operation is authorized against the role set frozen in the token; compiled pillar needs
    `pillar.show_pillar`. Enforced: `internal/api/authorize.go` `authorize`; `internal/api/nodes.go`
    (pillar handler).
  - I11 A hook verifies HMAC-SHA-256 over timestamp and raw body with a constant-time compare before
    parsing, and rejects replays via a nonce reservation; or verifies a client certificate.
    Enforced: `internal/api/hook.go` `authenticateHook`, `verifySignature`, `reserve`,
    `verifiedClient`.
  - I12 Failed logins are throttled per source and name without revealing which names exist.
    Enforced: `internal/api/auth.go` `loginThrottled`, `loginFailed`; `internal/api/loginlimit.go`.
- sinks: hub submissions on the API's operator certificate; event bus `halostat/hook/*`.

### S4 Pillar compilation
- paths: `internal/pillar/**`, `internal/hub/pillar.go`, `internal/extpillar/**`,
  `internal/pillarstore/**`, `cmd/halostat-hub/pillaropts.go`
- reached by: P3 (grains, env), P7 (pillar tree), P8
- input: node grains and requested environment; pillar top files and SLS.
- invariants:
  - I13 Pillar is compiled for the certificate's node ID only. Enforced: `internal/hub/pillar.go`
    `pillarFor`, `compilePillar`.
  - I14 Top targeting sees only `pillar_trusted_grains` plus hub-held `node:` attributes; pillar (I@,
    J@) and address (S@, ipcidr) terms are refused. Enforced: `internal/pillar/pillar.go`
    `targetNode`, `trusted`, `checkTargetIsPermitted`.
  - I15 A compile error is logged on the hub, not returned to the node. Enforced: `internal/hub/pillar.go` `pillarFor`.
  - I16 The node's last-known-good pillar is sealed with AES-256-GCM under a key from the node key, with
    AAD bound to environment. Enforced: `internal/pillarstore/pillarstore.go` `aead`, `additional`.
- sinks: secrets in responses; template dispatch on the hub (`exec.TemplateDispatcher`).

### S5 File server and state tree sources
- paths: `internal/fileserver/**`, `internal/hub/files.go`, `internal/gitfs/**`, `internal/s3fs/**`,
  `internal/treesign/**`
- reached by: P3, P7, P8
- input: `{env}/{path}` from nodes; tree contents, git refs, S3 objects, tree manifests.
- invariants:
  - I17 A requested path is cleaned, rejected if ignored, and resolved inside a root after symlink
    resolution; escape returns `ErrOutsideRoot`. Enforced: `internal/fileserver/roots.go` `Resolve`,
    `containedPath`, `within`.
  - I18 Under `require_state_signature`, a node reads only files named by a signed, unexpired,
    non-rolled-back manifest and whose bodies hash to it. Enforced: `internal/fileserver/signed.go`,
    `internal/fileserver/fetch_signed.go`; `cmd/halostat-node/statesignature.go`.
  - I19 gitfs verifies ref signatures on the hub when configured. Enforced: `internal/gitfs/git.go`
    `verify`; `internal/gitfs/backend.go` `reverify`.
- sinks: file bytes delivered to root nodes.

### S6 Rendering: YAML, templates, render sandbox
- paths: `internal/yaml/**`, `internal/template/**`, `internal/render/**`, `internal/rendersandbox/**`,
  `internal/regexcompat/**`, `internal/value/**`
- reached by: P7, P3 (grains in context), P8
- input: SLS, templates, pillar SLS, reactor SLS.
- invariants:
  - I20 Templates reach modules only through a `Dispatcher`; reaction and orchestration templates get
    none. Enforced: `internal/template/runtime.go` `Dispatcher`; `internal/hub/reaction.go`
    `renderReaction`.
  - I21 With `render_sandbox_require` set, every render is refused unless the child reports each listed
    control. Enforced: `internal/rendersandbox/require.go` `unmet`, `refuseUnmet`.
- sinks: low state fed to root module execution; hub-side module calls from pillar templates.

### S7 Events, reactor, mine
- paths: `internal/hub/events.go`, `internal/hub/eventreturn.go`, `internal/hub/reactor*.go`,
  `internal/hub/reaction.go`, `internal/hub/mine.go`, `internal/eventbus/**`, `internal/beacon/**`
- reached by: P3, P2, P7 (reactor SLS)
- input: node event tag and data; hook events; mine publish and query.
- invariants:
  - I22 A node event is placed under `halostat/node/<cert id>/` or `halostat/beacon/<cert id>/`, never a hub
    tag, and is rate-limited per node. Enforced: `internal/hub/events.go` `nodeEventTag`,
    `allowNodeEvent`.
  - I23 A reaction dispatches as its configured principal through RBAC; no principal means no grant.
    Enforced: `internal/hub/reaction.go` (`DispatchAs` calls); `internal/hub/runners_fleet.go`
    `DispatchAs`; `internal/hub/reactor_config.go`.
  - I24 A mine read is authorized by policy and per-entry peer rules. Enforced:
    `internal/hub/mine.go` `mineFetch`, `mineAllows`.
- sinks: job dispatch from reactions; mine data to other nodes.

### S8 Node job admission and execution
- paths: `cmd/halostat-node/**`, `internal/job/**`, `internal/jobsign/**`, `internal/exec/**`,
  `internal/state/**`, `internal/states/**`, `internal/builtin/**`, `internal/nodeevidence/**`,
  `internal/schedule/**`, `internal/win*/**`
- reached by: P8, P6 (signed jobs), P7
- input: jobs on the subscribe stream; compiled low state; pillar; served files.
- invariants:
  - I25 A job is refused when its jid or nonce was seen or it has expired, checked before the signature
    and recorded after. Enforced: `cmd/halostat-node/execute.go` `Offer`; `internal/job/guard.go`
    `Check`; `internal/job/model.go` `Expired`.
  - I26 Under `require_job_signature`, a job needs a P-384 (and ML-DSA-87 once trusted) signature by a
    node-configured key over the typed canonical payload, an expiry within `job_signature_max_ttl`, and
    a durable jid replay record. Enforced: `cmd/halostat-node/jobsignature.go` `checkJobSignature`;
    `internal/jobsign/jobsign.go` `Canonical`; `internal/job/signedreplay.go` `Admit`.
- sinks: package, service, file, user, cmd modules as root (A1).

### S9 Extensions and bridged signers
- paths: `internal/extension/**`, `internal/bridge/**`, `internal/extsigner/**`, `internal/extconform/**`,
  `internal/awskms/**`, `cmd/halostat-ext-*/**`, `ext/**`
- reached by: P7, P8, P9
- input: bundles under `_ext/`, manifests, signatures, pins, stdio frames from extension processes.
- invariants:
  - I27 A bundle loads only if file digests match the manifest, the signed root verifies against
    `extension_trust_keys`, and the pin matches. Enforced: `internal/extension/bundle.go` `Load`,
    `verifyFiles`, `checkPin`; `internal/extension/trust.go` `Verify`.
- sinks: extension processes started by the root node or the hub; signer output used for jobs.

### S10 Build and release pipeline
- paths: `.github/workflows/*.yml`, `Makefile`, `go.mod`, `go.sum`, `vendor/modules.txt`,
  `tools/relsign/**`, `tools/sbom/**`, `tools/disttar/**`, `tools/verify-archives.sh`,
  `tools/verify-signatures.sh`
- reached by: P9, pull-request authors
- input: workflow files, actions, vendored code, tags.
- invariants:
  - I28 Every `uses:` is pinned to a commit. Enforced: `internal/buildpolicy/actions_test.go`
    `TestEveryActionIsPinnedByCommit`.
  - I29 Only digests both builders agreed on are attested. Enforced:
    `internal/buildpolicy/attest_test.go` `TestTheReleaseAttestsOnlyWhatTwoBuildersAgreed`.
  - I30 The release workflow runs with `contents: read` by default and behind `make release-gate`.
    Enforced: `.github/workflows/release.yml` (`permissions`, first job); `Makefile` `release-gate`.
- sinks: published release archives and attestations (A7).

## Global invariants
- G1 No plaintext transport: hub, node, enrollment and API listeners use TLS 1.3 only. Enforced:
  `internal/transport/tls.go` `ServerConfig`, `ClientConfig`, `EnrollConfig`.
- G2 A node's or operator's identity comes from the verified certificate, and revocation is checked on
  every request, not only at handshake. Enforced: `internal/hub/server.go` `authenticated`, `operator`.
- G3 Authorization is deny by default and every decision is logged. Enforced: `internal/policy/policy.go`
  `AuthorizeAs`; `internal/api/authorize.go` `authorize`.
