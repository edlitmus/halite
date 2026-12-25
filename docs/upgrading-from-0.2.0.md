# Upgrading from 0.2.0, in order

The release after 0.2.0 moves halite to CNSA 1.0 with post-quantum
signatures beside it (DIVERGENCE 5.782 to 5.809). Most of those changes
need nothing from an operator. Some do, and some of those are **flag
days**: a key or a signature that one version needs and the other
refuses. Done in the wrong order, they take a node off the estate where the
highstate that would correct it cannot reach it.

Later changes in the same release refuse configurations that 0.2.0
accepted: file owners, the node's directories and logs, policy grants, and
TLS peers (DIVERGENCE 5.694 to 5.933). `CHANGELOG.md`'s "Before you upgrade: what
breaks" lists every one. This page has the ones with an order, or that
need doing on the day. Each says which DIVERGENCE section records it.
The whole page was then run from the 0.2.0 release on FreeBSD 15.1 and
14.5 on 2026-12-24, and each step says what that run showed; the end of
the page lists what it did not reach.

This page puts the operator's work in the one order that was run end to
end, and says which steps were run and which were not. Use it with the
general procedure, [handbook chapter 36](handbook/36-upgrades.md): that
chapter says how to replace a binary; this page says what has to be true
before and after each binary, for this release only.

**Warning: a rollback is not only a binary swap.** The new hub and node
move their files out of `pki/` into `pki/hub/` and `pki/node/` the first
time they start (DIVERGENCE 5.836). An older binary looks for them in
`pki/`, finds none, and **makes a new CA** beside the directory. It does not
stop, and the only sign is a warning-level log line, `created a new
enrollment CA`. Every node then refuses the hub (`x509: certificate signed
by unknown authority`). This was run (DIVERGENCE 5.836.1). Move the files
back **before** the old binary starts: [Rolling back](#rolling-back).

The short form:

1. **Before anything:** take `key_algorithm: ecdsa-p256` out of
   `hub.yaml`, fix the trees, and give every node a P-384 signer key
   **beside** the P-256 one. Do not add any ML-DSA-87 line, and no new
   extension line, yet. Give the API's role `event.listen`, and look for
   `quiesce`.
2. **Upgrade the hub**, then the API, each with `GODEBUG=tlsauth=all` in
   its environment while the CA is P-256, or while a peer it connects to
   is. Keep the old `halite-hub`
   binary: until a node is upgraded, only the old binary can sign a job
   for it, with `--pki-dir <pki_dir>/hub`. Start the new hub once
   **before** running `make install` again, and copy the old node and API
   binaries first: `make install` replaces them.
3. **Upgrade every node** before its certificate is due for renewal. Its
   state, cache and logs move.
4. **Then** move the extensions to the new keys.
5. **Then** add the ML-DSA-87 signer lines, and remove the P-256 ones.
6. **Then** rotate the enrollment CA off P-256, re-issue a P-256 API
   serving certificate on P-384, and take `GODEBUG=tlsauth=all` out
   again, unless a peer outside halite still needs it.

## Before you start

Find out what your estate has. A step below that does not apply can be
skipped. The first questions are answered on the hub, the rest on a
sample of nodes:

| Question | How to answer it | If yes |
|---|---|---|
| Is the CA P-256? | `openssl x509 -in <pki_dir>/ca.crt -noout -text \| grep 'NIST CURVE'` (`<pki_dir>/hub/ca.crt` once the new hub has started) | Steps 2 and 6. 0.2.0 made P-256 by default, and its example `hub.yaml` set it. |
| Is the API's `tls_cert` P-256? | `openssl x509 -in <tls_cert> -noout -text \| grep 'NIST CURVE'` | Issue it again on P-384 before step 2, or the new API stops at start; or give it `GODEBUG=tlsauth=all` (DIVERGENCE 5.804.11). |
| Does `hub.yaml` set `key_algorithm: ecdsa-p256`? | `grep key_algorithm hub.yaml` | Step 1, or the new hub does not start. |
| Do nodes set `require_job_signature`? | `grep -E 'require_job_signature\|job_signer_keys' node.yaml` on a sample | Steps 1, 3 and 5. |
| Does anything run extensions? | `extension_trust_keys` or `extension_pins` in `hub.yaml` or `node.yaml` | Step 4. |
| Are any builds `-fips`? | `halite-hub version` says `(fips ...)` | The FIPS lines in step 1. |
| When is each node's next renewal? | `halite-hub keys show <node>` prints `expires`. A node renews once half its certificate's life has passed: 45 days before it expires, with the default 90-day life | The deadline for step 3. |
| Does the hub or the API connect to a TLS server outside halite whose certificate is P-256 or Ed25519? | List the LDAP, OIDC, webhook, OTLP and SMTP servers their configuration names, and read each certificate: `openssl x509 -noout -text` on what `openssl s_client` prints | Step 2, "Peers outside halite" (DIVERGENCE 5.804.10). |
| Does a node or its pillar set `quiesce`, or Salt's `minion_blackout`? | `grep -E 'quiesce\|minion_blackout'` in `node.yaml` and the pillar tree | Step 1, "Quiesce". | <!-- lexicon:allow -->
| Are operator certificates renewed by anything but `halite-hub`, such as Salt's `x509` states? | Your own tree | Step 3, "Operator certificates" (5.804.15). |

Also:

- **A backup** of the hub's `pki/` and `state/`, as chapter 36 says. The
  new hub moves the files in `pki/` into `pki/hub/` and adds files there,
  and a rollback has to move them back up ([Rolling back](#rolling-back)).
- **The hub's CA fingerprint, written down** somewhere that is not the hub:
  the output of `halite-hub keys fingerprint`, taken before the first new
  binary starts. The rollback check compares against it.
- **The old `halite-hub` binary kept** where an operator can run it, for
  example `/usr/local/bin/halite-hub.0.2.0`. Step 2 says why. Chapter 36's
  `install` and `mv` already keep it.
- **Copies of the old `halite-node` and `halite-api` binaries and of the
  service scripts**, too, for example `halite-node.0.2.0`. Step 2's `make
  install` replaces all three binaries and every rc.d script in place and
  keeps no copy (lab run, 2026-12-24).

## Procedure

### 1. Prepare, with the old binaries still running

**The hub's configuration.** Remove `key_algorithm: ecdsa-p256` from
`hub.yaml`. The new hub refuses to start with it:

```
halite: key_algorithm "ecdsa-p256" is P-256, and this build issues only ecdsa-p384 (SPEC 7.1, CNSA 1.0, DIVERGENCE 5.789); an estate whose enrollment CA is P-256 moves with `halite-hub keys rotate-ca begin`, and a node moves to P-384 at its next renewal
```

The 0.2.0 hub does not need the line either: P-256 was its default.

**Signer keys, if nodes require signatures.** Make the new key now, with
the new `halite-hub` (run it from the archive; it need not be installed),
**always with `--out`**, and on a machine that is not the hub:

```sh
halite-hub keys signer create ops --out /path/off/the/hub/ops
```

Without `--out` it writes to `<pki_dir>/hub/signer-ops.key`, and to get
there it moves the 0.2.0 hub's flat `pki/` into `pki/hub/` **under the
running 0.2.0 hub**. The lab run of 2026-12-24 showed it on a copy of the
hub's `pki/`: `ca.key`, `hub.*` and `operator-*` moved, and the 0.2.0
binary then said `halite: reading /root/sim/pki/ca.key: open
/root/sim/pki/ca.key: no such file or directory`. A 0.2.0 hub restarted
after that makes a new CA (the warning above). It also leaves the private
key on the hub. With `--out` the run left `pki/` untouched. `--out` names
the files without their extension: `--out /root/signer/ops384` wrote
`ops384.key` and `ops384.pub`, and `--out .../signer-ops.key` wrote
`signer-ops.key.key`.

It writes one `.key` file holding a P-384 key and an ML-DSA-87 key, and a
`.pub` file of **two lines**. Add **only the first line**, the P-384 one,
to every node's `job_signer_keys`, beside the P-256 line already there. Keep the private key off the hub, as before.

- A 0.2.0 node starts with the P-384 line, and keeps accepting jobs
  signed with the P-256 key.
- **A 0.2.0 node does not start with the ML-DSA-87 line:** `the key for
  <name> is *mldsa.PublicKey and job signing is ECDSA`. That is the node
  off the estate. The second line waits for step 5.
- The node needs the P-384 line **before** it is upgraded. The new node
  skips the P-256 line with a warning (`a job signer key was skipped`),
  so without a P-384 line it has no key, and refuses every signed job,
  including the one that would fix its configuration.
- Jobs signed through `halite-ext-signer-kms` need a KMS key of
  `ECC_NIST_P384`, so make one and add its public key the same way
  (DIVERGENCE 5.789; not run for this page).

**Extensions.** Do not change `extension_trust_keys` yet. A 0.2.0 node
does not start with a P-384 line in it: `the key for <name> is 120 bytes
and an Ed25519 public key is 32`. A 0.2.0 hub reads the same setting with
the same code (not run). Step 4 changes it. Prepare the
new bundles now if you want step 4 short (step 4 says how).

**What builds and enrolls machines.** Anything that bootstraps a hub or
node writes the same settings, and is easy to miss because it runs only
when a machine is made:

- `halite-node enroll --key-algorithm ecdsa-p256` is refused by the new
  binary, after it has fetched the CA: `key_algorithm "ecdsa-p256" is
  P-256, and this build issues only ecdsa-p384`. Drop the flag or pass
  `ecdsa-p384`. The same goes for a `key_algorithm` that a template writes
  into `hub.yaml`.
- A script that checks a release with `openssl dgst -sha256` and the
  P-256 key verifies 0.2.0 and fails on every release signed after it,
  which use the P-384 key and `-sha384` (DIVERGENCE 5.789.1, and chapter
  36 step 1). Choose the key and digest by the version being installed.

**Trees** (DIVERGENCE 5.798, 5.799, 5.796; read from the changelog, not
run for this page):

- `x509` and `tls` states: change `keysize: 256`, `curve: p256`,
  `keysize: 2048` and `bits: 2048` to 384 or 3072 and over. They are
  refused after the upgrade. A state with `algo: ec` and no `keysize`
  replaces a P-256 key with a P-384 one on its first run, and re-issues
  every certificate for it; where that key is a CA's, plan for it.
- Template randomness (`random_hash`, `rand_str`, `random`, `shuffle`,
  `gen_mac`): every drawn value changes once, on the first run after the
  node's upgrade. Pin in pillar any value that something else holds,
  such as a password.
- FIPS nodes only: move any MD5 or SHA-1 `source_hash` to SHA-256 or
  stronger.

**Monitoring** (DIVERGENCE 5.793, 5.803, 5.783; not run for this page):

- Alert on `halite_node_trust_keys_skipped` and
  `halite_hub_trust_keys_skipped`. From this release a bad key line is
  skipped, not fatal, and the gauge and the log are where it shows.
- A load balancer's HTTPS check, curl, or Prometheus pointed at the hub's
  port 4510 is refused again; scrape through `halite-api`.
- A client that offers only X25519 or P-256 for key exchange is refused
  on every halite listener. Every default client measured also offers
  P-384.
- Anything that checks a `-fips` binary's `version` for `module v1.0.0`
  must look for `v1.26.0`.

**The API's role** (DIVERGENCE 5.910). The new hub authorizes its event
stream as the runner `event.listen`, and filters it by the caller's scope.
The API reads that stream with its own certificate, so the API service's
role (`cert:CN=api` by default) must hold `event.listen` against `*`
**before the new hub starts**, or the API's event stream is refused.
0.2.0's chapter 32 `api-service` role already has the grant, so this
matters only for a role written otherwise. The name is not new: the 0.2.0
API authorized its own callers' streams against it.

The refusal is easy to miss, because the client sees no error. In the
lab run of 2026-12-24, with the grant taken out, a client of the API's
stream got HTTP 200 and then only the comment `: the hub ended this
stream; reconnect with Last-Event-ID to carry on`. The reason is in the
logs. The hub's says:

```
{"component":"hub","level":"warn","msg":"event stream refused by policy","principal":"cert:CN=api","reason":"no rule in [api-service] permits event.listen against \"\"",...}
```

and the API's says `the event stream ended`, with the error
`/v1/events: the event stream is event.listen, and no rule in
[api-service] permits event.listen against ""`.

The rest of the policy list in `CHANGELOG.md` (wildcards that no longer
grant, targeting on pillar, `pillarenv` against `allow_env`) takes effect
as the hub and the API are upgraded. Read it in this step.

**Quiesce** (DIVERGENCE 5.694, 5.703; not run for this page). A 0.2.0
node accepted `quiesce` and ignored it. The new node refuses every job
whose function is not on `quiesce_allowlist`, and with an empty allowlist
that includes `test.ping`. It reads `quiesce`, and Salt's
`minion_blackout`, from its pillar as well as from `node.yaml`. Take out <!-- lexicon:allow -->
any you do not mean before the node is upgraded: a quiesce in `node.yaml`
refuses the job that would remove it, and a pillar cannot lift it.

### 2. Upgrade the hub, then the API

**With a P-256 CA, set `GODEBUG=tlsauth=all` first**, in the environment of
`halite-hub` and `halite-api`: in the systemd unit (`Environment=`) or in
`rc.conf` (`halite_hub_env="GODEBUG=tlsauth=all"`, and `halite_api_env` the
same). On a `-fips` build, `halite_hub_env` already holds
`GODEBUG=fips140=on`, and the line replaces it: write
`halite_hub_env="GODEBUG=fips140=on,tlsauth=all"`, or the hub runs out of
FIPS mode. The new hub and API
refuse P-256 certificates by default (DIVERGENCE 5.804.10). That includes
every certificate a P-256 CA has signed, so the new hub stops at start:
`this hub's enrollment CA bundle, … holds a P-256 certificate`. With the
setting it runs as 0.2.0's did. It stays until step 6 has finished. An
operator running `halite-hub` commands from a shell needs it there too.

As chapter 36 says. At its first start the new hub:

- warns that the CA is P-256 (step 6 moves it);
- moves its files from `pki/` into `pki/hub/` (DIVERGENCE 5.836; a node
  does the same into `pki/node/`), so a rollback is not a binary swap alone:
  see [Rolling back](#rolling-back);
- makes the ML-DSA-87 CA and serving certificate, four new files in
  `pki/hub/` to back up with the rest;
- replaces its own P-256 serving key with a P-384 one;
- asks every connected node to renew. A 0.2.0 node logs `message
  type=renew` and does nothing.

0.2.0 nodes reconnect at once, run jobs and highstates, and check the new
hub's evidence receipts.

**Then `make install`, and not before** (DIVERGENCE 5.852; this order is
recorded there, and the lab run of 2026-12-24 ran it on a FreeBSD 15.1 host
with the hub, the API and a node). `make install` run as root now makes the
configuration root and `pki` root's, and only `pki/hub` the hub's. The new
hub moves 0.2.0's flat `pki/` into `pki/hub/` at its first start (5.836),
and it cannot do that once `pki` is root's. `make install` also installs
the binaries, so do not use it to put the new hub in place:

1. Install the new `halite-hub` with `install` and `mv`, as chapter 36
   does, and start it once.
2. Check that `pki/hub/` holds its files and `pki/` holds nothing else of
   the hub's.
3. Then run `make install` as root, on this host and on every other host
   it was used on, to correct the owners.

In the lab that left the configuration root and `pki` root's and
`pki/hub` the hub account's, as 5.852 says. **It also replaced
`halite-node` and `halite-api`** in `/usr/local/bin`, keeping no copy, and
every rc.d script: `halite_api`, `halite_highstate`, `halite_hub` and
`halite_node`. So, on a host that runs the hub and the API or a node:

- the node there runs the new binary from its next restart, before step
  3, with the new script's log path (step 3 says what moves);
- the API there runs the new binary from its next restart;
- the 0.2.0 `halite-node` and `halite-api` are gone unless you copied
  them first ("Before you start").

On a node-only host, `make install-service` installs the `halite_hub` and
`halite_api` scripts as well as the node's.

5.852 gives moving the files by hand as the other way. After `make
install`, a node runs a `grains.d` program only when it and the directory
are owned by root or the node's account and neither is writable by group
or others. Anything else is skipped with a warning, so check `ls -l` of
`grains.d` on a host where the hub's account once owned it.

**Relays go with their upstream** (DIVERGENCE 5.780, 5.808.3; read from
the ledger, not run for this page). A middle relay of this build behind an
older upstream is never told its depth, and refuses every relay behind it.
An older relay still tells a new upstream that a disconnected node has
left. Upgrade relays in the same window as the hub they connect to.

**Peers outside halite** (DIVERGENCE 5.804.10). The new hub and
API refuse a P-256 or Ed25519 certificate on **every** TLS connection,
including the ones they make to an LDAP, OIDC, webhook or OTLP server.
`halite-node` is unchanged. 5.804.10 measured, from beastie under the
new default: github.com, api.github.com and raw.githubusercontent.com
failed the handshake; pkg.freebsd.org, proxy.golang.org, AWS's STS, KMS and
Secrets Manager, Google's, Microsoft's and GitHub Actions' OIDC discovery,
`hooks.slack.com`, `events.pagerduty.com` and `api.honeycomb.io`
answered. No LDAP or SMTP server was tried. gitfs runs `git`, which is not
Go, so the setting does not reach it. For a peer that fails, keep
`GODEBUG=tlsauth=all` in that process's environment, written as above
(`fips140=on,tlsauth=all` on a `-fips` build), until the peer's
certificate is neither P-256 nor Ed25519. It is the same setting a P-256
CA needs, so step 6 takes it out only when both are done.

**The API's readiness** (DIVERGENCE 5.804.18). The new API's `/v1/readyz`
asks the hub's new `/v1/whoami`, so it is `ready` only when the hub
accepts the API's operator certificate; before, it meant that the hub
answered. Once the hub and the API are both upgraded, a probe can go red
that was green: `503`, and `readiness probe failed` in the API's log.
Then the hub is refusing the API's certificate. If it, or the CA under
it, is P-256, the hub and the API need `GODEBUG=tlsauth=all` until step
6. If it is not an operator's, is revoked, or is from a CA the hub no
longer trusts, issue it again with `halite-hub keys operator create api`.
Against a hub without the route, such as 0.2.0, the
API checks reachability as before and warns once that the hub predates
the route. That fallback was run against a later build without the route,
not against 0.2.0, so upgrading the API before the hub is read from that
run. In the lab run of 2026-12-24, with the hub upgraded first,
`readyz` answered `ready` once the hub and the API both ran the new build
with `GODEBUG=tlsauth=all`.

**Do not restart a 0.2.0 API between the two upgrades.** The new hub's
first start moves the API's operator pair out of `pki/` into `pki/hub/`.
In the lab the running 0.2.0 API went on presenting the pair it held in
memory, and logged `the client certificate on disk cannot be loaded; the
previous one is still being presented`. A 0.2.0 API started in that
window looks for the pair in `pki/` and does not find it (not tried). The
new API found it in `pki/hub/`. After `make install` (above) a restart
starts the new API, which is this step.

**Signing for nodes not yet upgraded.** The new `halite-hub run` refuses
the P-256 key (`the curve is P-256, and job and tree signing accept only
P-384`), and it signs a P-384 key over SHA-384, which a 0.2.0 node cannot
check. **Sign jobs for 0.2.0 nodes with the old binary**, which works
through the new hub, **with `--pki-dir <pki_dir>/hub`**. The new hub's
first start moved the operator pairs into `pki/hub/`, and the old binary
looks in `pki/`. Without the flag, with or without `GODEBUG`, the lab run
of 2026-12-24 got (exit 1):

```
halite: reading /usr/local/etc/halite/pki/operator-ed.crt: open /usr/local/etc/halite/pki/operator-ed.crt: no such file or directory
```

With it, for example `halite-hub.0.2.0 run h14 test.ping --as ed
--sign-key <key> --pki-dir /usr/local/etc/halite/pki/hub`, the P-256 key
and the new key's P-384 half both answered `True`, and a signed highstate
succeeded.

| Signed by | Key | 0.2.0 node | New node |
|---|---|---|---|
| old `halite-hub` | P-256 | accepted | refused: `the signature does not verify against any of this node's 1 trusted signer key(s)` (the P-256 key was skipped) |
| old `halite-hub` | new key (its P-384 half) | accepted | refused: `the job is signed over SHA-256 with a P-384 key, which a signer older than this node makes` |
| new `halite-hub` | P-256 | not sent: the CLI refuses the key | not sent |
| new `halite-hub` | new key | refused: `the job's signature is not base64: illegal base64 data at input byte 140` | accepted |

Each refusal reaches the operator after `refused: this node requires a
signature for test.ping (every job): `; the texts are the lab run's.

So while the estate is mixed, a signed job goes to old nodes from the old
binary and to new nodes from the new one. Target them apart: `halite-hub
runner manage.versions` lists which node runs which.

**Renewal is the deadline.** A 0.2.0 node renews on its P-256 key, and
the new hub refuses it: `the request's key is P-256, and this build
issues only ecdsa-p384`. The node's certificate keeps working until it
expires, so every node must be upgraded before its renewal comes round,
or at the latest before its certificate expires.

**FIPS estates** (DIVERGENCE 5.783; not run): until the nodes are
upgraded, each node connection costs a second round trip and settles on
P-384. Upgrading the nodes first avoids that, but costs the signing
order above; keep the gap short instead.

### 3. Upgrade every node

As chapter 36 says: one, a few, the rest. If the binary is placed by a
signed state, sign that job with the **old** binary, because the node
that receives it is still 0.2.0.

After its restart the new node:

- warns at start that it skipped the P-256 signer key, and accepts jobs
  signed by the new binary with the new key;
- renews at the hub's request, on a new P-384 key, and receives the
  ML-DSA-87 CA, so its `ca.crt` holds two CAs. The hub asks a node that
  is still behind again after 10 minutes (`caRenewRetry`), and a hub
  restart asks at once. `halite-node renew --force` does it by hand.
- at its next renewal after that, also gets an ML-DSA-87 certificate,
  `node-mldsa87.crt` and `.key` beside `node.crt`, and presents it where
  the hub shows the ML-DSA-87 chain (DIVERGENCE 5.804.5). Wherever the
  hub shows the P-384 chain it presents `node.crt`, as before.

Anything that reads a node's `ca.crt` as exactly one certificate must
expect two. Operators re-issued with `keys operator create` get an
ML-DSA-87 pair beside their P-384 one in the same way (5.804.6).
`halite-api` presents its `api` pair once it has it, with `ca-mldsa87.crt`,
in its `pki_dir`; restart it once after the re-issue that first writes the
pair, since it looks for that pair at startup (5.804.8). A relay gets its
own ML-DSA-87 pair in `relay_pki_dir` at its next renewal, as a node does,
and presents it from then on without a restart (5.804.9).

**Operator certificates** (DIVERGENCE 5.804.15). **A 0.2.0 operator's
first certificate on the new hub comes from `halite-hub keys operator
create <name>`, not from `renew`.** `create` replaces the pair with a new
P-384 key and adds the ML-DSA-87 half; whatever presents the old pair
needs the new one. `renew` keeps the key, and a 0.2.0 operator's key is
P-256. In the lab run of 2026-12-24 the build then on main renewed one
anyway: it said `because the P-384 certificate has 720h0m0s left, less
than --within` and `renewed /usr/local/etc/halite/pki/hub/operator-ed.crt,
same key`, and `openssl` read the result as `NIST CURVE: P-256`, a key
the hub refuses once `GODEBUG=tlsauth=all` comes out. A 0.2.0 operator
certificate lives 30 days, so with the 720h default it is always due.
From PR 1255 on, `renew` refuses a P-256 key and names `keys operator
create`. Step 6's `create` for each operator is what corrected it in the
lab.

After that, `halite-hub keys operator renew <name>` renews both halves
together when either has less than `--within` (default 720h) left,
keeping the keys, and does nothing otherwise, so a timer or a state can
run it daily. Nothing renewed an operator's ML-DSA-87 half before this
release. Salt's `x509.certificate_managed` renews only the P-384 half:
the ML-DSA-87 half then expires on its own, and from that day a hub under
`GODEBUG=tlsauth=pq` refuses the operator. Move such a state to the
command.

**The node's directories move** (DIVERGENCE 5.853). Its defaults are now
`/var/lib/halite-node` (`/var/db/halite-node` on the BSDs) and
`/var/cache/halite-node`, root's, beside the hub's. On its first start a
node whose `node.yaml` does not set `state_dir` moves its own entries out
of the old state directory (`signed-jobs`, `evidence`, `returns.ndjson`
and the rest that root left there), and copies `ext` and `ext-work`,
which the hub used too. It moves only into a directory that is missing or
empty. If a move fails it stops, and says to move the entry by hand or set
`state_dir` to the old directory. Nothing moves into the new cache, so
file backups taken before the upgrade stay in the old one, where
`file.list_backups` and `file.restore_backup` no longer look: copy any you
need. `halite-node doctor` has a new check, `state directories`. A node
whose `node.yaml` sets `state_dir` or `cache_dir` is not changed. The move
was run on FreeBSD 15.1 in a jail, and in the lab run of 2026-12-24 on a
FreeBSD 15.1 node sharing the hub's host and a FreeBSD 14.5 node (both
moved to `/var/db/halite-node`); on Linux and Windows it was read from the
code, not run. A rollback has to allow for it: [Rolling
back](#rolling-back), "The node's state directory".

**The logs move** (DIVERGENCE 5.933, 5.886). The FreeBSD rc.d, OpenRC and
sysvinit node scripts, the FreeBSD highstate script and the operations
guide's cron line write root's logs to `/var/log/halite-node.log` and
`/var/log/halite-highstate.log`, not under `/var/log/halite/`. An existing
`node.log` stays where it is. Repoint anything that reads or rotates the
old files. The scripts come with `make install-service`, not with the
binary, and a cron line copied from the operations guide has to be
changed by hand. The FreeBSD rc.d scripts also refuse to start a service whose log
is a symbolic link or not a regular file: `is a symbolic link or not a
regular file; not starting.` In the lab run of 2026-12-24 the FreeBSD
`halite_node` script, under rc.subr on 15.1 and 14.5, wrote
`/var/log/halite-node.log` and left `/var/log/halite/node.log` in place.
Not run: the `halite_highstate` script and its log, OpenRC, sysvinit, and
the refusal of a symbolic link, which 5.886 ran only under `sh` with
`chown` and `install` recorded.

**The systemd units** (DIVERGENCE 5.709). `halite-node.service` and
`halite-highstate.service` now set `PrivateTmp=no`, so a state that
manages a file under `/tmp` or `/var/tmp` changes the host's. A node
upgraded by replacing its binary keeps the old unit: reinstall the units
with `make install-service`, then `systemctl daemon-reload`.

### 4. Move the extensions

Only once the hub and every node run the new build (DIVERGENCE 5.791,
5.792, 5.802; the order is from the changelog and what a 0.2.0 node does
with a new line, above; the bundles themselves were not run for this
page).

1. `halite-hub extensions key create <name>` makes a key file with a
   P-384 and an ML-DSA-87 key, and prints two `extension_trust_keys`
   lines.
2. Sign every bundle again with it (`extensions sign`). Each prints a new
   root of 96 hexadecimal characters.
3. Put the new bundles in place, replace each `extension_pins` root with
   the new one, and replace each Ed25519 `extension_trust_keys` line with
   the **P-384** line, on the hub and the nodes.
4. Once every bundle a hub or node runs is signed with the new key, add
   the **ML-DSA-87** line. From then on it requires both halves on every
   bundle.

Between the node's upgrade and this step its extensions do not load:
the node skips the Ed25519 line with a warning, and refuses a bundle
that lists SHA-256 digests. It fails closed, and the node stays
connected. A stale 64-character pin fails the extension when it loads,
not the node. `halite-ext-signer-local` and `halite-ext-signer-kms` and
`halite-ext-aws-secrets` have new versions with this release: re-sign and
re-pin them like the others.

### 5. Finish the signer keys

Once every node runs the new build and every job is signed by the new
binary with the new key:

- add the second line of the `.pub` file, the ML-DSA-87 key, to every
  node's `job_signer_keys`;
- remove the P-256 line.

From then on a node requires both halves: a job signed with a P-384 key
alone is refused (`its signature has only a P-384 half ... and this node
trusts ML-DSA-87 keys`). A KMS signer through `halite-ext-signer-kms`
needs its own ML-DSA-87 key first (CHANGELOG, DIVERGENCE 5.806; not run
for this page).

Signed state trees (`require_state_signature`, `state_signer_keys`)
are new since 0.2.0, so there is nothing to move. To start using them,
make their keys with the new binary after this step, and give nodes both
lines at once.

### 6. Rotate the enrollment CA off P-256

`docs/operations.md`, "Rotating the enrollment CA", is the runbook:

```sh
halite-hub keys rotate-ca begin --key-algorithm ecdsa-p384
halite-hub keys rotate-ca status       # until no node is unsent
halite-hub keys rotate-ca switch
halite-hub keys rotate-ca status       # until nothing holds the old CA's certificates
halite-hub keys rotate-ca finish
```

- **Operator certificates block `finish`.** `status` names them
  (`operator certificates from the old CA: admin`); issue each again with
  `halite-hub keys operator create <name>`.
- **A certificate outside the PKI directory is not counted.** A scraper's
  client certificate signed by the old CA, for example, fails after `finish`
  and `status` does not name it. Issue each one again before `finish`.
- Copy the new `ca.crt` to every `halite-api`, and rotate each relay's CA
  on the relay.
- A node of the new build keeps working on its old `hub_fingerprint`,
  because it matches a CA in `ca-retired.crt`. **A 0.2.0 binary does not
  read `ca-retired.crt`,** so a node rolled back to 0.2.0 after this step
  refuses to start on the old fingerprint ([Rolling back](#rolling-back),
  "A node rolled back after step 5 or 6"). A node enrolling from now on
  pins the new CA: change the fingerprint in whatever enrolls nodes, and
  in each node's `node.yaml` if you may roll it back.
- **Re-issue the API's serving certificate on P-384 first**, if it is
  still 0.2.0's P-256 one (0.2.0's chapter 32 made it with `prime256v1`,
  and "Before you start" allowed `GODEBUG` instead). In the lab run of
  2026-12-24 the API did not start once the setting came out:

  ```
  halite: /usr/local/etc/halite/pki/api.crt holds a P-256 certificate ("halite-lab-freebsd15"), and this process refuses P-256 certificates: GODEBUG tlsauth=no256ecc, the default of halite-hub and halite-api (DIVERGENCE 5.804.10), so nothing that depends on it can connect; start this process with GODEBUG=tlsauth=all until it is replaced by a P-384 one, a CA by `halite-hub keys rotate-ca`
  ```

  A certificate made on `secp384r1` fixed it. Handbook chapter 32, step 3,
  has the recipe:

  ```sh
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
      -keyout /etc/halite/pki/api.key -out /etc/halite/pki/api.crt \
      -days 365 -subj "/CN=$(hostname)" \
      -addext "subjectAltName=DNS:$(hostname),DNS:api.example.com,DNS:localhost,IP:127.0.0.1"
  sudo chown halite /etc/halite/pki/api.key && sudo chmod 0600 /etc/halite/pki/api.key
  ```

  Use the paths `tls_cert` and `tls_key` name (`/usr/local/etc/halite/...`
  on FreeBSD), and the names your clients use. A certificate from your
  own CA must not be P-256 or Ed25519 either.
- **Then take `GODEBUG=tlsauth=all` out** of the hub's and the API's
  environment and restart them, unless a peer outside halite still has a
  P-256 or Ed25519 certificate (step 2, "Peers outside halite"). If the
  hub then logs `these nodes hold a
  P-256 certificate`, those nodes have not renewed since 0.2.0: put the
  setting back, run `halite-node renew --force` on each, and try again.

## Verify

- [ ] `halite-hub runner manage.versions` shows `mismatched: []`.
- [ ] Every node's `ca.crt` holds two CAs, the P-384 one and the
      ML-DSA-87 one: `halite-node doctor` names both in `certificate
      validity and expiry`.
- [ ] `halite-hub keys rotate-ca status` says `rotation: none` and trusts
      one CA, the new one.
- [ ] `halite_node_trust_keys_skipped` and `halite_hub_trust_keys_skipped`
      are zero.
- [ ] A signed job and a highstate succeed on every node.
- [ ] `halite-node verify-evidence` holds on a sample of nodes. Receipts
      from before the upgrade still verify.

## If it goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| The new hub does not start: `key_algorithm "ecdsa-p256" is P-256` | Step 1 skipped | Remove the line |
| A 0.2.0 node does not start: `job signing is ECDSA`, or `an Ed25519 public key is 32` | An ML-DSA-87 or P-384 line reached a node before its upgrade | Remove the line on the node by hand, or upgrade it |
| An upgraded node refuses every signed job: `the signature does not verify against any of this node's 1 trusted signer key(s)`, or `the job is signed over SHA-256 with a P-384 key` | It has no P-384 key in `job_signer_keys`, or the job was signed by the old binary | Add the P-384 line by hand; sign with the new binary |
| A 0.2.0 node refuses a signed job: `the job's signature is not base64: illegal base64 data at input byte 140` | Signed by the new binary | Sign with the old binary, with `--pki-dir <pki_dir>/hub`, until the node is upgraded |
| The old binary exits 1: `halite: reading <pki_dir>/operator-<name>.crt: open ...: no such file or directory` | The new hub moved the operator pairs into `pki/hub/` | Give the old binary `--pki-dir <pki_dir>/hub` |
| After `GODEBUG=tlsauth=all` comes out, the API does not start: `halite: <pki_dir>/api.crt holds a P-256 certificate` | Its serving certificate is still 0.2.0's P-256 one | Issue it again on P-384 (step 6), or put the setting back |
| A rolled-back 0.2.0 node does not start, and rc.d says only `could not enrol (exit 1); not starting` | Step 5's ML-DSA-87 signer line, or a `hub_fingerprint` from before step 6 | [Rolling back](#rolling-back), "A node rolled back after step 5 or 6" |
| A 0.2.0 node's renewal is refused: `the request's key is P-256` | Expected once the hub is upgraded | Upgrade the node before its certificate expires |
| `rotate-ca finish` is refused | Something holds a certificate from the old CA | `rotate-ca status` names it; operators need a new certificate |
| An older hub logs `created a new enrollment CA` (level `warn`) and every node logs `x509: certificate signed by unknown authority` | The older hub started on a `pki/` whose files had been moved into `pki/hub/`, and made a new CA beside it | Stop it at once. [Rolling back](#rolling-back), "If the older hub already started" |
| The new hub exits with status 78: `holds files of the old layout beside .../hub, which already has different files of the same names` | An older hub ran after the files were moved and wrote its own beside them. Nothing was moved | The same recovery: [Rolling back](#rolling-back). The files named are not all of them: `ca.crt` was not named in the run. `undo-pki-layout` refuses in the same case and names them all |
| An older node logs `refused the CA bundle the hub sent with it` and `more than 8 certificates in one file`, and `renew --force` still exits 0 | A shared host was rolled back with `hub/` moved before `node/`, so the hub's `ca.crt` was replaced by the node's | [Rolling back](#rolling-back), "Shared host". `undo-pki-layout` has no order to get wrong |

## Rolling back

Chapter 36's binary swap is the whole rollback only **before** the new
binaries have started once. After that the files are in `pki/hub/` or
`pki/node/` (below, "What the new binaries did"), and the older binary has
to find them where it looks: in `pki/`.

Everything here was run on 2026-12-14 (DIVERGENCE 5.836.1) with the build
just before the layout change as the "older" binary, **not** with 0.2.0 itself
(see the end of this page). Take `<pki_dir>` to be the hub's or node's
`pki_dir`, `/etc/halite/pki` on a default install.

**What the new binaries did.** A hub-only host moved 8 files into
`pki/hub/`. A node-only host moved `ca.crt`, `node.crt`, `node.key` and
each `node.key.renewed.*` into `pki/node/`. On a shared host the first of
the two to start copied `ca.crt` and the second moved it. Nothing was left
at the top level but the role directories (mode `drwx------`). No marker
file records that it happened.

**The command.** In a build that has `undo-pki-layout` (DIVERGENCE 5.846),
use it, from the new binary, **before** you put the older one back. Stop the
hub and the node first: it does not check whether they run. It moves every
file in `hub/` and `node/` back to `<pki_dir>`, and on a shared host it keeps
the **hub's** `ca.crt`, whatever the order, so there is no order to get
wrong. `halite-hub undo-pki-layout` and `halite-node undo-pki-layout` do the
same on a shared host; on a hub-only host use the hub's, and on a node-only
host the node's, because each reads its own configuration to find
`pki_dir`. Give `--pki-dir <dir>` when it is not in the configuration, and
`--dry-run` to see the moves without making them.

```sh
halite-hub undo-pki-layout --dry-run
halite-hub undo-pki-layout
```

On a shared host, run on 2026-12-14, it printed:

```text
Stop halite-hub and halite-node before using the older binaries; this command does not check whether they are running.
moved hub/ca-mldsa87.crt to ca-mldsa87.crt
moved hub/ca-mldsa87.key to ca-mldsa87.key
moved hub/ca.crt to ca.crt
moved hub/ca.key to ca.key
moved hub/hub-mldsa87.crt to hub-mldsa87.crt
moved hub/hub-mldsa87.key to hub-mldsa87.key
moved hub/hub.crt to hub.crt
moved hub/hub.key to hub.key
moved node/node.crt to node.crt
moved node/node.key to node.key
moved node/node.key.renewed.20261214T194532 to node.key.renewed.20261214T194532
removed the empty directory hub/
left in place: node/ca.crt: differs from the ca.crt at the top level, which is the other role's; kept, not deleted
kept node/ because it still holds the files above. Older binaries do not read it, and the new ones will use what is in it again; remove it only once you have looked at them
Start the older hub, then the older node, and check:
  - the hub log does not contain "created a new enrollment CA"
  - halite-hub keys fingerprint prints the fingerprint you wrote down before the upgrade
  - the node log does not contain "refused the CA bundle"
```

The `left in place` lines are normal on a host that has run for a while: the
node's `ca.crt` is a different file from the hub's (51703 bytes against
41496 in the run) and is kept, not deleted. Run again it moves nothing; with
nothing left it says `<pki_dir> is already in the flat layout; nothing to
do.` It never overwrites. If a file at the top level has a different content
from the one in `hub/` or `node/`, it moves nothing and exits 1, naming every
such file: that is the case in "If the older hub already started", below,
and the command does not delete anything for you. A run cut off half way is
finished by running it again. The two other shared files, `ca-retired.crt`
and `template-random.key`, follow the same rule as `ca.crt` (the hub's copy
wins), but they never existed in the runs, so that rule is tested only by the
package's unit tests.

**The procedure by hand**, for a build without the command (the first build
that moved the layout has none). Stop the hub and the node first. Then, on
the host's shape:

1. **Hub only.**

   ```sh
   cd <pki_dir>
   mv hub/* . && rmdir hub
   ```

2. **Node only.**

   ```sh
   cd <pki_dir>
   mv node/* . && rmdir node
   ```

3. **Shared host** (one `pki_dir` for both). **Node first, hub last:**

   ```sh
   cd <pki_dir>
   mv node/* . && mv hub/* . && rmdir hub node
   ```

   Both directories hold a `ca.crt`, and they are different files. The
   hub's must be the one left. Two other orders were run and both left the
   **node's** `ca.crt` in place: `mv hub/* node/* .` and `mv hub/* . && mv
   node/* .`. These runs had no terminal and `mv` did not ask: the
   file moved last won. See "Shared host" below.
4. Put the older binary back and start the hub, then the node.
5. **Check it, all three:**
   - the hub's log does **not** contain `created a new enrollment CA`;
   - `halite-hub keys fingerprint` prints the fingerprint you wrote down
     before the upgrade;
   - `halite-node renew --force` exits 0, **and** the node's log does not
     say `refused the CA bundle the hub sent with it`.

Before you run an `mv`, `ls -A hub` (or `node`): `*` does not match a name
that begins with a dot, so such a file stays behind and `rmdir` then says
`Directory not empty`. The runs had none, so that is shell behaviour, not
something they produced. The same `mv` carries every name in the layout
table of DIVERGENCE 5.836, `ca-retired.crt` and `template-random.key`
included, but those two never existed in the runs: the rule for them was not
exercised.

When it was done in this way, the older binaries came up on the same CA (the
hub's `ca.key` checksum and the `ca_fingerprint` in its log were unchanged),
the node reconnected, and `renew --force` exited 0. Starting the **new**
binaries again then migrated the same files again with no conflict. Those
runs had no ML-DSA-87 node pair.

**A node with an ML-DSA-87 pair** (from step 3's second renewal on) is
not moved back whole when it goes forward again. In the lab run of
2026-12-24, `undo-pki-layout` moved `node/node-mldsa87.crt` and `.key` to
the top of `pki/` with the rest; the new node, started again, moved
`ca-retired.crt`, `ca.crt`, `node.crt`, `node.key`, the renewed keys and
`template-random.key` into `pki/node/`, and **left `node-mldsa87.crt` and
`node-mldsa87.key` at the top**. `halite-node doctor` then named no
ML-DSA-87 certificate. Move the pair into `pki/node/` by hand, with the
node stopped:

```sh
cd <pki_dir>
mv node-mldsa87.crt node-mldsa87.key node/
```

That command was not run in the lab, and what the node's next renewal
does with a pair left at the top was not watched.

### Shared host

The `mv` order decides which `ca.crt` the hub gets, and nothing then says
so loudly. In the two wrong orders the hub kept its `ca.key` and `hub.key`
unchanged, and the `ca_fingerprint` in its log was still the one from before:
**the fingerprint check does not catch this.** What showed it:

- the hub's log said `the hub's CAs have changed; nodes holding the old ones
  are asked to renew`, and the node renewed twice in a row;
- `halite-node renew --force` logged `this node renewed its certificate and
  refused the CA bundle the hub sent with it` with `more than 8 certificates
  in one file`, and **still exited 0**.

The hub's own `ca.crt` was replaced by the node's, and the older hub then
wrote a third, different `ca.crt` over it, so in these runs the only copy of
the original was the one in the backup. Restoring it from there is the way
back, but that repair was not run.

### If the older hub already started

This is the worst case, and it is the one that does not fail. Started on a
layout that had been migrated, with nothing moved, the older hub did not
refuse. It made a new CA (and a new ML-DSA-87 CA) at the top level of
`<pki_dir>`: new `ca.crt`, `ca.key`, `hub.crt`, `hub.key`, `ca-mldsa87.*`
and `hub-mldsa87.*`, beside `hub/`. It logged only `warn`-level lines,
`created a new enrollment CA` and `created the ML-DSA-87 enrollment CA`,
kept running, and `halite-hub keys fingerprint` then printed the **new**
CA's fingerprint. The files in `hub/`, the real CA, were not touched.

The older node could not connect (`x509: certificate signed by unknown
authority`, about once a second in the run) and did not re-enroll. The
older node alone, on a migrated node layout, did not start, and said at
once `this node needs hub_fingerprint to enrol...` (exit status 1). Given
`--hub-fingerprint`, it tried to enroll and the hub refused it (`enrollment
refused: rb1 is already known by a different key`); what that left in the
node's directory was not captured.

If it has happened:

1. **Stop the older hub.**
2. **Do not delete anything yet.** Find which top-level files are the new
   CA's. The `created a new enrollment CA` line in the hub's log carries
   its `fingerprint`; the older binary's `halite-hub keys fingerprint`
   printed the same one. The real CA is the one you wrote down before the
   upgrade, and it is in `hub/`, which you leave alone. `hub/ca.key` is the
   real one.
3. Only for files you have identified as the new CA's: remove the top-level
   `ca.crt`, `ca.key`, `hub.crt`, `hub.key`, `ca-mldsa87.*` and
   `hub-mldsa87.*`. Then run `undo-pki-layout` (or the procedure by hand).

`undo-pki-layout` is the second way to find this out. Run on the migrated
layout after the older hub had made its CA, it exited 1 and moved nothing:

```text
halite: <pki_dir> already holds files at the top level whose names are also in hub/ or node/, with different contents: ca-mldsa87.crt, ca-mldsa87.key, ca.crt, ca.key, hub-mldsa87.crt, hub-mldsa87.key, hub.crt, hub.key. Nothing was moved. This is what an older binary leaves when it was started on the migrated layout and made new key material; decide which copy is the one in use before anything else is done
Do not delete anything yet. The older hub may have made a new CA here; see "If the older hub already started" in docs/upgrading-from-0.2.0.md.
```

(In the run `<pki_dir>` was the full path.) Unlike the new hub's refusal, it
named all eight files, `ca.crt` included.

The new hub is a second way to find the same files. Started in this state
it refused, with exit status 78 and the message `... holds files of the old
layout beside .../hub, which already has different files of the same names:
...` followed by a list, and `Nothing was moved.` That list did **not** name
`ca.crt` in the run, although the top-level `ca.crt` was the new CA's too
(it had a different checksum from the one in `hub/`). Remove that one as
well.

This recovery was not run end to end: the runs stopped at the refusal.
Whether the nodes reconnect afterwards is therefore shown only by the runs
of the procedure on a layout that had not been damaged.

### A node rolled back after step 5 or 6

Run in the lab on 2026-12-24 for one node (FreeBSD 14.5, requiring
signed jobs), after steps 5 and 6. `halite-node undo-pki-layout` worked as
"The command" above prints. The 0.2.0 node then refused to start twice,
and each time `service halite_node start` showed only:

```
/usr/local/etc/rc.d/halite_node: WARNING: halite_node could not enrol (exit 1); not starting
```

The reason was in `/var/log/halite-node.log`, or from running the binary
by hand:

1. **Step 5's ML-DSA-87 signer line.**
   `halite: job_signer_keys: the key for ops384 is *mldsa.PublicKey and job signing is ECDSA`.
   Remove that line from `job_signer_keys` and keep the P-384 one.
2. **The fingerprint from before step 6.** 0.2.0 does not read
   `ca-retired.crt`:
   `halite: the hub CA's fingerprint is dc:79:... and this node expects 53:a4:...; refusing to enrol`.
   Set `hub_fingerprint` in `node.yaml` to the new CA's fingerprint,
   from `halite-hub keys fingerprint`.

With both done the node ran. Jobs signed by the old binary with the new
key's P-384 half (and `--pki-dir <pki_dir>/hub`) succeeded, and `renew
--force` exited 0 and gave a P-384 certificate. It logged `the hub's
receipt does not verify against the CA this node pins; it is not filed`
for a receipt, which was not followed up. Going forward again needs the
ML-DSA-87 pair moved by hand (above), and the ML-DSA-87 signer line put
back.

Not run: the hub, the API or a shared host rolled back after step 5 or 6.

### The node's state directory, and the owners `make install` set

- **The node's state directory** (DIVERGENCE 5.853). An older node's
  default `state_dir` is the old directory, and the new node's first start
  moved its entries out of it, so the older node would find neither
  `signed-jobs`, its record of the signed jobs it has run, nor its
  `evidence` chain there. Before it starts, set `state_dir` and
  `cache_dir` in its `node.yaml` to the new directories. In the lab
  rollback above that is what was done, and the 0.2.0 node kept its
  evidence record in `/var/db/halite-node/evidence`. Moving the entries
  back instead was not tried. With `state_dir` set, a new node started
  again later moves nothing.
- **The owners** (DIVERGENCE 5.852). Not run as a rollback, and no
  DIVERGENCE section records one. Once `make install` has made `pki`
  root's, the hub's account cannot create files in it, and the older hub
  keeps its files at the top of `pki` (above). Whether an older hub runs
  like that was not tried: check it before relying on it. Do not give
  `pki` back to the hub's account on a host that also runs a node; that is
  the escalation 5.852 closed.


## What was run, and what was not

Run on 2026-12-10, on macOS arm64, unprivileged, one hub and two nodes on
one machine: 0.2.0 (`13efcb54`) and `main` at `e6d2d842`. The estate was
made by 0.2.0 with its example's `key_algorithm: ecdsa-p256`, manual
enrolment, and one node requiring job signatures from a P-256 key. Then,
in this page's order: the new hub on the old configuration (refused);
the new hub with old nodes (jobs, a highstate, signed jobs from each
binary, a forced renewal); P-384 and ML-DSA-87 lines on an old node; one
node upgraded, then the other; the ML-DSA-87 line on an upgraded node;
the CA rotation to `finish`, with both nodes' evidence chains checked
after it; and the hub rolled back to 0.2.0 on a fresh copy.

Not run: FreeBSD and Linux (the steps are the same programs, but this
estate is mostly FreeBSD and none of it was run there); the API; a relay;
extension bundles; KMS signers; FIPS builds; the trees and
monitoring changes in step 1; the hub's 10-minute retry of a node that is
behind (seen: the ask at the hub's start); and more than two nodes. The
lab run of 2026-12-24, below, covers FreeBSD, the API and the retry.

That rollback of the hub to 0.2.0 was run before a hub kept its files in
`pki/hub/`, and says nothing about the rollback above.

**The lab run of 2026-12-24** followed this page from the published 0.2.0
release archive (checksum, release signature and attestation verified) to
`main` at `e4df5e3a`, on two Vultr instances: FreeBSD 15.1-RELEASE-p8
running the hub, the API and node `h15` on one shared `pki_dir`, and
FreeBSD 14.5-RELEASE-p5 running node `h14` with `require_job_signature:
true`. The estate was made by 0.2.0 with a P-256 CA, a P-256 API
`tls_cert` and `key_algorithm` set. Run, in this page's order:

- "Before you start" and its backups; step 1's `key_algorithm`, signer
  key (with `--out`; without it on a copy of `pki/`), the P-384 and
  ML-DSA-87 lines on a 0.2.0 node, and the API's `event.listen` grant
  taken out and put back;
- step 2: `GODEBUG` through `rc.conf`, the new hub's first start, the
  refusals without `GODEBUG`, signing from both binaries to both kinds
  of node (all four rows of the table), `make install` after the first
  start, the API's upgrade and `readyz`;
- step 3: both nodes, their state, `pki/` and log moving, the P-256
  signer key skipped, the renewal at the hub's 10-minute retry, and
  `keys operator renew` on a 0.2.0 operator;
- steps 5 and 6, `rotate-ca` to `finish`, taking `GODEBUG` out, and
  "Verify" (`mismatched: []`, both `ca.crt` files, signed jobs and
  highstates, `verify-evidence`, `doctor`);
- the rollback of `h14` to 0.2.0 after step 6, and forward again.

What it found is written into the steps above, each marked "the lab run
of 2026-12-24". Not exercised: step 4's extensions; KMS signers; FIPS
builds; relays; LDAP, OIDC and other peers outside halite; the trees and
monitoring items in step 1, including the `trust_keys_skipped` metrics;
`grains.d` ownership; quiesce; rolling back the hub, the API or a shared
host; the `key_algorithm` refusal against the live hub (it was removed
first); the `halite_highstate` script and its log; the refusal of a
symbolic-link log; and the 10-minute retry for more than two nodes.
The other later items (5.694 to 5.933) that the run did not reach are as
their DIVERGENCE sections record them.

**The rollback of the `pki/` layout** was run on 2026-12-14, on `beastie`
(FreeBSD, driven through a Linux compatibility shell), unprivileged, with a
hub on 127.0.0.1 and one node, for three shapes (a hub-only host, a
node-only host, a shared host). The "older" binaries were `d55b7e7e`, the
commit before the layout change (DIVERGENCE 5.836), **not** 0.2.0; the new
ones were `c23c7f1e`. Run: the migration by the new binaries; the older
hub on the migrated layout with nothing moved (new CA made, nodes
refuse it), and the older node on a migrated node layout; each procedure
above, then the older binaries up on the same CA, the node reconnected and
`renew --force`; the two wrong orders on a shared host; the new binaries
again after a correct rollback; and the new hub after the older hub had made
its CA (refused, status 78).

**`undo-pki-layout`** was run on 2026-12-14, on the same host and with the
same kind of runs, using a build of the branch's first draft (`200b73ac`; the command's
code is the same as in the merged one, and only the node's help text and the
extension digests changed after) as the new binary and `d55b7e7e` as the
older one. For a hub-only host, a node-only host and a shared host: older binaries
create and enrol, the new ones migrate, `--dry-run` (nothing changed), the
command, a second run, then the older binaries up. In all three the hub's
`ca.key`, `hub.key` and `node.key` had the same checksums after the command
as before it, the hub's `ca_fingerprint` was the one recorded, the hub log
did not contain `created a new enrollment CA`, the node's did not contain
`refused the CA bundle`, the node connected and `renew --force` exited 0. The
new binaries, started again, migrated the result without a conflict. A fourth
run started the older hub on the migrated layout so that it made a new CA,
then ran the command: it exited 1, named all eight files and moved nothing.
The real-binary test in `cmd/halite-hub` runs the new binaries through the
command and a second migration, unless `go test` is given `-short`.

Not run:

- 0.2.0 itself as the older binary, and a hub that has been through the
  CA rotation (step 6) or whose nodes are all upgraded;
- job dispatch (`halite-hub run`) after a rollback;
- `ca-retired.crt` and `template-random.key`, which never existed in the
  runs;
- the repairs: a hub's `ca.crt` restored from the backup after a wrong
  shared-host order, and the removal of the new CA's files after the older
  hub made them;
- the node starting before the hub on a shared host, and both at once;
- the rollback as root with the older binaries (only the new hub's
  migration was run as root, and that was DIVERGENCE 5.836's run);
- a host that has migrated for a long time, with many renewals, and so
  anything that touches the renewal limit;
- native FreeBSD: the shell was a Linux compatibility layer;
- the earlier macOS estate: nothing on this page was run there for the
  rollback of the layout;
- of `undo-pki-layout` in particular: a run as root, `ca-retired.crt` and
  `template-random.key` (unit tests only), a rollback after a CA rotation,
  job dispatch, a hub and a node started at once, and a refusal to run
  while the hub or node is up. That last one is not built: no lock or
  pidfile is held for as long as either runs, so the command prints a
  reminder to stop them and checks nothing.
