# Upgrading from 0.2.0: the crypto changes, in order

The release after 0.2.0 moves halite to CNSA 1.0 with post-quantum
signatures beside it (DIVERGENCE 5.782 to 5.809). Most of those changes
need nothing from an operator. Some do, and some of those are **flag
days**: a key or a signature that one version needs and the other
refuses. Done in the wrong order, they take a node off the estate where the
highstate that would correct it cannot reach it.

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
   extension line, yet.
2. **Upgrade the hub**, then the API, each with `GODEBUG=tlsauth=all` in
   its environment while the CA is P-256. Keep the old `halite-hub`
   binary: until a node is upgraded, only the old binary can sign a job
   for it.
3. **Upgrade every node** before its certificate is due for renewal.
4. **Then** move the extensions to the new keys.
5. **Then** add the ML-DSA-87 signer lines, and remove the P-256 ones.
6. **Then** rotate the enrollment CA off P-256, and take
   `GODEBUG=tlsauth=all` out again.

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

## Procedure

### 1. Prepare, with the old binaries still running

**The hub's configuration.** Remove `key_algorithm: ecdsa-p256` from
`hub.yaml`. The new hub refuses to start with it:

```
halite: key_algorithm "ecdsa-p256" is P-256, and this build issues only ecdsa-p384 (SPEC 7.1, CNSA 1.0, DIVERGENCE 5.789); an estate whose enrollment CA is P-256 moves with `halite-hub keys rotate-ca begin`, and a node moves to P-384 at its next renewal
```

The 0.2.0 hub does not need the line either: P-256 was its default.

**Signer keys, if nodes require signatures.** Make the new key now, with
the new `halite-hub` (run it from the archive; it need not be installed):

```sh
halite-hub keys signer create ops
```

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

**Signing for nodes not yet upgraded.** The new `halite-hub run` refuses
the P-256 key (`the curve is P-256, and job and tree signing accept only
P-384`), and it signs a P-384 key over SHA-384, which a 0.2.0 node cannot
check. **Sign jobs for 0.2.0 nodes with the old binary**, which works
through the new hub:

| Signed by | Key | 0.2.0 node | New node |
|---|---|---|---|
| old `halite-hub` | P-256 | accepted | refused (P-256 key skipped) |
| old `halite-hub` | new key (its P-384 half) | accepted | refused: signed over SHA-256 |
| new `halite-hub` | P-256 | not sent: the CLI refuses the key | not sent |
| new `halite-hub` | new key | refused | accepted |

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
- A node keeps working on its old `hub_fingerprint`, because it matches a
  CA in `ca-retired.crt`. A node enrolling from now on pins the new CA:
  change the fingerprint in whatever enrolls nodes.
- **Then take `GODEBUG=tlsauth=all` out** of the hub's and the API's
  environment and restart them. If the hub then logs `these nodes hold a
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
| An upgraded node refuses every signed job | It has no P-384 key in `job_signer_keys`, or the job was signed by the old binary | Add the P-384 line by hand; sign with the new binary |
| A 0.2.0 node refuses a signed job: `does not verify against any` | Signed by the new binary | Sign with the old binary until the node is upgraded |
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
binaries again then migrated the same files again with no conflict.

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
behind (seen: the ask at the hub's start); and more than two nodes.

That rollback of the hub to 0.2.0 was run before a hub kept its files in
`pki/hub/`, and says nothing about the rollback above.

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
