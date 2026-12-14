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

The short form:

1. **Before anything:** take `key_algorithm: ecdsa-p256` out of
   `hub.yaml`, fix the trees, and give every node a P-384 signer key
   **beside** the P-256 one. Do not add any ML-DSA-87 line, and no new
   extension line, yet.
2. **Upgrade the hub**, then the API. Keep the old `halite-hub` binary:
   until a node is upgraded, only the old binary can sign a job for it.
3. **Upgrade every node** before its certificate is due for renewal.
4. **Then** move the extensions to the new keys.
5. **Then** add the ML-DSA-87 signer lines, and remove the P-256 ones.
6. **Then** rotate the enrollment CA off P-256.

## Before you start

Find out what your estate has. A step below that does not apply can be
skipped. The first questions are answered on the hub, the rest on a
sample of nodes:

| Question | How to answer it | If yes |
|---|---|---|
| Is the CA P-256? | `openssl x509 -in <pki_dir>/ca.crt -noout -text \| grep 'NIST CURVE'` | Step 6. 0.2.0 made P-256 by default, and its example `hub.yaml` set it. |
| Does `hub.yaml` set `key_algorithm: ecdsa-p256`? | `grep key_algorithm hub.yaml` | Step 1, or the new hub does not start. |
| Do nodes set `require_job_signature`? | `grep -E 'require_job_signature\|job_signer_keys' node.yaml` on a sample | Steps 1, 3 and 5. |
| Does anything run extensions? | `extension_trust_keys` or `extension_pins` in `hub.yaml` or `node.yaml` | Step 4. |
| Are any builds `-fips`? | `halite-hub version` says `(fips ...)` | The FIPS lines in step 1. |
| When is each node's next renewal? | `halite-hub keys show <node>` prints `expires`. A node renews once half its certificate's life has passed: 45 days before it expires, with the default 90-day life | The deadline for step 3. |

Also:

- **A backup** of the hub's `pki/` and `state/`, as chapter 36 says. The
  new hub adds files to `pki/` and a rollback does not need them removed
  (below).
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

As chapter 36 says. At its first start the new hub:

- warns that the CA is P-256 (step 6 moves it);
- makes the ML-DSA-87 CA and serving certificate, four new files in
  `pki/` to back up with the rest;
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

Anything that reads a node's `ca.crt` as exactly one certificate must
expect two.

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

**Rolling back the hub** before step 3 is chapter 36's binary swap. It
was run: the 0.2.0 hub started on the `pki/` the new hub had changed,
ignored the four ML-DSA-87 files, and its nodes ran signed and unsigned
jobs and renewed again. That was run before a hub kept its key material in `pki/hub/`. A hub that has started with the separate directories has moved its files there, and a 0.2.0 binary looks for them in `pki/`, finds none, and makes a new CA. To roll back, move everything in `pki/hub/` back up into `pki/` first. That was not run. After the CA rotation, or once nodes are
upgraded, a rollback was not run.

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
