# Runbook: certificate operations

<!-- abstract: Every certificate in the estate, who renews it, how to see how long it has, how to renew or replace each, and how to plan for the one thing that does not renew: the CA. -->
<!-- kind: runbook -->
<!-- index: certificate; renewal; expiry; halostat-node renew; renew --force; node.key.renewed; operator certificate reissue; serving certificate; API certificate; CA expiry; CA rotation; halostat_hub_ca_expiry_seconds; keys expiring; openssl x509; certificate_lifetime; clock skew; key rotation; enroll --force; ML-DSA-87 certificate; node-mldsa87.crt; operator ML-DSA-87 pair; tls_cert_mldsa87; metrics_tls_cert_mldsa87; tlsauth=pq -->

**Use this runbook to** know every certificate halostat uses, never be surprised
by an expiry, and replace any of them.

**You will end with** an inventory of what expires when, an alert on each, and a
dated plan for the CA.

## Before you start

Know the inventory: who holds each certificate, and what renews it. Some renew
themselves; operator certificates do not, and the CAs have no renewal at all.

| Certificate | Held by | Lifetime | Renewed by |
|---|---|---|---|
| **A node's** (`node.crt`) | the node | 90 days (`certificate_lifetime`) | **The node**, at half its life, automatically while `connect` runs |
| **The hub's serving** (`hub.crt`) | the hub | the same | **The hub**, at half its life, without a restart |
| **An operator's** (`operator-<name>.crt`) | a person, a CI job, **the API**, a scraper | 30 days by default (`--lifetime`) | **Nobody**, unless you run `keys operator renew <name>` from a timer or a state: it renews both halves, keeping the keys, when either has under 30 days left (`--within`), and otherwise does nothing. |
| **The API's serving** (`tls_cert`) | `halostat-api` | whatever you issued | **You**: your HTTPS PKI, ACME or a state. Picked up without a restart. |
| **A node's metrics serving** (`metrics_tls_cert`) | a node, if enabled | whatever you issued | **You** |
| **The enrollment CA** (`ca.crt`) | the hub; every node pins it | ten years | **You**, with `halostat-hub keys rotate-ca` (see section 6). |
| **A node's ML-DSA-87** (`node-mldsa87.crt`) | the node, from its first renewal after it holds the ML-DSA-87 CA; a relay, in `relay_pki_dir`, the same way | as `node.crt` | **The node**, in the same renewal as `node.crt`. A renewal that cannot get it removes the old one, so the node presents P-384 rather than an expired certificate. |
| **The hub's ML-DSA-87 serving** (`hub-mldsa87.crt`) | the hub | as `hub.crt` | **The hub**, by the rule for `hub.crt` |
| **An operator's ML-DSA-87** (`operator-<name>-mldsa87.crt`) | beside each operator certificate | as its P-384 one | As its P-384 one: `keys operator create` re-issues both, and `keys operator renew` renews both. Salt's `x509` states can renew only the P-384 one. |
| **The API's and a node's ML-DSA-87 serving**, optional (`tls_cert_mldsa87`, `metrics_tls_cert_mldsa87`) | `halostat-api`, a node | whatever you issued | **You**, as the P-384 one beside it |
| **The ML-DSA-87 CA** (`ca-mldsa87.crt`) | the hub; every node holds it in `ca.crt` | ten years | **Nobody**: there is no rotation; it is replaced by removing it ([operations](../operations.md#the-ml-dsa-87-ca)) |

Every ML-DSA-87 certificate is a second credential beside a P-384 one, for a
peer that asks for the ML-DSA-87 chain or can verify no other (one under
`GODEBUG=tlsauth=pq`). Every other peer is shown, and shown by, the P-384 one, so
a missing ML-DSA-87 certificate affects only those peers.

An enrollment CA, serving certificate or node certificate that is still
**P-256** is refused by `halostat-hub` and `halostat-api` by default: the hub
stops at start, or names the nodes, and says to run with
`GODEBUG=tlsauth=all` until `keys rotate-ca` or `renew --force` has moved it
to P-384 ([chapter 28](28-hardening.md), DIVERGENCE 5.804.10).

(Signing keys for extensions and jobs are keys, not certificates, and do not
expire; see [chapter 29](29-extensions.md) and
[chapter 28](28-hardening.md).)

Clocks matter. A certificate carries a validity window, so a node with a
clock far from the hub's cannot connect. `halostat-node doctor` reports the skew.

## Procedure

### 1. See what you have

Everything below changes nothing.

**One program's view:**

```sh
halostat-hub doctor
```
```
  pass  certificate validity and expiry  operator ed: 29 days left; the enrollment CA: 3649 days left; this hub's certificate: 89 days left
```
```sh
halostat-node doctor      # …the hub's CA: 3649 days left; this node's certificate: 89 days left
halostat-api doctor
```

`doctor` warns two weeks ahead of a node's expiry and 30 days ahead of the
CA's, and warns of an operator or serving certificate nearing its end. A node
that is *connected* keeps its connection past its certificate's expiry and is
refused only on the next one, so the symptom of an expired certificate
appears at a **restart**, not at the expiry.

**The fleet's view**, from the hub's metrics ([chapter 34](34-monitoring.md)):

```
halostat_hub_keys_accepted            3
halostat_hub_keys_expiring            0      # certificates ending within 30 days
halostat_hub_keys_expired             0
halostat_hub_soonest_certificate_expiry_seconds   …
halostat_hub_ca_expiry_seconds        3.15e+08     # about ten years
```

and for any one certificate file:

```sh
openssl x509 -noout -serial -subject -enddate -in /etc/halostat/pki/node/node.crt
```
```
serial=177C87DA328B89F822B515FAF89C62CC
notAfter=Jan  9 19:34:04 2027 GMT
```

**Alert on these** and on the CA long before it matters: page on
`halostat_hub_keys_expired > 0`, ticket on `keys_expiring > 0` that does not clear,
and put the CA's date in a calendar *now*.

### 2. Node certificates

They renew themselves: a running `halostat-node connect` checks its certificate
at start and every twentieth of its life, and past halfway asks the hub for a
new one with a **fresh key**, presenting the old certificate as proof. The hub
revokes the old serial; the node reconnects on the new one within a second. A
failed renewal is logged, tried again at the next check, and the old
certificate keeps working until it expires.

A node that holds the hub's ML-DSA-87 CA also asks, in the same renewal, for an
ML-DSA-87 certificate with its own fresh key, `node-mldsa87.crt` and
`node-mldsa87.key`, and presents it where the hub shows the ML-DSA-87 chain.
The old one is removed before the new pair is installed. If the ML-DSA-87 half
cannot be had, the renewal logs why and the node goes on with P-384 alone.

The cases that need you:

- **A node that is not running `connect`** (stopped, or used only with
  `--local`) is never renewed. Run `halostat-node renew` from cron on such
  machines. Before the halfway point it prints the date and changes nothing, so a
  daily line is harmless:

  ```
  $ halostat-node renew
  the certificate is good until 2027-01-09T18:24:45Z; renewal is due at half its life
  ```

- **Force it** when you want a new key now (a suspected leak, a changed
  algorithm):

  ```
  $ halostat-node renew --force
  renewed: web1.lab expires 2027-01-09T19:34:04Z
  the previous key is at …/pki/node/node.key.renewed.20261011T193404
  ```

  The serial changed, the hub's `keys list` showed a new fingerprint, and the
  node never stopped answering. The old key is kept beside the new one in case
  the new identity turns out to be bad, and removed after the *next*
  successful renewal; so a node holds one at a time. `--key-algorithm` changes
  the algorithm. A new key is P-384 by default, and a renewal keeps the
  algorithm of the key the node already has. The hub refuses a renewal when the
  node's record holds 8 live serials that renewals replaced (DIVERGENCE
  5.573). Until the oldest of them expires, a node cannot rotate its key again.
  The refusal names that date in UTC. A node that renewed 8 times in a burst
  is refused until the instant its certificate expires, because the serials it
  replaced expire with it, so waiting leaves it with none (5.841). The way
  out that keeps the node's certificate and key is `halostat-hub keys
  reset-renewals <node> --reason <text>` (5.843). It gives the node its 8
  back at once, moves the replaced serials to the deleted certificates so
  they stay denied and on the CRL until they expire, and records who ran it;
  `halostat-hub keys resets [<node>]` lists those records. `--dry-run` shows
  what would move. The node's next renewal is allowed, and the ninth after
  that is refused again. The other way out is `halostat-hub keys delete <node>`
  and then `halostat-node enroll --force` on the node, which is a new identity;
  the certificate it had stays denied until it expires. The refusal says when
  waiting is not enough.
  A renewal the hub asked for during a CA rotation, because the node's record
  holds an older bundle than the hub's CAs, is not counted (5.838); the one
  that brings the node level is the last such, and the next counts.
- **A node's identity must be replaced** (the machine was cloned, restored
  from an old image, or its key leaked): `halostat-hub keys revoke` it, then
  enrol again from a fresh key (`halostat-node enroll --force` moves the old key
  aside as `node.key.<UTC time>`, which is never removed: re-enrolling was an
  operator's decision). `enroll` sends its request without a client
  certificate, so you do not move `node.crt` aside. The certificate can be
  revoked or expired.

  The hub still holds the record of the node, and it refuses a new key for
  that name. Delete the record first. If you do not, the node prints
  `halostat: /v1/enroll: enrollment refused; the hub's log says why` and
  `the new key was discarded; this node keeps the certificate and key it had`.
  The node exits `1`. Only the hub log gives the reason:
  `enrollment refused: <node> is already known by a different key
  (<fingerprint>); delete the record first if the node was rebuilt`.

  1. On the hub, run `halostat-hub keys delete <node>`. It prints `deleted <node>`
     and `serial <…> stays denied until it expires at <time>`.
  2. On the node, run `halostat-node enroll --force`. It prints the pending block
     and exits `2`.
  3. On the hub, run `halostat-hub keys accept <node>`.
  4. On the node, run `halostat-node enroll`. It prints
     `enrolled: <pki_dir>/node/node.crt` and exits `0`. The old key stays as
     `node.key.<UTC time>`.
  5. Start `halostat-node connect`.

  This sequence ran on FreeBSD 15.1 (go1.27.4, loopback, manual enrolment),
  against a revoked certificate and against an expired one
  (`certificate_lifetime: 60s`). Both cases are the same. After step 5,
  `halostat-hub runner manage.status` showed the node up and `test.ping`
  returned `True`. Before the fix, `enroll --force` sent the held `node.crt`.
  The hub then ended the handshake with `tls: bad certificate` (revoked) or
  `tls: expired certificate` (expired). The log line of the node now says:
  `if this node should be in the fleet, delete its record on the hub:
  halostat-hub keys delete <node>, then enrol it again here: halostat-node enroll
  --force`.

A node on a build before the automatic-renewal change does not renew itself.
If any of yours are that old, upgrade them
([chapter 36](36-upgrades.md)), and until then run `renew` daily from cron.

### 3. The hub's serving certificate

The hub renews it at half its life, replaces it in memory, and keeps serving
without a restart. If its **names** must change (a new DNS alias), stop the hub, remove
`pki_dir/hub/hub.crt` and `pki_dir/hub/hub-mldsa87.crt` (keep the keys), and start it with `--names` listing every
name nodes dial, `localhost` and `127.0.0.1` included: `--names` replaces the
default names, it does not add to them. It issues a fresh certificate that
chains to the same CA, so no node changes. **Restarting with new `--names` and
leaving `hub.crt` in place changes nothing**: the certificate is only issued
when there is none or it is past half its life (`servingCertificate` in
`cmd/halostat-hub/serve.go`, seen on a FreeBSD host: the old names stayed until
the file was removed). Check with `openssl x509 -in pki_dir/hub/hub.crt -noout
-ext subjectAltName`.

### 4. Operator certificates

They are the ones people forget, because they last only 30 days and nothing
renews them. Re-issue with the same command, as the hub's account, in place:

```sh
sudo -u halostat halostat-hub keys operator create ed --lifetime 720h
sudo -u halostat halostat-hub keys operator create api              # the API's own
```

```
operator  api
principal cert:CN=api
cert      /etc/halostat/pki/hub/operator-api.crt
key       /etc/halostat/pki/hub/operator-api.key
cert      /etc/halostat/pki/hub/operator-api-mldsa87.crt (ML-DSA-87)
key       /etc/halostat/pki/hub/operator-api-mldsa87.key (ML-DSA-87)
expires   2026-11-10T19:18:15Z
```

Re-issuing writes the ML-DSA-87 pair again too, so the two expire together.
Two details. **Re-issuing does not revoke the previous certificate**, so
nothing in flight is refused. And **no restart is needed** for the API: it
reads the pair again before each request to the hub. The one exception is
the ML-DSA-87 pair's first appearance, when `api` was last issued before the
hub had its ML-DSA-87 CA: the API looks for that pair at startup, so restart
it once after the re-issue that first writes it. Give a scraper or an
automation identity a long lifetime *on purpose* (`--lifetime 8760h`), since it
cannot notice its own credential expiring, and put a date on when you will
re-issue it. The example tree (`halostat.certs`) re-issues the API's operator
certificate a week before it expires, from a state.

To end a person's access immediately, `halostat-hub keys revoke` is for *nodes*;
for an operator remove their binding from `policy.yaml` and restart the hub
and API, since the certificate is still valid but is bound to nothing.

### 5. The API's and a node's serving certificates

These come from **your** PKI and are read on each new connection, so renewing
in place needs no restart:

```sh
# ACME client, or a state:
x509.certificate_managed …    # see the module reference
```

`halostat-api doctor` warns when its presented certificate is near expiry (the
warning appeared on a three-day lab certificate, as it should). For a scraper,
the certificate it verifies is *this* one, or the CA that signed it; if you use
a self-signed certificate, every renewal is a new certificate to trust, which
is why an internal CA is better.

Either may also serve an ML-DSA-87 pair beside its P-384 one
(`tls_cert_mldsa87` and `tls_key_mldsa87` in `api.yaml`,
`metrics_tls_cert_mldsa87` and `metrics_tls_key_mldsa87` in `node.yaml`), for a
client that asks for that chain or can verify no other. It is read again on
change like the first, and `halostat-api doctor` checks its expiry too; a node's
`doctor` checks neither metrics certificate. Making one with OpenSSL, and the
key form Go needs, is in
[operations](../operations.md#the-api-and-a-nodes-metrics-endpoint).

### 6. The CA: plan it now

The enrollment CA lasts **ten years**. `halostat-hub keys rotate-ca` replaces it
with no node enrolling again: `begin` trusts a new CA beside the old one,
`switch` issues from the new one, `finish` drops the old one, and `status`
says what is still waiting between them (the operations guide, "Rotating the
enrollment CA"). While it runs, `ca.crt` holds both CAs and `doctor` checks
each (a node on the hub host keeps its own `ca.crt` in `pki_dir/node`, so its renewals cannot change the hub's in `pki_dir/hub`). A hub warns 30 days before expiry, which is not enough time for a fleet
to be rotated unhurried. The honest plan is:

1. **Write the date down** (`halostat-hub doctor` shows days left) and set
   calendar reminders at 2 years, 1 year and 6 months.
2. **Know the procedure**: read "Rotating the enrollment CA" in the
   operations guide. Issue again every certificate the CA signed that sits
   outside the PKI directory before `finish`, which `status` cannot see (it
   says `not counted:` and `finish` repeats it). The
   lost-CA procedure of [chapter 35](35-backup-and-recovery.md), a new hub CA
   and every node enrolled again, is for a CA whose key is gone, not for expiry.
3. **Rehearse it** on the lab at least once before year eight.
4. Consider holding the CA key in a KMS through the signer interface so its
   protection does not depend on a file.

A CA compromise, as opposed to expiry, is handled by the same replacement and
is in [chapter 40](40-incidents.md).

## Verify

- [ ] `halostat-hub doctor` shows the operator, CA and hub certificates with
      comfortable margins.
- [ ] `halostat_hub_keys_expiring` and `halostat_hub_keys_expired` are 0.
- [ ] Every operator certificate has an owner and a re-issue date, the API's
      first among them.
- [ ] Calendar entries exist for the CA.
- [ ] You have seen a forced renewal succeed (`renew --force`) and the node keep
      answering.
- [ ] Nodes that do not run `connect` have a `renew` line in cron.

## If it goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| A node cannot reconnect after a restart: `certificate has expired` | It was not renewed (stopped, or an old build) and the connection that kept it alive ended | `renew --force` needs the old certificate to still be valid. If it is not, delete the record of the node on the hub. Then run `halostat-node enroll --force` on the node, and accept it on the hub |
| `halostat-hub run` fails: certificate rejected | Your operator certificate expired | Re-issue it |
| The API answers `readyz: not ready` after 30 days | Its operator certificate to the hub expired | Re-issue `api`; no restart |
| Browsers or scrapers reject the API | The serving certificate expired or lacks the name | Re-issue from your PKI; check `subjectAltName` |
| `renew` says the certificate is "good until …; renewal is due at half its life" | It is early | Nothing; or `--force` |
| Handshakes fail with `not yet valid` | Clock skew | NTP; `halostat-node doctor` |
| Many nodes expire at once | They were all enrolled at once and none was running `connect`, or the hub was down at renewal | Stagger by enrolling in waves; renew with `--force` in batches |

## Key ideas

- **Nodes and the hub's serving certificate renew themselves;** operator
  certificates, the API's serving certificate, and the CA do not.
- Operator certificates last 30 days: **put a re-issue on a calendar or in a
  state**, the API's especially.
- `renew --force` swaps a node's key without interrupting it; the previous key
  is kept beside it.
- **Expiry bites at the next connection**, so alert early, on `doctor` and the
  `halostat_hub_keys_*` metrics.
- The CA has ten years and a rotation, `keys rotate-ca`: **write the date down
  and rehearse the rotation.**

Next: [scaling](38-scaling.md).
