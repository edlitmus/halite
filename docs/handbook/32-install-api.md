# Runbook: installing the API and giving people access

<!-- abstract: Running halostat-api in front of the hub: its two certificates, its policy role, the service, accounts and tokens, and handing out access safely. -->
<!-- kind: runbook -->
<!-- index: install api; halostat-api serve; api.yaml; api_operator; tls_cert; serving certificate; accounts.yaml; account hash; token revoke; halostat-api doctor; reverse proxy; LDAP; OIDC; access for people; break-glass -->

**Use this runbook to** put the HTTP API in front of a hub, so that CI
pipelines, dashboards, chat bots and people without a shell on the hub can
drive the fleet, within limits you set.

**You will end with** `halostat-api` running as a service, a first account that
can log in and run one narrow command, and a policy in which the API's own
authority is bounded.

> **What has and has not been run.** Every step below was run as root on
> FreeBSD 15.1-RELEASE-p4, from the published v0.1.1 archive: the `api`
> operator, the policy role and binding, a self-signed serving certificate, an
> account hash, `api.yaml`, the rc.d script, `halostat-api doctor` (`3 pass, 1
> skip`), `/v1/readyz` (`ready`), a login, `POST /v1/run` of `status.uptime`
> (answered by a node), `GET /v1/nodes`, and a reboot, after which the hub and
> the API both came back. **On Linux** (Ubuntu 26.04, the shipped
> `halostat-api.service`) the same steps ran, and the check this chapter asks for
> was made: an account bound to a one-function role got `200` for
> `status.uptime`, and `403` with `no rule in [readonly] permits cmd.run against
> "web*"` for `cmd.run` and for `test.ping`, and a wrong password got `401 those
> credentials were not accepted`; after a reboot `readyz` answered `ready`.
> **TOTP** was run on FreeBSD 15.1-RELEASE-p7, unprivileged, from a source
> build at `9be16c0c`, against a lab hub and API on loopback, with codes from
> an RFC 6238 client written for the run (Python's standard library, checked
> against the RFC's Appendix B vectors) rather than from halostat. The current
> code and the next step's logged in; no code, a wrong one, one two steps old or two ahead,
> a reused one, one older than a code already used, and a right code with a
> wrong password each got the `401`. A secret written in lower case with spaces
> worked the same. A code used just before a restart logged in once more after
> it, as step 5 says. A FIPS build named the account at start and refused every
> login to it, while an account without `totp` still logged in.
> **LDAP, OIDC and TOTP on Linux** (DIVERGENCE 5.708): on Ubuntu 26.04.1, as
> root under the shipped unit, from `main` at `33dc8e21`, against OpenLDAP
> 2.6.10 over ldaps and dex v2.43.1, both with certificates from a lab CA.
> A directory group mapped by `ldap_role_map` gave its member the role. An
> unmapped group got `403 you authenticated, and none of your groups … is
> mapped`, and a group nested in the mapped one counted only with
> `ldap_nested_depth: 1`. An ID token from dex was accepted at
> `/v1/login/oidc/token`. The code flow, driven with curl, logged in only after
> `oidc_scopes: groups,email` was set: **dex sends no groups claim unless asked
> for the `groups` scope**, and without it the login got `403 … (no groups)`.
> TOTP refused a reused, old or missing code and a right code with a wrong
> password, each with `401`. Retry too soon and the login backoff answers `429`
> instead. **Not run:** TOTP under the rc.d script and with a code from an
> authenticator app; LDAP by `starttls` or `memberOf`; any other identity
> provider.

## Before you start

- A **working hub** and an operator ([chapter 30](30-install-hub.md)).
- The API runs **beside** the hub or anywhere it can reach TCP 4510. It needs
  no inbound connection from nodes.
- **Two certificates**, and an optional third, which come from different
  places and are easy to confuse:

  | Certificate | Presented to | Comes from |
  |---|---|---|
  | **Serving certificate** (`tls_cert`, `tls_key`) | the API's *clients*: browsers, `curl`, scrapers | **Your** HTTPS PKI: an internal CA, ACME, the estate's tooling. *Not* the enrollment CA, and no halostat command issues it. |
  | **ML-DSA-87 serving certificate**, optional (`tls_cert_mldsa87`, `tls_key_mldsa87`) | clients that ask for the ML-DSA-87 chain or can verify no other (one under `GODEBUG=tlsauth=pq`); every other client gets the first | **Your** PKI, as the first. Both settings or neither, and the key in its seed-only form ([operations](../operations.md#the-api-and-a-nodes-metrics-endpoint)). |
  | **Operator certificate** (`api_operator`) | the *hub* | `halostat-hub keys operator create api` |

  `keys operator create api` also writes an ML-DSA-87 operator pair. The
  API presents it to the hub on the hub's ML-DSA-87 chain, and P-384
  otherwise; without it the API cannot reach a hub run under
  `GODEBUG=tlsauth=pq`.

  The first is deliberately not from the enrollment CA: that would mean
  teaching every HTTPS client to trust the authority that issues node
  identities, a much larger thing to trust than a web server needs.
- A **decision about who logs in how**: OIDC for people if you have an
  identity provider, LDAP if you have a directory, local accounts for
  break-glass and automation only.
- A reverse proxy is optional. The API speaks HTTP/2 and HTTP/1.1 over TLS 1.3
  directly.
- 15 minutes.

## Procedure

**1. Make the API's operator certificate**, on the hub, as its account:

```sh
sudo -u halostat halostat-hub keys operator create api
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

From now on the `pki_dir` holds two operator certificates, and `halostat-hub`
commands that used to find "the" operator refuse to guess: `halostat: there are 2
operator certificates in … (api, ed); say which with --as`. Add `--as ed`
(chapter 14). The API's own certificate is not one you type commands with.

It lasts 30 days unless you pass `--lifetime`, **and nothing renews it**:
re-issue it with the same command before it expires
([chapter 37](37-certificates.md)). The API reads the pair again before each
request to the hub, so a re-issue needs no restart.

**2. Give the API a role in the policy.** The API is a *client* of the hub, so
its authority is whatever this binding grants. The API authorizes each caller
against the policy and the hub authorizes the API again, so the API's role has
to be at least as wide as the operators' and no wider than you want:

```yaml
# policy.yaml
roles:
  api-service:
    - target: '*'
      functions: ['test.ping', 'status.uptime', 'grains.item', 'state.apply']
    - target: '*'
      runners: ['manage.status', 'manage.up', 'manage.down', 'jobs.list_jobs',
                'jobs.list_job', 'cache.grains', 'event.listen', 'event.send']
    # Lets the API tell the hub which operator a runner call or a kill is
    # for, so the hub holds it to that operator's rules too. Without it
    # the hub refuses every runner call the API makes for a logged-in
    # operator.
    - act_for: ['local:*', 'ldap:*', 'oidc:*']
    # Keep only the sources that your API uses.
bindings:
  - principal: 'cert:CN=api'
    roles: ['api-service']
```

Start narrow and widen when a `403` names what is missing: its message says
`no rule in [api-service] permits manage.up against ""`. Note which runners
`GET /v1/nodes` needs: `cache.grains`, `manage.up`, `manage.down`. Restart the
hub to read the policy.

**3. Make the serving certificate** and put it, with its key, where the API
reads them. For a first run or a lab, self-signed is enough, and the names in
`subjectAltName` are what clients verify (the `CN` is ignored by every current
client):

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
    -keyout /etc/halostat/pki/api.key -out /etc/halostat/pki/api.crt \
    -days 365 -subj "/CN=$(hostname)" \
    -addext "subjectAltName=DNS:$(hostname),DNS:api.example.com,DNS:localhost,IP:127.0.0.1"
sudo chown halostat /etc/halostat/pki/api.key && sudo chmod 0600 /etc/halostat/pki/api.key
```

In production use a certificate from the CA your clients already trust. The
API reads the files on each new connection, so renewing in place (ACME, a
state) needs no restart; a pair that will not load leaves the previous one
serving and is logged once.

**4. Write `api.yaml`:**

```yaml
# /etc/halostat/api.yaml
listen: :4511
hub: hub.example.com:4510
api_operator: api
tls_cert: /etc/halostat/pki/api.crt
tls_key:  /etc/halostat/pki/api.key
accounts: /etc/halostat/accounts.yaml
token_lifetime: 12h
token_idle: 4h
metrics: true
```

`hub` here is `host:port` in one setting. The API's `pki_dir` defaults to the
hub's directory on the same machine, which is where `operator-api.crt` is; on a
separate machine copy the operator pair and the **CA certificate** (`ca.crt`,
public) into the API's `pki_dir`, and nothing else from the hub's. Copy the
ML-DSA-87 operator pair (`operator-api-mldsa87.crt`, `.key`) and
`ca-mldsa87.crt` too, if the hub has them: the API uses the pair when it is
there, and needs it to reach a hub run under `GODEBUG=tlsauth=pq`.

**5. Make a first account**, with a password hash that never touches a command
line:

```sh
sudo -u halostat halostat-api account hash
```

(it prompts with echo off; or `printf '…' | halostat-api account hash` for
provisioning, which writes the verifier only)

```
pbkdf2-sha512$600000$NA8tWPw90G2qxQNp3ngKMA$G6LE1wf61dzDc8Xlz…
```

```yaml
# /etc/halostat/accounts.yaml   mode 0600, owner halostat, never in git
accounts:
  alice:
    hash: 'pbkdf2-sha512$600000$NA8t…'
    roles:
      - webops
```

and give `webops` a narrow role in `policy.yaml`
([chapter 26](26-authorization.md)). A role named here that does not exist
in the policy grants nothing, silently, so check with `halostat-hub policy
show`.

**A second factor** (TOTP, RFC 6238) is a `totp` line on the account: a base32
secret, made fresh for each person. halostat has no command that makes one, or a
QR code, so make it with anything that gives random bytes and type it into the
authenticator app:

```sh
python3 -c 'import base64, secrets; print(base64.b32encode(secrets.token_bytes(20)).decode())'
```

```yaml
  alice:
    hash: 'pbkdf2-sha512$600000$NA8t…'
    totp: 'JBSW…'
    roles:
      - webops
```

`halostat-api account list` then shows `second_factor: True` for the account. The
code goes in the login body as `code`:

```json
{"username":"alice","password":"…","code":"123456","eauth":"local"}
```

A code logs in once. The same code again gets the same `401` as a wrong
password, and so does a code more than one 30-second step from the API's clock.
The record of used codes is kept in memory, so a code used in the ninety
seconds before the API restarts works once more after it. A FIPS build refuses
every login to an account with `totp`, and names those accounts when it starts
([chapter 28](28-hardening.md)).

**6. Install the service and start it.** The unit runs as the `halostat`
account, with its token store under `StateDirectory`:

```sh
# Linux
sudo install -m 0644 service/systemd/halostat-api.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now halostat-api

# FreeBSD
sudo install -m 0555 service/rc.d/halostat_api /usr/local/etc/rc.d/
sudo sysrc halostat_api_enable=YES && sudo service halostat_api start
```

**7. For directory or identity-provider login**, add the `ldap_*` or `oidc_*`
settings to `api.yaml` (a role map is mandatory: a group with no entry grants
nothing, and an issuer with no map is refused at start). The settings are in
the reference, and the complete examples in `examples/api.yaml`.

## Verify

```sh
halostat-api doctor
```

```
halostat-api doctor — /etc/halostat/api.yaml

  pass  configuration validity           …/api.yaml loads; not compared with what the service is running: the running API records nothing to compare it with
  warn  certificate validity and expiry  the certificate this service presents expires in 2 days
                                         Renew before it lapses.
                                         The certificate this service presents: no halostat command issues it. Renew it from the CA that issued it …
  pass  connectivity                     127.0.0.1:14510 answered in 5ms: halostat-hub 0.1.0-… ok
  pass  FIPS mode consistency            neither the kernel nor this build is in FIPS mode

  3 pass, 1 warn
```

(That warning was real: the lab's self-signed serving certificate had three
days of life, and `doctor` said so. This is what it is for.) Then use it as a
client would:

```sh
curl -s --cacert /etc/halostat/pki/api.crt https://localhost:4511/v1/readyz
curl -s --cacert /etc/halostat/pki/api.crt -X POST https://localhost:4511/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"…","eauth":"local"}'
```

You should see `ready` and a JSON token. Run the one command alice is allowed
(`POST /v1/run` with `status.uptime` on `web*`) and the one she is not
(`cmd.run`), and confirm a `403` with a reason
([chapter 27](27-http-api.md) has the requests). A role you grant should be
**checked by trying to exceed it**.

## If it goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| `this service needs a serving certificate; set tls_cert and tls_key` | The pair is not configured | Step 3 and 4 |
| `/v1/readyz` says `not ready` | The API cannot reach the hub (wrong `hub`, firewall), or the hub refuses its operator certificate (expired, revoked, missing, or from a retired CA); the reason is in the API's log | `halostat-api doctor` |
| `403 no rule in [api-service] permits … against ""` | The API's own role lacks a runner an endpoint uses internally | Add the named runner to `api-service`; restart the hub |
| `403 no rule in [webops] permits …` | The person's role lacks it | Widen deliberately, or it is working |
| A policy change has no effect | The hub reads the policy at start; the API reads it again on a change | Restart the hub. The API takes about a second; if it does not, its log says whether the file loaded |
| `503 the policy file does not load` | `policy.yaml` was saved with a mistake, and the API authorizes nothing until it is fixed | The API's log names the error; fix the file |
| `curl` fails with no message under `-s` | The serving certificate lacks the name you used in `subjectAltName` | Re-issue with the name; `-v` shows the verification error |
| `401` for the right password | Typo in the hash, or the account file is not readable by the service account | `doctor`, the log (it says which of "no such account" and "wrong password" it was) |
| `429` on login | The name is in a backoff window after failures from this address, or this address has spent its budget of failures across names | Wait for `Retry-After`; it doubles to 15 minutes. Another address is not held |
| Tokens vanish after a restart | `state_dir` is not persistent | Check the token store is on durable storage |

To **disable a person immediately**: set `disabled: true` on the account
in `accounts.yaml`, or remove it. The API reads the file again when it
changes, with no restart: her next request with a token is refused, she
cannot log in, and an event stream she has open ends within five seconds.
Her tokens are revoked once the file has held the change for ten seconds,
whether or not she uses them again, so putting her back afterwards does
not bring them back. A file you saved with a mistake in it refuses every
local account until it is fixed, and the log says why.

To **take a role away** while leaving the account enabled, the file to
change is `policy.yaml`. The API reads it again when it changes, with no
restart, once it has stayed the same for a second, so that a file caught
part-way through being saved is never used (DIVERGENCE 5.979). Remove
the binding, wait for the API's log to say it read the file again, and
then revoke the tokens already issued: `halostat-api token revoke
--principal local:alice`. A token keeps the role names it was issued
with, so a binding removed does not shrink a token already held; a rule
taken off a role does, at the next request. Revoke before the file is
read again, and a login in between gets the old role for a whole
`token_lifetime` (5.909). The hub still reads the policy only at start,
so restart it too if the role is one the hub judges as well.

A `policy.yaml` saved with a mistake makes the API authorize nothing,
and answer `503`, until it is fixed. It does not go on using the last
copy that loaded, because that copy still holds the grant you were
removing.

**Save the file whole**: write a copy beside it and `mv` the copy into
place. An editor that saves in place, or `cat >`, leaves the file
part-written for a moment. If the API reads it while it is empty, or only
its comments or `accounts:` are there, it refuses local accounts until the
write finishes and decides nothing (DIVERGENCE 5.858). A file read just
after one complete account looks like a file that removes everyone after
it, so they are refused until the write finishes; their tokens are revoked
only if the file stays that way for ten seconds (5.858.1). A save that
pauses longer than that part-way, such as `cat >` typed by hand, still
revokes them. A file with no accounts says `accounts: {}`; an empty one
is refused.

For an LDAP or OIDC
identity, or to end tokens at once without touching the file, use
`halostat-api token revoke --principal ldap:alice` (or `local:alice`, `oidc:…`: the
method is part of the principal). To see who holds tokens:
`halostat-api token list`.

## Key ideas

- Two certificates: **serving** (from your HTTPS PKI) and **operator** (from
  `keys operator create api`; not auto-renewed; re-issue before it expires).
- The API's authority is the **policy role of `cert:CN=api`**; it
  authorizes callers too, so both ends need the grant.
- **Restart the hub** after a policy change; the API reads the file again
  by itself.
- Use OIDC or LDAP for people; keep local accounts for break-glass and
  automation, with narrow roles.
- `halostat-api doctor`, then a request **inside** and a request **outside** the
  role, is the acceptance test.

Next: [configuring halostat](33-configuration.md).
