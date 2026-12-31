# Runbook: installing and enrolling nodes

<!-- abstract: Putting the agent on a machine and bringing it into the fleet: one node by hand, many with tokens, and what to do about images. -->
<!-- kind: runbook -->
<!-- index: install node; enroll; enrolment; halostat-node enroll; halostat-node connect; node.yaml; hub_fingerprint; bootstrap token; --token; image bake; cloud-init; golden image; node_id; first highstate; rc.d enrol; startup_states; decommission -->

**Use this runbook to** add a machine to the fleet: install the agent, give
it its identity, get an operator or a token to admit it, and see it apply its
first state.

**You will end with** a connected node that appears in `manage.status`,
answers `test.ping`, and has applied (or rehearsed) its highstate.

> **What has and has not been run.** Manual enrolment, the rc.d script (which
> enrols if there is no certificate) and a first state were run on FreeBSD
> 14.5-RELEASE-p1 as root, against a hub on FreeBSD 15.1, from the published
> v0.1.1 archive. The two hosts could not reach each other's port 4510 (the
> lab's firewall opens only SSH), so the node dialled `localhost:4510` through
> two SSH tunnels to the hub; the TLS, the pinned fingerprint and the
> enrolment were end to end, the network path was not. The node showed in
> `manage.status` as `up`, answered `test.ping`, applied the playground state
> (first run changed things, the second changed nothing, a hand edit was
> repaired), and exited `0` then `2` on the local runs. **On Linux**, a node on
> Debian 13 (kernel 6.12.111) was enrolled the same way against an Ubuntu 26.04
> hub and started under the shipped systemd unit; it applied the same state
> (`changed=3`, then nothing), exited `0` then `2` locally, and after both
> hosts were rebooted with nothing touched but the tunnel, the node retried
> and came back `up`. **Token enrolment** was run there too, with its refusals
> (below). **Later runs** (DIVERGENCE 5.626): a FreeBSD 15.1 node in a bastille
> jail enrolled by token against a FreeBSD 14.5 hub in another jail on the same
> machine, over the jail network (no tunnel). A Linux node, `host-b` (Ubuntu
> 24.04.5, arm64), enrolled by token against the hub on `host-a` over the VPC
> on port <port> (no tunnel). Both hosts were shared and not fresh. Enrolment
> over a real network between two hosts is therefore run on Linux. On FreeBSD
> the two jails shared one machine and a loopback interface, so the network
> path was not a wire. **On fresh Vultr instances over a real network**
> (DIVERGENCE 5.708, `main` at `33dc8e21`, no tunnels), token enrolment ran
> against an Ubuntu 26.04 hub on AlmaLinux 8.10, Alpine 3.24, openSUSE Leap
> 16.0, Debian 13 under sysvinit and Ubuntu 22.04.5, and on Rocky Linux 9.8
> against its own FIPS hub. Each answered `test.ping`, applied the playground
> state twice, and came back `up` after a reboot. On the Alpine and sysvinit
> rows step 5 used an init script written for the run (issue 812). The OpenRC
> and sysvinit scripts that now ship in `service/openrc` and
> `service/sysvinit` were written after it and **have not been run** on
> either (DIVERGENCE 5.719). A FreeBSD 14.5-RELEASE-p3 node enrolled
> against a FreeBSD 15.1 hub over the wire, and came back `up` after a reboot,
> started by the rc script. It was enrolled twice through the rc script with
> tokens that began with `-`, minted by a hub from before ledger 5.674: once
> by `halostat_node_token`, once by `halostat_node_token_file`. Both enrolled and
> started. **Not run:** nuageinit (see the user-data section), arm64, and a
> FreeBSD node on hardware.

## Before you start

You need:

- A **running hub** ([chapter 30](30-install-hub.md)) and its **CA
  fingerprint**, delivered by a route an attacker on the network cannot
  tamper with.
- The machine, with **root**: the agent installs packages and manages
  services, so it runs as root.
- **Outbound TCP to the hub's port 4510** from the machine, and the hub's name
  resolving. No inbound ports.
- The **release archive** for the machine's platform (verify it as in
  [chapter 30](30-install-hub.md) step 1), or a source checkout.
- Working **time** (NTP): certificates have validity dates.
- A **node ID** you can live with: it is permanent, it appears in every log,
  and targeting is by it. `web1.prod.example.com` is better than `ip-10-0-3-7`.
  The default is the fully qualified domain name.

## Procedure

### One node, by hand (manual enrolment)

**1. Install the program.** Only `halostat-node` is needed.

```sh
sudo install -m 0755 bin/halostat-node /usr/local/bin/
sudo install -d -m 0755 /etc/halostat
sudo install -d -m 0700 /etc/halostat/pki /var/lib/halostat-node /var/cache/halostat-node
sudo install -d -m 0750 /var/log/halostat
sudo install -m 0644 man/man8/halostat-node.8 /usr/local/share/man/man8/
halostat-node version
```

(FreeBSD: `/usr/local/etc/halostat` and `/var/db/halostat-node` instead.) A node runs
as root, so these are root-owned. The state and cache directories are the
node's own and not the hub's `/var/lib/halostat`: on a host that runs both,
the hub's account owns that one, and the node trusts what it keeps here. On a FreeBSD host with no packages,
`/usr/local/bin` does not exist, and the first `install` fails with
`install: /usr/local/bin: No such file or directory`. Run
`sudo install -d -m 0755 /usr/local/bin` first.

**2. Write `node.yaml`.** The fingerprint goes here so the agent and the
service files need nothing else:

```yaml
# /etc/halostat/node.yaml
hub: hub.example.com
hub_fingerprint: '3e:3e:f8:89:28:58:16:7d:52:0c:75:2c:b5:d4:74:0b:ce:bf:dd:96:2f:9f:ab:88:ad:b6:57:a4:de:fd:ab:08'
node_id: web1.prod.example.com
```

Other settings (all optional) are in `examples/node-with-hub.yaml`: the
`hub_port` if you moved it from 4510, `returner`, `require_job_signature` and
`metrics_listen`. The `schedule` and `beacons` settings are in
[chapter 23](23-scheduler-and-returners.md) and [chapter 19](19-beacons.md).
Setting `node_id` explicitly is
the right habit on anything whose host name might change.

**3. Ask to enrol.**

```sh
sudo halostat-node enroll
```

```
node        web1.prod.example.com
fingerprint cd:6e:55:75:a9:0e:80:9b:75:1b:d5:5b:e6:6e:2c:82:37:df:f8:67:b9:6b:ae:91:92:2b:a3:b6:92:c0:4a:7f
hub         https://hub.example.com:4510

the request is waiting for an operator to accept it.
on the hub: halostat-hub keys accept web1.prod.example.com
run this again, or pass --wait, once it has been accepted.
```

Before that block the agent writes a few JSON log lines to standard error
(`fetched the hub CA and matched the pinned fingerprint`, and so on); on a
terminal they are interleaved with it. If you start the rc.d script after
enrolling by hand, its own enrol step prints `this node already holds a
certificate … --force starts again from a new key` and carries on: harmless.

Exit status `2` means *pending*: neither success nor failure. The node made its
private key (in `pki_dir`, mode `0600`; it never leaves) and sent a request.
The **fingerprint it printed is the node's own**.

**4. On the hub, compare and accept.** The step that matters:

```sh
halostat-hub keys list                         # the pending request, with its fingerprint
# compare that fingerprint with the one printed on the node, by another route:
# the node's console, a ticket, a call. Then:
halostat-hub keys accept web1.prod.example.com
```

```
accepted web1.prod.example.com (cd:6e:55:75:…), expires 2027-01-09T18:24:45Z
```

**5. On the node, collect the certificate and start the agent.**

```sh
sudo halostat-node enroll
```
```
enrolled: /etc/halostat/pki/node/node.crt
```

```sh
# Linux
sudo install -m 0644 service/systemd/halostat-node.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now halostat-node

# FreeBSD (the script also runs `enroll` for you if there is no certificate)
sudo install -m 0555 service/rc.d/halostat_node /usr/local/etc/rc.d/
sudo sysrc halostat_node_enable=YES
sudo service halostat_node start

# Alpine, or any Linux booted by OpenRC
install -m 0755 service/openrc/halostat-node /etc/init.d/halostat-node
rc-update add halostat-node default
rc-service halostat-node start

# Debian booted by sysvinit
sudo install -m 0755 service/sysvinit/halostat-node /etc/init.d/halostat-node
sudo update-rc.d halostat-node defaults
sudo service halostat-node start
```

On FreeBSD the rc script enrols if the node holds no certificate, and
refuses to start until it does, printing the `keys accept` line to *your*
terminal rather than into a log. The systemd unit has no equivalent: enrol
before you start the unit. Nor do the OpenRC and sysvinit scripts.

(Alpine has no `sudo` until you install it; run those lines as root.) `make
install` from a source checkout picks the right one of the four for the host
it runs on, by asking which init is there. The OpenRC script runs the agent
under `supervise-daemon`, which restarts it when it dies, but gives up after
six deaths in a minute. A node whose enrollment was revoked exits `1` at
every start, because the hub refuses its certificate, so the cap should stop
it as it stopped a node exiting `1` at every start in the lab: six exits in
27 seconds. The revoked node itself has not been run under the cap since
that change (DIVERGENCE 5.730). It still starts at every boot until you
remove it with `rc-update del halostat-node`.
The sysvinit script has no supervisor: a node that crashes stays down until
it is started again. Both log to `/var/log/halostat-node.log`, and neither
takes `reload`: change the configuration and restart. Settings go in
`/etc/conf.d/halostat-node` (OpenRC: `halostat_node_config`, `halostat_node_args`)
or `/etc/default/halostat-node` (sysvinit: `HALOSTAT_NODE_CONFIG`,
`HALOSTAT_NODE_FLAGS`). Both scripts were run on Alpine 3.24 with OpenRC 0.63
and on a sysvinit Debian 13 (DIVERGENCE 5.719.3).

### Many nodes: token enrolment

A fleet that scales automatically cannot wait for a person. Use **bootstrap
tokens**, which are single-use, short-lived, scoped and recorded.

**1. Once, on the hub**: set `enrollment_mode: token` in `hub.yaml` and
restart it. (In the default `manual` mode a token is ignored, silently, and the
node simply waits for a human.)

**2. Per node, mint a token**, as narrow as you can, **as the hub's account**
(`sudo -u halostat`, as in chapter 30 step 7), and not as root:

```sh
sudo -u halostat halostat-hub keys token create --ttl 1h --nodes 'web*.prod.example.com' --cidr 10.0.0.0/8
```
```
token   hbt_hGEdAZlZwXYk8NfwdA2fN4MehdMd_CRfRyrOhIVwiRQ
id      76a2a42b6f08
expires 2026-11-17T20:08:56Z
uses    1
nodes   web*.prod.example.com
from    10.0.0.0/8

The hub stores only a digest: this is the only time the token is shown.
```

**Why "as the hub's account" matters, from a run that did it wrong.** The token
store is a directory, `state_dir/keys/tokens`. Created by `halostat-hub keys token
create` run as root, it was `root:root 0700` inside a directory owned by
`halostat`, and the hub, running as `halostat`, could not read it. Every enrolment
with a token was then refused. The node saw only `halostat: /v1/enroll:
enrollment refused; the hub's log says why`; the hub's log said `reading the
token store at /var/lib/halostat/keys/tokens: open …: permission denied`. The
fix is to create tokens as `halostat` (after removing the root-owned `tokens`
directory and restarting the hub), and the tokens that root made are lost, so
make new ones. `accept`, `list` and `delete` worked when run as root in the same session
because the store already handed its *files* to the directory's owner; the
token store's *directory* was the one thing it did not.

That is fixed on `main` (DIVERGENCE 5.285, #317) and will be in the release
after v0.1.1: `keys token create` run as root now makes the directory, and any
parent it has to make, belong to the account that owns the one above, and puts
a wrongly owned `tokens` directory right the next time root mints a token (tokens
root made *before* are files root owns and are not changed, so make new ones).
The hub also warns at start in token mode when it cannot read the store (`the
token store cannot be read, so no token will be accepted`, with a `chown`
hint). With v0.1.1 and earlier, keep to `sudo -u halite`. Running it as the hub's
account is still the right habit: it is the one place the file's owner is not a
decision anyone has to remember.

**3. Give the node the token and let it enrol**, with the fingerprint still
required:

```sh
sudo halostat-node enroll --token='hbt_hGEdAZlZwXYk8NfwdA2fN4MehdMd_CRfRyrOhIVwiRQ'
```
```
node        web2.lab
fingerprint 56:2f:f9:5d:…
hub         https://hub.example.com:4510

enrolled: /etc/halostat/pki/node/node.crt
```

and start the agent. What the hub did with each kind of bad request, seen on
the Linux hosts (the node always prints the same line, `enrollment refused; the
hub's log says why`; these are the log's reasons):

| Request | Hub log |
|---|---|
| a token made with `--cidr 10.0.0.0/8`, from elsewhere | `bootstrap token … admits 10.0.0.0/8, and this request came from [::1]:58010` (the address is the one *the hub sees*; behind a tunnel or a proxy it is theirs) |
| a token made with `--nodes 'web*.lab.example.com'`, presented by `db1.lab.example.com` | `bootstrap token … admits web*.lab.example.com, and this node is db1.lab.example.com` |
| a token already used | `bootstrap token … is spent (1 of 1 uses)` |
| a token revoked | `keys token list` shows `revoked`; enrolling with a revoked token was not tried |

A refused request is not forgotten: **it leaves a pending request** under that
node name with that key (`keys list` shows it under *pending*). Retrying the
same name with a *new* key is then refused with `web2.lab.example.com is already
known by a different key … delete the record first if the node was rebuilt`.
Remove it with `halostat-hub keys delete web2.lab.example.com` and retry. A good
token with a fresh name enrolled at once, and `keys token list` then showed
`spent (1 of 1 uses)` and `admitted web3.lab.example.com`.

A failure that is the hub's own, such as a record in `state_dir/keys` it cannot
read, reaches the node as `the hub could not complete this enrollment request;
its log says why`. That is not a refusal: `enroll --force` keeps its new key as
`node.key.pending`, and a plain `enroll` continues with it once the hub is put
right.

**Write the token as `--token=SECRET`**, which is right for every token.
A hub from ledger 5.674 on mints tokens that begin with `hbt_`, and those are
also read correctly after a space. A token minted by an older hub is bare
base64, can begin with `-`, and `--token -abc…` is then taken for a flag
(this was seen: `--BLy… is not a flag of halostat-node enroll`). The FreeBSD rc
script writes `--token=` for `halostat_node_token`; before ledger 5.666 it wrote
a space, and a node whose token began with a hyphen did not enrol and did not
start. All three are recorded in the ledger.

**Prefer `--token-file PATH`.** A token given as `--token` is on the command
line for as long as `enroll` runs, which with `--wait` is until an operator
accepts the request, and `ps` shows it to every account on the node. A token
read from a file is not in the process table, and a file has no trouble with
a token that begins with a hyphen. Keep the file mode 0600; `enroll` warns if
it is readable by others. The FreeBSD rc script takes it as
`halostat_node_token_file`, read by `halostat_node_user`, and `halostat_node_token`
has the same exposure in `rc.conf`, which is world-readable by default.

**4. Afterwards**, `halostat-hub keys token list` shows what each token
admitted. Revoke rather than delete a token you suspect:

```sh
halostat-hub keys token revoke 76a2a42b6f08
```

A cloud-init or provisioning-tool user-data script is the natural place to run
steps 2 (on the hub, called by your orchestration) and 3. On Linux the shape
is this:

```sh
#!/bin/sh
# on the new instance; $TOKEN delivered by your provisioning system
install -m 0755 /opt/halostat/halostat-node /usr/local/bin/
mkdir -p /etc/halostat/pki && chmod 0700 /etc/halostat/pki
cat > /etc/halostat/node.yaml <<EOF
hub: hub.example.com
hub_fingerprint: '$HUB_FINGERPRINT'
EOF
halostat-node enroll --token="$TOKEN" && systemctl enable --now halostat-node
```

On FreeBSD the script is different in two ways. The shape is this:

```sh
#!/bin/sh
# on the new instance; $TOKEN delivered by your provisioning system
install -d -m 0755 /usr/local/bin && install -m 0755 /opt/halostat/halostat-node /usr/local/bin/
mkdir -p /usr/local/etc/halostat/pki && chmod 0700 /usr/local/etc/halostat/pki
cat > /usr/local/etc/halostat/node.yaml <<EOF
hub: hub.example.com
hub_fingerprint: '$HUB_FINGERPRINT'
EOF
/usr/local/bin/halostat-node enroll --token="$TOKEN" && sysrc halostat_node_enable=YES && service halostat_node start
```

The two differences:

- **rc(8) sets its own `PATH`**: `/sbin:/bin:/usr/sbin:/usr/bin`. It does not
  hold `/usr/local/bin`. A bare `halostat-node` failed with `halostat-node: not
  found` and exit status 127. Write the full path. On Linux, systemd's `PATH`
  holds `/usr/local/bin`, so the bare name worked.
- **A FreeBSD host with no packages has no `/usr/local/bin`.** Without
  `install -d`, the `install` failed with `install: /usr/local/bin: No such
  file or directory`.

The rc script for `halostat_node` must already be in `/usr/local/etc/rc.d`. In
the run, the "image" put it there, with `install -d` for the directory. The
script ends with `sysrc` and `service`. The rc script then prints `this node
already holds a certificate`, because `enroll` ran first. This is harmless.

`enroll` prints this line: `note: --token is visible to every account on this
node in the process table while this runs; --token-file keeps it out of it`.
Prefer `--token-file` (see step 3 above) when the token is on the instance
for more than a moment. The scripts above use `--token` because that is what
was run.

> **What was run.** **Linux:** the script above, verbatim except `hub:
> <host-a-ip>` and `hub_port: <port>`, on `host-b`. It ran in a transient
> systemd unit (`systemd-run --wait --pipe`), which gives the script the kind
> of environment that `cloud-final.service` gives user-data. The "image" was
> `/opt/halostat/halostat-node` and the shipped `halostat-node.service`. The node
> enrolled (`enrolled: /etc/halostat/pki/node/node.crt`), the script exited 0, and
> the hub showed the token as spent and the node as `up`, answering
> `test.ping`. **FreeBSD:** the script above, in a fresh 15.1 jail, from
> `/etc/rc.local` at jail start, with `node_id: node1.lab.example.com` added
> and `hub.example.com` in `/etc/hosts`. It failed twice, for the two reasons
> above, and ran correctly the third time. The hub showed the token as spent
> and the node as `up`. **cloud-init itself** (DIVERGENCE 5.708): a fresh
> Vultr Ubuntu 22.04.5 instance booted the Linux script above as its user-data.
> cloud-init 26.1 ran it from its final stage, and the node enrolled with an
> `hbt_` token and started. The script also waited for the "image" files,
> which were copied in over SSH after boot, because the provider's user-data
> cannot carry the binary. With no `node_id` set, the node took the host's
> name. **nuageinit cannot run there:** on Vultr's FreeBSD 14.5 and 15.1
> images it looks for a `config-2` or `cidata` drive, or an OpenStack SMBIOS
> product, finds neither, and exits with `ERROR: Impossible to find a cloud
> init provider`. **Not run:** nuageinit on any host, and a cloud-config
> document rather than a script.

### Images

If you build machine images, **do not bake in**:

- the node's **private key or certificate** (every instance would share an
  identity, and the second to connect would displace the first);
- a **long-lived token** (a token must expire within 24 hours; a baked-in one
  is a standing credential in every copy of the image);
- a **pinned node ID** file (`/etc/halostat/node_id`; `node_id_caching` writes
  it at first enrolment, and a copy would make every clone claim the same
  name).

Bake in the **program** and the **configuration with the fingerprint**; enrol
at first boot. For an image meant to re-identify on every boot, turn
`node_id_caching` off.

## Verify

On the hub:

```sh
halostat-hub keys list
halostat-hub runner manage.status
halostat-hub run web1.prod.example.com test.ping
halostat-hub run web1.prod.example.com grains.item os osrelease
```

```
accepted (1)
  web1.prod.example.com   cd:6e:55:75:…
up:
    - web1.prod.example.com
down: []
web1.prod.example.com:
True
```

On the node:

```sh
sudo halostat-node doctor
```

and read it top to bottom; a node's doctor runs fourteen checks including
connectivity, certificate expiry, clock skew against the hub, and that its
pillar compiles. Then **rehearse its highstate** from the hub and read the
diff before you let anything change:

```sh
halostat-hub run web1.prod.example.com state.apply --test
```

and, when you are satisfied, apply it. To have a node converge itself when
the agent starts, set `startup_states` in `node.yaml`.

If your tree is new and the node matches no rule in the top file, the
highstate is empty and the exit status is `2`: that is correct, not an error.
Check with `halostat-node state show_top`.

## If it goes wrong

| Symptom | Likely cause | Fix |
|---|---|---|
| `this node needs hub_fingerprint to enrol` | The setting is missing | Add it to `node.yaml`, or pass `--hub-fingerprint` |
| `fetching the hub CA from …: connection refused` / timeout | The hub is down, a firewall blocks 4510, or the name is wrong | `nc -vz hub.example.com 4510` from the node |
| A certificate error naming a host | The hub's certificate lacks the name the node dialled | Add it to the hub with `--names` ([chapter 30](30-install-hub.md)) |
| `the hub presented 2 certificates and none matches the fingerprint this node pinned (…)` | The wrong fingerprint in `node.yaml`, or something is intercepting the connection | **Stop.** Re-obtain the fingerprint by an independent route before doing anything else |
| Enrol stays pending forever | No operator has accepted; or in `token` mode the token was not accepted | `halostat-hub keys list`; check `enrollment_mode` |
| `--BLy… is not a flag of halostat-node enroll` | The token began with `-` | `--token=SECRET` |
| The node enrols and the agent exits at once | The enrolment was revoked (`this node's enrollment has been revoked`, or at a later start `the hub refused this node's certificate`), or `hub_tries` is reached | `journalctl -u halostat-node`; the message names which. A revoked node that belongs in the fleet: delete its record with `halostat-hub keys delete <id>`, then run `halostat-node enroll --force`. Do not move `node.crt`. If you run `enroll --force` before you delete the record, the hub refuses it (see [chapter 37](37-certificates.md)) |
| Connected, but `state.apply` says `no top file match` | The node ID matches no rule | `halostat-node state show_top`; fix the target or the ID |
| `clock skew` in `doctor` | The clock is off | Fix NTP |
| Two nodes keep displacing each other | They share an identity (cloned key or ID) | Revoke both; re-enrol each from a clean state |

To **remove a node**: `halostat-hub keys revoke <id> --reason …` first (it stops
the agent and ends its trust at once; started again, by its supervisor or a
reboot, the agent is refused at the handshake and exits `1` at once rather
than retrying), then `keys delete <id>` when you want
the record gone. [Chapter 40](40-incidents.md) covers a node you cannot
trust.

## Key ideas

- A node needs the program, a three-line `node.yaml` (hub, **fingerprint**,
  ID), and a certificate. It **runs as root** and **listens on nothing**.
- **Manual**: `enroll`, compare the two fingerprints, `keys accept`, `enroll`
  again. **Token**: `enrollment_mode: token`, scoped short-lived tokens,
  `--token=SECRET`.
- Never bake keys, long-lived tokens or a pinned node ID into an image.
- Verify with `keys list`, `manage.status`, `test.ping`, `doctor`, and a
  `--test` highstate before the first real one.

Next: [the API and access](32-install-api.md).
