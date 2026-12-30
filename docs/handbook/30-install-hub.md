# Runbook: installing a hub

<!-- abstract: Standing up the control plane on Linux or FreeBSD: verify, install, configure, start, make yourself an operator, and prove it works. -->
<!-- kind: runbook -->
<!-- index: install hub; installation; halostat-hub serve; hub.yaml; systemd unit; rc.d; useradd; pw useradd; make install; halostat account; port 4510; --names; keys operator create; first policy; doctor; firewall -->

**Use this runbook to** bring up a new hub: the machine the fleet's nodes
connect to, serve files from, and take instructions through.

**You will end with** a running hub with an enrollment CA, the tree served
from a directory you control, one working operator, and a green
`halostat-hub doctor`.

> **What has and has not been run.** The configuration, the CA creation, the
> operator and policy bootstrap, the enrolment of nodes, and every
> verification command in this runbook were run against a hub on a Linux
> workstation as an unprivileged user. **On FreeBSD** the whole runbook was
> then run as root on two fresh Vultr instances, FreeBSD 14.5-RELEASE-p1 and
> 15.1-RELEASE-p4 (amd64), from the published v0.1.1 `freebsd-amd64` archive:
> the account, the install, the rc.d script, first start, the operator and
> policy, `doctor`, a node on the other host, and a reboot. That run is why
> steps 1, 4 and 5 say what they say below, and it found a bug in the rc.d
> scripts (step 5). **On Linux** the runbook was then run as root on Ubuntu
> 26.04.1 LTS (kernel 7.0.0-38), again from the v0.1.1 archive: `useradd`, the
> install, the `--names` drop-in, `systemctl enable --now`, the operator, `doctor`
> (`7 pass, 1 skip`), the checks, a reboot, and a node on Debian 13 and the API
> against it. `make install` from a source checkout was then run as root on both fresh hosts
> (Ubuntu 26.04.1 under GNU make 4.3, FreeBSD 15.1-RELEASE-p6 under `/usr/bin/make`,
> `main` at `efd9254e`): it refuses until `make build` has been run, which it
> says, and afterwards it installed the programs, the service files and the
> manual pages, and a second `make install`, after the account existed, gave
> the directories to `halostat`; a hub and a node then started and enrolled.
> **Later runs** (DIVERGENCE 5.626) used the archive and binaries from
> `main`. The hub ran on FreeBSD 14.5-RELEASE in a bastille jail on `beastie`
> (host kernel 15.1-RELEASE-p6, amd64), as root, from the `freebsd-amd64`
> archive built locally with `bmake dist`. The Linux hub ran as root on
> `host-a` (Ubuntu 22.04.5 LTS, arm64), with binaries built from `main`. That
> host is shared and was not fresh: it also runs `salt-minion`, `postfix` and <!-- lexicon:allow -->
> `sssd`. These runs found three defects, all in the steps below: step 3
> (DIVERGENCE 5.625), step 4 (DIVERGENCE 5.624) and step 6 (DIVERGENCE 5.625).
> **A jail cannot show** kernel modules, many sysctls, a real boot (no
> loader, kernel or `devd`), a firewall, or a network card. The hosts talked
> over a loopback interface on one machine. A local build has no attestation
> and no signature, so the `gh attestation` and `openssl` checks of step 1 were
> not run on that archive. **Later still** (DIVERGENCE 5.708, `main` at `33dc8e21`),
> on Vultr instances over a real network: a hub on Ubuntu 26.04.1 (kernel 7.0.0-43)
> by this runbook as root, and one on FreeBSD 15.1-RELEASE-p6. Two things on this
> page were wrong and are corrected: the FreeBSD `--names` line left out
> `localhost,127.0.0.1`, so every local command then failed on the certificate,
> and nothing said to open 4510 in the host's firewall (step 6). `make install`
> ran on Rocky Linux 9.8 from a git checkout. **Not run:** hosts older than those named, SELinux
> or AppArmor profiles, and a hub on FreeBSD hardware.

## Before you start

You need:

- **A host**: Linux (amd64 or arm64) or FreeBSD (14 or 15). The hub needs no
  root privilege at run time, and little capacity: a hub for hundreds of
  nodes is comfortable on two cores and a couple of gigabytes
  ([chapter 38](38-scaling.md) has the sizing). **On FreeBSD, put
  `/var/db/halostat` on ZFS** if the fleet may grow large: UFS is not
  recommended for a large installation, because a job's returns wait on
  synchronous directory writes (`test.ping` to 20,000 nodes: p95 about
  37 s on UFS, about 2 s on ZFS).
- **A stable name** nodes will use: `hub.example.com`, in DNS. Nodes verify
  the hub's certificate against the name they dialled, so it must be the same
  name you put on the certificate in step 5.
- **Network**: inbound **TCP 4510** from every node (and from wherever
  operators and the API run). Nothing else inbound. Outbound as the tree needs
  (git, the secrets manager).
- **Time**: working NTP. Certificates have validity dates.
- **The tree**: a directory of states and pillar (the shape of
  [chapter 10](10-top-and-files.md)). It can be empty for now; the example
  trees ship in `examples/`.
- **The release archive** for the hub's platform, with its `SHA256SUMS`.
- About 20 minutes.

Decide now, because they are awkward to change later:

| Decision | Recommended |
|---|---|
| Where `ca.key` lives | The default (`/etc/halostat/pki`, mode `0700`, owned by the `halostat` account) and a backup ([chapter 35](35-backup-and-recovery.md)); a KMS if you need more |
| Enrollment mode | `manual` to begin with |
| Where the tree lives | A git repository served by gitfs with signed refs, in time; a plain directory today |

## Procedure

Linux commands first; FreeBSD differences are in each step.

### 1. Verify what you downloaded

```sh
v=0.1.0; p=linux-amd64        # the release and the platform: linux-arm64, freebsd-amd64, …
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify halostat-$v-$p.tar.gz --repo halostat/halostat \
    --signer-workflow halostat/halostat/.github/workflows/release.yml \
    --source-ref refs/tags/v$v
openssl dgst -sha384 -verify halostat-release.pub -signature SHA256SUMS.sig SHA256SUMS
openssl pkeyutl -verify -pubin -inkey halostat-release-mldsa87.pub -rawin \
    -in SHA256SUMS -sigfile SHA256SUMS.mldsa87.sig
```

The first checks the file against the manifest. The second checks the
provenance: that the release workflow built it, from this repository, at
that release's tag. Without the last two flags it accepts an attestation
from any workflow or any branch of the repository. The third
checks the maintainers' detached signature, using the public key from the
repository (`contrib/keys/halostat-release.pub`, fingerprint in
`docs/releasing.md`). The fourth checks the signature's ML-DSA-87 half
with `contrib/keys/halostat-release-mldsa87.pub`; it needs OpenSSL 3.5 or
later, and a release signed before DIVERGENCE 5.807 has no such half. FreeBSD 14.5 and 15.1 have `sha256sum` in the base system
(`/sbin/sha256sum`) and the command above works unchanged there; `sha256 -c`
also works, and `openssl` is in the base too. Do not skip this on the machine that holds your CA.

```sh
tar -xzf halostat-$v-$p.tar.gz
cd halostat-$v-$p
ls
```

```
EVIDENCE.md  LICENSE  bin/  examples/  handbook/  man/  service/
```

That is the layout of every release after v0.1.0. The `service/` directory
holds `systemd/`, `rc.d/`, `openrc/` and `sysvinit/`. **v0.1.0 itself holds only
`bin/`, `examples/` and `man/man8/`** (checked by listing the published
archive): it was built before the handbook and the service files were added to
the archives. With it, take the service files from `contrib/systemd/` and
`contrib/rc.d/` in a checkout of the `v0.1.0` tag (or `make install-service`
there), and read the handbook from the checkout's `docs/handbook/`.

Releases also publish a separate `halostat-$v-linux-amd64-fips.tar.gz` (and
`linux-arm64`) holding the `-fips` binaries; see
[chapter 28](28-hardening.md#fips-builds). You do not need it unless your
estate requires FIPS 140-3.

### 2. Create the account

The hub never needs root.

```sh
# Linux
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin halostat
# FreeBSD
sudo pw useradd halostat -d /nonexistent -s /usr/sbin/nologin
```

### 3. Install the programs and directories

If you have a source checkout, `make build` as yourself and `sudo make
install` does all of this and names anything it could not do. From an
archive, the equivalent is:

```sh
# paths: Linux /etc/halostat, /var/lib/halostat; FreeBSD /usr/local/etc/halostat, /var/db/halostat
sudo install -d -m 0755 /usr/local/bin        # FreeBSD with no packages: the directory does not exist
sudo install -m 0755 bin/halostat-hub bin/halostat-node bin/halostat-api /usr/local/bin/
sudo install -d -o root -m 0755 /etc/halostat /etc/halostat/pki
sudo install -d -o halostat -m 0700 /etc/halostat/pki/hub /var/lib/halostat /var/cache/halostat
sudo install -d -o halostat -m 0750 /var/log/halostat
sudo install -d -m 0755 /usr/local/share/man/man5 /usr/local/share/man/man7 /usr/local/share/man/man8
sudo install -m 0644 man/man5/*.5 /usr/local/share/man/man5/
sudo install -m 0644 man/man7/*.7 /usr/local/share/man/man7/
sudo install -m 0644 man/man8/*.8 /usr/local/share/man/man8/
```

`/etc/halostat` and `/etc/halostat/pki` are root's, not the hub account's. A
node runs as root and trusts what is in them, its configuration, its
`grains.d` programs and its own keys in `pki/node`, and an account that owns a
directory can replace anything in it. The hub writes only `pki/hub`, which is
the account's ([DIVERGENCE 5.852](../DIVERGENCE.md)).

The archive holds `man/man5`, `man/man7` and `man/man8`. An earlier version of
this step installed only `man8`. The `man5` and `man7` lines were not run by
hand; `make install` installed the same pages in the 14.5 jail.

On a FreeBSD host with no packages, `/usr/local` is empty. It has no `bin` and
no `etc/rc.d`. The first `install` then fails. The 14.5 jail had
`/usr/local/bin` only because `pkg` had installed `sudo` and `jq`. The 15.1
jail, with no packages, did not have it. `make install` had the same defect
(DIVERGENCE 5.625).

Binaries go to `/usr/local/bin` on every platform, because that is the path
written into the service files. The directories are created **owned by the
`halostat` account**, which is the point: a directory made by running a command
as root is one the service account cannot use afterwards, and the symptom
names neither the directory nor the account. Nothing is written into the
configuration directory yet, and nothing is started.

### 4. Write the configuration

Start from the example and change only what you must:

```sh
sudo install -o halostat -m 0640 examples/hub.yaml /etc/halostat/hub.yaml
```

```yaml
# /etc/halostat/hub.yaml  (the minimum that matters)
listen: :4510
file_roots:
  base:
    - /srv/halostat/states
pillar_roots:
  base:
    - /srv/halostat/pillar
enrollment_mode: manual
job_cache_retention: 720h
event_retention: 720h
metrics: true
```

**Linux, with an archive built before DIVERGENCE 5.624: delete the `pki_dir`,
`state_dir` and `policy` lines from the copy.** Those archives set the three
keys to FreeBSD paths in `examples/hub.yaml`, also in the Linux archive. If you
keep them on Linux, the hub stops at once. On `host-a` the log said `halostat:
creating /usr/local/etc/halostat/pki: mkdir /usr/local/etc/halostat: read-only file
system`, and systemd reported `status=78/CONFIG`. After the three lines were
deleted, the hub started and made its CA in `/etc/halostat/pki`. Newer archives
and checkouts have these three lines as comments, so you delete nothing.

(`pki_dir`, `state_dir`, `cache_dir` and `policy` have correct platform
defaults, the last being `policy.yaml` beside `hub.yaml`: do not set them
unless you are relocating something. An earlier version of this page set
`policy: /etc/halostat/policy.yaml`; pasted into a FreeBSD file it made `keys
operator create --admin` print `mkdir /etc/halostat: permission denied` after
it had made the certificate, and write no policy.) Then make the tree
directories the hub reads:

```sh
sudo install -d -o halostat -m 0755 /srv/halostat/states /srv/halostat/pillar
```

`serve` **refuses to start** if a file root contains the hub's own
`state_dir`, `cache_dir` or `pki_dir`: that would serve the job cache, and so
every return in the estate, to every node. Keep the tree somewhere else.

Every setting is in [the configuration reference](../configuration.md); the
file's comments explain the rest. A key halostat does not recognise is reported
at startup, so a typo is not silent.

### 5. Name the hub

The hub issues itself a serving certificate at first start, valid for the
names a node may dial. By default these are `localhost`, `127.0.0.1`, `::1`,
the machine's host name and FQDN, and the host of `listen` if it is a
specific address. **Add the name nodes will use** with `--names`, which is a
flag of `serve`:

```sh
# systemd: a drop-in
sudo systemctl edit halostat-hub
#   [Service]
#   ExecStart=
#   ExecStart=/usr/local/bin/halostat-hub serve --config /etc/halostat/hub.yaml --names hub.example.com,hub,localhost,127.0.0.1

# FreeBSD
sudo sysrc halostat_hub_flags='--names hub.example.com,hub,localhost,127.0.0.1'
```

A name missing here is a handshake failure on the node, with a message about
the certificate, not about this step.

(`systemctl edit` opens an editor; non-interactively it writes
`/etc/systemd/system/halostat-hub.service.d/override.conf` with exactly those
three lines, which is what the Linux run used. The unit's sandbox
(`ProtectSystem=strict`, `ReadWritePaths=/etc/halostat/pki`) let the hub start,
create its CA and certificate, and serve; the log lines matched the ones shown
in step 6.)

Three things about `--names`, the first two seen on both platforms and the
third on FreeBSD:

- **It replaces the defaults, it does not add to them.** With
  `--names hub.example.com,hub` the certificate was valid for those two names
  only, and the next command, `halostat-hub runner manage.status` (which dials
  `localhost`), failed with `certificate is valid for hub.example.com, hub,
  not localhost`. List every name, including `localhost,127.0.0.1` and the
  host name if anything dials it: `--names hub.example.com,hub,localhost,127.0.0.1`.
- **It is read when the certificate is issued**, which is the first start, or
  later when the certificate is past half its life. Restarting with different
  names changed nothing: the certificate on disk was kept. To change the names,
  stop the hub, remove `pki_dir/hub.crt` (the key is kept), and start it; the
  new certificate chains to the same CA, so no node changes.
- **On FreeBSD, in v0.1.1, `halite_hub_flags` did not work.** `service
  halite_hub start` failed with `daemon: unrecognized option --names` and the
  usage text of `daemon(8)`, because `rc.subr` hands `halite_hub_flags` to the
  command it wraps, which is `daemon`. The same is true of `halite_api_flags`
  and `halite_node_flags`. It is fixed on `main` (DIVERGENCE 5.283) and in
  releases after v0.1.1; with v0.1.1, install `contrib/rc.d/halite_hub` from
  `main` over the archive's copy before setting the variable. The fixed script
  was run on the lab: the process was `halostat-hub serve --config … --names
  hub.example.com,hub,localhost,127.0.0.1` with the flags once, and `start`,
  `restart` and `stop` all behaved, including after a reboot.

### 6. Install the service and start it

```sh
# Linux
sudo install -m 0644 service/systemd/halostat-hub.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now halostat-hub

# FreeBSD
sudo install -d -m 0755 /usr/local/etc/rc.d
sudo install -m 0555 service/rc.d/halostat_hub /usr/local/etc/rc.d/
sudo sysrc halostat_hub_enable=YES
sudo service halostat_hub start
```

On FreeBSD, the `install` of the rc script fails on a host with no packages:
`install: /usr/local/etc/rc.d: No such file or directory`. The `install -d`
line makes the directory. `make install` makes it too (DIVERGENCE 5.625).

The unit runs the hub as `halostat` with the standard sandboxing. It writes
only `/etc/halostat/pki` and the three `halostat` directories. On first start
the hub **creates the enrollment CA** and logs its fingerprint:

```
warn: created a new enrollment CA algorithm=ecdsa-p256 dir=/etc/halostat/pki/hub fingerprint=3e:3e:f8:89:…
info: issued the hub's serving certificate names=localhost,127.0.0.1,…
warn: there is no policy file, so no operator may submit a job fix=halostat-hub keys operator create <name> --admin
info: hub listening address=:4510 ca_fingerprint=3e:3e:f8:89:… enrollment_mode=manual …
```

The warning about no policy is correct and expected: the next step fixes it.

That output is from a hub built before DIVERGENCE 5.724. A hub now makes a
P-384 CA, and since DIVERGENCE 5.789 makes no other. A fresh hub built from the
change (on macOS, unprivileged, on loopback) logged `created a new enrollment
CA algorithm=ecdsa-p384`, and its `ca.crt` and `hub.crt` were both on
`secp384r1`, signed `ecdsa-with-SHA384`. A hub built from `main` on FreeBSD
logged the same, with a configuration that did not set `key_algorithm`.

`examples/hub.yaml` sets `key_algorithm: ecdsa-p384`, which is also what
leaving the line out means. A configuration that says `ecdsa-p256` stops the
hub from starting (DIVERGENCE 5.789).

**Open the port in the host's own firewall** if it runs one. Nodes connect to
TCP 4510, and a firewall in front of the host does not cover a firewall on it.
In the lab (DIVERGENCE 5.708) the Ubuntu 26.04 hub had `ufw` active with only
SSH allowed, and every node timed out with `dial tcp <hub>:4510: i/o timeout`
until the port was opened:

```sh
sudo ufw allow 4510/tcp                                           # Ubuntu, Debian, Alpine
sudo firewall-cmd --permanent --add-port=4510/tcp && sudo firewall-cmd --reload   # RHEL family, openSUSE
```

The `ufw` line was run. The `firewall-cmd` line was not: no node connected to a
hub on a `firewalld` host.

### 7. Make yourself an operator

Run as the account that owns `pki_dir`, so the files belong to it:

```sh
sudo -u halostat halostat-hub keys operator create ed --admin
```

```
policy    /etc/halostat/policy.yaml (administrator)
operator  ed
principal cert:CN=ed
cert      /etc/halostat/pki/hub/operator-ed.crt
key       /etc/halostat/pki/hub/operator-ed.key
cert      /etc/halostat/pki/hub/operator-ed-mldsa87.crt (ML-DSA-87)
key       /etc/halostat/pki/hub/operator-ed-mldsa87.key (ML-DSA-87)
expires   2026-11-10T18:24:35Z
```

`--admin` writes a bootstrap policy giving that one operator everything, and
only because there was no policy. **Restart the hub** so it reads the policy
(there is no reload):

```sh
sudo systemctl restart halostat-hub      # FreeBSD: sudo service halostat_hub restart
```

Copy `operator-ed.crt` and `.key` to wherever you will type commands (mode
`0600`), or run them on the hub as a user who can read them. Copy
`operator-ed-mldsa87.crt` and `.key` beside them, and `ca-mldsa87.crt` into
that machine's PKI directory, for commands from there to use the ML-DSA-87
chain too. Without them they use P-384, which a hub accepts unless it runs
under `GODEBUG=tlsauth=pq`. The certificate
lasts 30 days by default; plan its renewal
([chapter 37](37-certificates.md)).

### 8. Record the fingerprint, safely

```sh
halostat-hub keys fingerprint
```

Write it where you will find it when you enrol nodes, and where nobody can
swap it: your password manager, your provisioning tool's secret store, a
signed internal document. This value is the trust anchor for the whole fleet
([chapter 25](25-trust-and-identity.md)).

## Verify

Everything below changes nothing.

```sh
halostat-hub doctor
```

```
halostat-hub doctor — /etc/halostat/hub.yaml

  pass  configuration validity           /etc/halostat/hub.yaml loads; not compared with what the service is running: the running hub records nothing to compare it with
  pass  certificate validity and expiry  operator ed: 29 days left; the enrollment CA: 3649 days left; this hub's certificate: 89 days left
  pass  file server reachability         file_roots for base: 1 root(s)
  pass  state signatures                 1 environment(s) served; no _halite/ holds anything but a manifest and its signature. Whether they are signed is for halostat-hub tree verify.
  pass  pillar compilation               compiles, 2 top-level key(s)
  pass  disk space                       …: 135.4 GiB free
  skip  queue depths                     nothing on this hub keeps a bounded queue
  pass  module verification              every module that changes this machine as root has been run against its tool; 24 unprivileged ones have not
  pass  FIPS mode consistency            neither the kernel nor this build is in FIPS mode

  8 pass, 1 skip
```

Without `--config` the heading names the configuration *directory*
(`/etc/halostat`, or `/usr/local/etc/halostat` on FreeBSD) and not `hub.yaml`; pass
`--config /etc/halostat/hub.yaml` to see the file named. A hub built before
the `state signatures` line printed `7 pass, 1 skip` on Linux. On FreeBSD the
output differs once more: the FIPS line is `skip  FIPS mode consistency  freebsd
has no kernel FIPS mode, and this is not a FIPS build`, giving `7 pass, 2 skip`
(run on `main` at `f926c1fa`).

Then check the three claims you care about:

```sh
halostat-hub runner manage.status        # works: the operator and policy are right
halostat-hub keys list                   # "no nodes have asked to enrol" on a new hub
ss -ltn | grep 4510                    # (FreeBSD: sockstat -l | grep 4510) it is listening
```

From a **different** machine, check the port is reachable and the certificate
names match (this is the call a node's first contact makes):

```sh
openssl s_client -connect hub.example.com:4510 -servername hub.example.com -alpn halite/1,h2 </dev/null 2>/dev/null | openssl x509 -noout -subject -ext subjectAltName
```

`-alpn halite/1,h2` is required. The hub ends the handshake of any client that
does not offer `halite/1` (its log says `peer … does not speak halite/1`), and
it negotiates `h2`, so a client offering only `halite/1` is refused too
(`no application protocol`). Without the option `openssl` prints no certificate
and `x509` reports `Could not read certificate from <stdin>`. A line from the
lab, through a tunnel: `subject=CN = halostat hub`, then `DNS:hub.example.com,
DNS:hub, DNS:localhost, IP Address:127.0.0.1`.

and confirm `hub.example.com` is in the names. Finally enrol a first node
([chapter 31](31-install-nodes.md)) before you consider the hub done: a
hub no node has joined is untested.

## If it goes wrong

| Symptom | Likely cause | Fix |
|---|---|---|
| `serve` exits at once: `creating the node cache: mkdir /var/cache/halostat/nodes: permission denied` | The cache directory is missing or not writable by the hub's account | Create it owned by `halostat`, mode `0700` (step 3). With systemd the unit's `CacheDirectory=` does this. |
| `serve` exits naming a file root | A `file_roots` entry contains `state_dir`, `cache_dir` or `pki_dir` | Move the tree elsewhere |
| `configuration key "…" is not recognised and was ignored` | A typo, or a setting for another program | Check [the reference](../configuration.md); it says which program reads which |
| Every command: `this hub has no policy, so nothing is authorized` | No `policy.yaml`, or the hub started before you made it | Step 7, then restart the hub |
| `halostat-hub run` says the certificate is not accepted | The operator certificate expired, or was issued by a different CA | `keys operator create` again as the hub's account |
| A node cannot connect: certificate error naming a host | The node dialled a name not on the hub's certificate | Add the name with `--names`, remove `pki_dir/hub.crt`, restart (step 5); a restart alone keeps the old certificate |
| FreeBSD: `service halite_hub start` prints `daemon: unrecognized option` | `halite_hub_flags` is set and the script is from v0.1.1 or earlier | Use the corrected `contrib/rc.d/halite_hub` (step 5) |
| FreeBSD: `install: /usr/local/etc/rc.d: No such file or directory` | The host has no packages, so `/usr/local/etc/rc.d` does not exist | `sudo install -d -m 0755 /usr/local/etc/rc.d`, then install the script again (step 6) |
| Linux: the hub stops at once with `mkdir /usr/local/etc/halostat: read-only file system`, and systemd shows `status=78/CONFIG` | The example `hub.yaml` sets `pki_dir`, `state_dir` and `policy` to FreeBSD paths | Delete those three lines from `hub.yaml` (step 4), then start the hub |
| FreeBSD: `service halostat_hub restart` waits at `Waiting for PIDS: <pid>` and does not return | The cause is not known. It happened twice in a jail. The hub had already logged `the hub stopped`, and the process did not exist. A new `pwait <pid>` returned at once. | Stop the waiting `pwait` process. The restart then finishes and starts the hub. Ten more restarts in a row took about one second each. |
| Linux, with a specific `listen:` address: `halostat-hub runner manage.status` says `dial tcp 127.0.0.1:4510: connect: connection refused` | A hub built before DIVERGENCE 5.725 dials `localhost`, and the hub listens on the one address only | Add `--hub ADDRESS:PORT` after the subcommand, for example `--hub 10.0.0.10:4510`. A newer hub dials the host of `listen`. |
| Nothing listens on 4510 | Firewall, or another service has the port | `listen:` in `hub.yaml`, or free the port |
| `doctor` warns about the pillar | A pillar file does not compile | Run `halostat-node pillar items --local --pillar-root …` against it |

Do not wrap `service` or other rc commands in FreeBSD `timeout(1)`. It waits
for every descendant process, including the hub that `daemon(8)` detached.
`timeout 30 service halostat_hub restart` always reaches its time limit. Then it
kills the hub.

To **start over** on a hub with no nodes: stop it, remove everything under
`pki_dir` and `state_dir`, and start again. This makes a new CA and a new
fingerprint. **Never do this on a hub that has enrolled nodes**; they hold
certificates from the old CA and every one would have to enrol again.

## Key ideas

- A hub is **one unprivileged service on one port**; `make install` (or the
  archive commands) makes it, a first start makes the **CA**, `keys
  operator create --admin` makes you an **operator**, and a restart reads the
  policy.
- Put the name nodes will dial in the hub's certificate with **`--names`**.
- Keep the tree **outside** `state_dir`, `cache_dir` and `pki_dir`.
- Record the CA **fingerprint** safely; it is the fleet's trust anchor.
- `doctor` is the acceptance test, and enrolling a node is the real one.

Next: [installing and enrolling nodes](31-install-nodes.md).
