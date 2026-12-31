# Getting started

halostat is a configuration management system: it reads a tree of YAML
files describing how a machine should be, works out what is different,
and changes only that. This page takes you from nothing to a converged
machine.

Everything here works today. A node manages itself from a local tree,
which is the mode Salt calls masterless, and it is the mode worth
starting in either way: the tree is the same tree a hub would serve, and
you can watch it work.

A hub also works, and serves the tree: `halostat-hub serve`,
`halostat-node enroll`, and `halostat-hub run '*' state.apply` are in
[Operations](operations.md#enrolling-a-node). An enrolled node compiles
against the hub's tree and pillar, so the copy this page puts on the
machine is the one you would later move to the hub.

## Install

halostat is one static binary per program with no runtime dependencies.
Build it from source:

```sh
git clone https://github.com/halostat/halostat
cd halostat
make build
```

`bin/` now holds `halostat-node`, `halostat-hub`, and `halostat-api`. Put
`halostat-node` where the machine can find it:

```sh
sudo install -m 0755 bin/halostat-node /usr/local/bin/
halostat-node version
```

There is nothing else to install. No Python, no interpreter, no cgo. The
one dependency is `golang.org/x/sys`, vendored into the tree, and
`make policy` fails if anything outside the allowlist of SPEC 4.2 enters
the build.

On a Mac, use `bmake` or GNU make 4.0 or later (`gmake`) for every
target here. `/usr/bin/make` there is GNU make 3.81, which cannot
evaluate the Makefile's `!=` assignments, so the build and install
targets refuse to run under it.

### Installing

Build as yourself, install as root:

```sh
make build
sudo make install
```

`make install` does not build, so that the build never runs as root. A
root build leaves root-owned binaries in `bin/` and a root-owned Go
build cache, both of which get in the way of the next ordinary build.
Depending on how `sudo` is set up it may also trip git's
dubious-ownership check on a work tree owned by someone else, which
surfaces as `error obtaining VCS status: exit status 128` and mentions
neither git nor `sudo`.

The target says which binary is missing if you have not built, and warns
if what is in `bin/` is older than the source.

It puts the binaries, the service files, and the directories in place
for the platform it is run on:

| | FreeBSD and the other BSDs | Linux | macOS |
|---|---|---|---|
| binaries | `/usr/local/bin` | `/usr/local/bin` | `/usr/local/bin` |
| configuration | `/usr/local/etc/halostat` | `/etc/halostat` | `/etc/halostat` |
| durable state, hub and API | `/var/db/halostat` | `/var/lib/halostat` | `/var/lib/halostat` |
| durable state, node | `/var/db/halostat-node` | `/var/lib/halostat-node` | `/var/lib/halostat-node` |
| service files | `/usr/local/etc/rc.d` | `/etc/systemd/system` | none |

The binaries go to the same place on all three because that is the path
written into the rc.d scripts and the systemd units. The manual pages go
to `/usr/local/share/man/man8` on all three.

On macOS the target installs the binaries, the manual pages and the
directories, and **no service files**: macOS runs services under launchd,
and halostat ships no launchd job yet, because one can only be shown to
work by loading it as root and nobody has. The target says so, and
prints the command line to run each program in the foreground, or under
a launchd job of your own. `SERVICEDIR` is ignored there. If the account
is missing it names `sysadminctl -addUser` with a UID below 500 and
`/usr/bin/false` as the shell, since macOS has neither `useradd` nor
`/usr/sbin/nologin`; `dscl . -list /Users UniqueID` shows the UIDs
already taken. That command has not been run by anyone here, as it needs
root.

It writes **no configuration** — a target that overwrote `hub.yaml`
would be one nobody could run twice — and starts nothing. Copy an
example from `contrib/examples/` and enable the service yourself.

The directories are created owned by the account the hub and the API run
as, which is the point of doing it here: a directory created by running
a command as root is one the service account cannot use afterwards, and
the symptoms name neither the directory nor the account. If the account
does not exist the target says so and names the command to create it,
rather than leaving root-owned directories behind quietly. If a `chown`
fails it stops, because `install` reports that on standard error and
still exits zero.

Every path is overridable, which is what makes it testable without root.
The target creates the configuration, state, cache and log directories,
but not `BINDIR`, `SERVICEDIR` or the parent of `CONFDIR`, so create
those first. Set every directory, `MANDIR` included: one left out falls
back to its system default, and if that default is writable — as
`/usr/local` often is on a Mac — files land there, outside the stage.

```sh
mkdir -p /tmp/stage/bin /tmp/stage/etc /tmp/stage/rc.d
make install BINDIR=/tmp/stage/bin CONFDIR=/tmp/stage/etc/halostat \
    STATEDIR=/tmp/stage/db CACHEDIR=/tmp/stage/cache \
    NODESTATEDIR=/tmp/stage/node-db NODECACHEDIR=/tmp/stage/node-cache \
    LOGDIR=/tmp/stage/log SERVICEDIR=/tmp/stage/rc.d \
    MANDIR=/tmp/stage/man8
```

On a Mac, run that with `bmake` or `gmake`, not `make`.

`make install-service` reinstalls only the rc.d scripts or the systemd
units, which is what to run after pulling a fix to them; on a Mac it
installs nothing and says so.
`make install-fips` adds the `-fips` artifacts of SPEC 27.4 beside the
ordinary ones; it does not install the systemd drop-ins, because those
change what a unit runs.

### Other platforms

`make cross` builds every target into `dist/`, named
`halostat-node-<os>-<arch>`, and needs no toolchain for the target:

```sh
make cross
ls dist/halostat-node-*
```

Where each platform keeps its files, which is where halostat looks unless
a `--config` says otherwise:

| Platform | Configuration | State | Cache | Node state | Node cache |
|---|---|---|---|---|---|
| Linux | `/etc/halostat` | `/var/lib/halostat` | `/var/cache/halostat` | `/var/lib/halostat-node` | `/var/cache/halostat-node` |
| FreeBSD and the other BSDs | `/usr/local/etc/halostat` | `/var/db/halostat` | `/var/cache/halostat` | `/var/db/halostat-node` | `/var/cache/halostat-node` |
| macOS | `/etc/halostat` | `/var/lib/halostat` | `/var/cache/halostat` | `/var/lib/halostat-node` | `/var/cache/halostat-node` |
| Windows | `%PROGRAMDATA%\Halostat` | `%PROGRAMDATA%\Halostat\lib` | `%PROGRAMDATA%\Halostat\cache` | `%PROGRAMDATA%\Halostat\node\lib` | `%PROGRAMDATA%\Halostat\node\cache` |

The node keeps its state and cache apart from the hub's. The hub and the
API run as an unprivileged account that owns their directories; the node
runs as root and trusts what it keeps in its own, so its directories are
root's and nobody else's. A node upgraded from a release that shared the
directory moves its own entries across the first time it starts.

macOS takes the Linux paths deliberately: Homebrew's prefix is not fixed,
so `/etc` is the honest default rather than a guess at one.

Read [DIVERGENCE 4](DIVERGENCE.md) before trusting a run on Windows or
macOS. Both run the suite natively in CI now, and macOS has a leg that
drives its `mac_*` modules as root on a schedule and whenever the paths
it covers change — so all seven of them,
`mac_user`, `mac_group`, `mac_shadow`, `mac_defaults`, `mac_power`,
`mac_keychain` and `mac_softwareupdate`, are `hardware` rather than assumed, and the launchd service provider has
been driven. What is still thin there is Windows: four of its eighteen
modules ship, and the `pkg` and `service` providers are exercised by the
unit suite rather than against a real machine. `sys.evidence` on the node
in front of you is the authority, not this page. FreeBSD, tier 1 in SPEC
27.1, and Linux carry the fleet and have the widest coverage.

## The first tree

A tree has two halves. **States** describe how the machine should be.
**Pillar** holds the values that differ between machines.

```sh
sudo mkdir -p /srv/halostat/states /srv/halostat/pillar
```

The top file says which states apply to which machines:

```yaml
# /srv/halostat/states/top.sls
base:
  '*':
    - motd
```

And one state:

```yaml
# /srv/halostat/states/motd.sls
/etc/motd:
  file.managed:
    - contents: |
        This machine is managed by halostat.
        Host: {{ grains['fqdn'] }}
        OS:   {{ grains['os'] }} {{ grains['osrelease'] }}
    - mode: '0644'
```

`{{ ... }}` is a template. `grains` are facts halostat collects about the
machine — run `halostat-node grains items --local` to see all of them.

## Look before you leap

Never apply a tree you have not read the plan for. `--test` runs every
state, changes nothing, and reports what it *would* do:

```sh
sudo halostat-node state apply --local \
    --file-root /srv/halostat/states \
    --pillar-root /srv/halostat/pillar \
    --test
```

```
local:
----------
          ID: /etc/motd
    Function: file.managed
      Result: None
     Comment: /etc/motd would be created: its contents, its mode.
     Started: 13:20:19.307232
    Duration: 0.035 ms
     Changes:   
              ----------
              diff:
                  --- /etc/motd (current)
                  +++ /etc/motd (managed)
                  @@ -1,0 +1,3 @@
                  +This machine is managed by halostat.
...
```

It is Salt's highstate output, as `salt-call --local` prints it, down to
the summary. In test mode the summary reads
`Succeeded: 1 (unchanged=1, changed=1)`, which is how Salt counts it.

That `None` is test mode's answer, as it is Salt's: the state would
change something. It is a promise, not a guess. State modules are held to
it by a shared conformance harness, SPEC 11.6: in test mode a state must
make no change, return no result, and say what it would have done. Every
state function has a case except the two listed, with reasons, in
`internal/builtin/conformance_gap_test.go`. The cases for functions that
change the machine run in the live CI legs rather than in `go test`. Salt has no
such harness, which is why `test=True` there is unreliable for a fair
number of its modules.

## Apply it

Drop `--test`:

```sh
sudo halostat-node state apply --local \
    --file-root /srv/halostat/states \
    --pillar-root /srv/halostat/pillar
```

Run it again and nothing happens. The state reports `Result: True` with
nothing under `Changes:`, and the summary closes the run:

```
Summary for local
------------
Succeeded: 1
Failed:    0
------------
Total states run:     1
Total run time:   2.109 ms
```

That is convergence, and it is the property everything else rests on. The
exit code tells a script which happened without parsing the output:

| Exit | Meaning |
|---|---|
| 0 | Something changed. |
| 2 | Already converged; nothing to do. |
| 1 or other | A state failed. |

A cron job that treats 2 as success will not page you for a machine that
had nothing to do.

A command line `halostat-node` does not understand — an unknown
subcommand, or no arguments at all — exits 64, sysexits' `EX_USAGE`, so a
typo such as `halostat-node stat apply` in a cron line is a failure rather
than something that reads as converged. It used to exit 2.

## A configuration file

Passing roots on the command line gets old. Put them in a file:

```yaml
# /usr/local/etc/halostat/node.yaml   (Linux: /etc/halostat/node.yaml)
file_roots:
  base:
    - /srv/halostat/states
pillar_roots:
  base:
    - /srv/halostat/pillar
```

Then:

```sh
sudo halostat-node state apply --local
```

Every setting is in the [configuration reference](configuration.md). A
key halostat does not recognise is reported at startup rather than quietly
doing nothing:

```
configuration key "pillar_rots" is not recognised and was ignored
```

Fuller examples, one per shape of deployment, are in
[`contrib/examples/`](../contrib/examples/): a masterless node, a node
with a hub, the smallest file worth having, one each for the hub and the
API, a commented `policy.yaml` for the RBAC of SPEC 23.5, and an
`accounts.yaml` for the local accounts of SPEC 23.2. Each is loaded by a
test as the program it is written for — the policy and the accounts
through their own parsers, with the decisions their comments describe
asserted — so none of them can teach a setting, a grant, or an account
that does not exist.

The account example's password hashes cannot be logged into: each was
made from random bytes that were never recorded. A test proves it, so
the file cannot quietly acquire a working account.

## Pillar: what differs between machines

States describe the shape; pillar fills in the values.

```yaml
# /srv/halostat/pillar/top.sls
base:
  '*':
    - common

# /srv/halostat/pillar/common.sls
motd_owner: the platform team
```

```yaml
# in a state
    - contents: |
        Owned by {{ pillar['motd_owner'] }}
```

Pillar is compiled per machine and can be targeted the same way states
are, so `web*` gets different values from `db*`. Grains are the
exception. Pillar may be targeted only on the grains in
`pillar_trusted_grains`, which by default are `id`, `os`, `os_family`,
`osrelease`, `kernel`, `cpuarch`, `virtual` and `fips_mode`. Grains come
from the machine, so a machine that could target pillar on any grain it
liked — a custom `role`, say — could ask for another machine's secrets.
Setting the key replaces the default list rather than adding to it. See
`pillar_trusted_grains` in the configuration reference.

## Ordering

States run in the order they are written, and requisites change that
where it matters:

```yaml
nginx:
  pkg.installed: []

/etc/nginx/nginx.conf:
  file.managed:
    - source: salt://nginx/nginx.conf
    - require:
      - pkg: nginx

nginx_service:
  service.running:
    - name: nginx
    - watch:
      - file: /etc/nginx/nginx.conf
```

`require` means "after, and only if it succeeded". `watch` means that
plus "and restart me if it changed". `halostat-node state show_lowstate
--local` prints the whole ordered run before any of it happens.

## Where to go next

- [Writing states](states.md) — the declaration form, requisites, and
  the test-mode contract.
- [Operations](operations.md) — running halostat on a schedule, service
  files, logging, and what the exit codes mean.
- [Migrating from Salt](migrating-from-salt.md) — the audit tool, and
  what is deliberately different.
- [Module reference](modules.md) — every function this build ships.
- [Command reference](command-reference.md) — every Salt command and its halostat equivalent.
- [DIVERGENCE.md](DIVERGENCE.md) — what is not built yet, in detail.
