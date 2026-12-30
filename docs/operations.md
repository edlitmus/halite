# Operations

Running halostat on a machine: scheduling it, the service files, what the
exit codes mean, and where the output goes.

## When something is wrong, start here

```
halostat-node doctor
halostat-hub doctor
halostat-api doctor
```

There is a manual page for each binary too — `man 8 halostat-node`,
`halostat-hub`, `halostat-api` — installed by `make install` into
`/usr/local/share/man/man8`. On a machine built from source that is the
documentation it has; `docs/` does not travel with the binary.

Each check carries a remediation line on anything that is not a pass,
and which checks run depends on the role. A node runs eleven:
configuration validity, certificate expiry, connectivity, clock skew
against the hub, the file server, pillar compilation, disk space,
extension signatures, module verification, its evidence chain, and
whether the host kernel's FIPS mode agrees with this binary's. A hub
runs eight: configuration validity, certificate expiry, the file
server, pillar compilation, disk space, the reactor's queue, module
verification, and FIPS mode. SPEC section 26.4, and [the command
reference](command-reference.md) has the output.

**Module verification is about halostat** rather than the machine: it
names the modules that change this machine as root and have never been
run against the tool they drive, because a unit test cannot establish
that half — it supplies the program's output, so it checks that the
parser reads what the test author believed. That belief has been wrong
on a firewall. Today it passes, because every root-mutating module in
this build has been run against its tool; when one has not, it warns
and never fails, and what that means is that if the module does the
wrong thing, halostat is not ruled out as the cause. `sys.evidence` gives
the same answer per module with the assumption named.

It changes nothing, so it is safe on a machine that is already
misbehaving, and it exits non-zero only on a failure — a warning is a
thing to do this month, not a reason to page anybody. That makes it
usable in a cron job and in a state's `onlyif`.

Most of what it looks at is why a run fails with something unhelpful.
Reaching for it first is usually faster than reading a log.

## Exit codes

A state run, `halostat-node state apply`, follows this convention, so a script never has to parse output to know what
happened. Other commands have their own: `halostat-hub run` is under
[Driving the fleet](#driving-the-fleet), `enroll` exits 2 while a
request is pending, and `call`, `pillar` and the `state show_*`
commands exit 0 on success.

| Exit | Meaning |
|---|---|
| 0 | The run succeeded and something changed. |
| 2 | The run succeeded and nothing needed changing. |
| 1 | A state failed, or the command could not run. |
| 64 | The program did not understand its command line — no subcommand, one that does not exist, a flag the subcommand does not take, an operand it needs left out, or a number that is not one. sysexits' `EX_USAGE`, from `halostat-node`, `halostat-hub` and `halostat-api` alike; it used to be 2, the same as a converged run, and an unknown flag exited 1, the same as a failed state. |
| 78 | `halostat-hub serve` or `halostat-api serve` stopped at start-up on its configuration or key material, and a restart would not help. sysexits' `EX_CONFIG`. Neither service's unit restarts on it; see [the hub's unit](#systemd). |

**Treat 2 as success.** A monitor that does not will alert on every
machine that was already correct, which is nearly all of them nearly all
of the time, and the alerting will be ignored within a day.

```sh
halostat-node state apply --local
case $? in
  0) echo "converged, with changes" ;;
  2) echo "already converged" ;;
  *) echo "failed" >&2; exit 1 ;;
esac
```


## The event bus

Everything the hub does lands on a durable log — `halostat/job/<jid>/new`,
`halostat/job/<jid>/ret/<node>`, `halostat/node/<node>/start`,
`halostat/key/<node>/<action>`, and the rest. `halostat-hub event tags`
prints the namespace.

```sh
halostat-hub event listen                                  # follow everything
halostat-hub event listen --tag 'halostat/job/**'            # one class
halostat-hub event listen --from earliest --once           # replay the log
halostat-hub event listen --from '00000003:81920'          # resume from an offset
```

The offset is on every record, so a consumer stores it and resumes
exactly where it stopped. Salt's bus is in-memory and lossy by
construction; the events an estate wants during an incident are the ones
it dropped.

A node puts its own events on the bus:

```sh
halostat-node event send deploy/finished version=1.2
halostat-node event send deploy/finished '{"version":"1.2","host":"web1"}'
```

What lands is `halostat/node/<that node>/deploy/finished` — a node writes
under its own prefix and nowhere else, whatever tag it asks for. Salt's
reactor runs with the control plane's full privilege, so a node that can
fire the right event can cause fleet-wide execution.

Retention is `event_retention` and `event_max_size`, whichever binds
first, enforced by the hub. Security-relevant tags — `halostat/auth*` and
`halostat/key/*` — are written durably before the append returns; the rest
are synced on an interval.

`event_tag_compat: true` additionally emits each event under its
`salt/...` spelling, for a consumer that cannot be changed at the same
time as the estate.

## Logging

Structured JSON to stderr, one object per line, carrying `ts`, `level`,
and `msg`, and `component` and `node_id` where the record has them.
SPEC section 26.1. A command's own output — a state return, a listing —
goes to standard output, so the two can be separated.

Under systemd stderr is the journal; the units set `SyslogIdentifier`,
so `journalctl -t halostat-node` finds it. Under the rc.d scripts it goes
to `/var/log/halostat/`.

```yaml
log_level: info      # error, warn, info, debug, trace
log_format: json     # or console, for a person watching a terminal
log_file: ''         # a path also receives the records
```

`--log-level` and `--log-fmt` override both for one run, which is what
an interactive `halostat-node call --log-fmt console` wants. Salt's
`garbage`, `quiet`, and `profile` are read on input, so a translated
configuration needs no edit.

A log file that cannot be opened is an error rather than a fall back to
stderr: an operator who asked for a file is relying on it.

All three services read these settings through one function, so
`hub.yaml`, `node.yaml`, and `api.yaml` mean the same thing by them,
and each record carries `component` as `hub`, `node`, or `api`. A level
or format that is not one stops the service with the setting's name
rather than falling back to a default. Until this was shared,
`halostat-api` read the format from `log_fmt`, which is not a setting,
and opened no file, so `log_format` and `log_file` in `api.yaml` did
nothing.

`log_level_file` is accepted and not read: the file sink takes
`log_level`, on all three.

### Seeing what a template rendered

At `debug`, every file the template engine renders is logged as one
`rendered` record carrying its whole output: each state SLS and the
state top file on a node, each pillar file and the pillar top file on
whichever side compiles pillar (the hub logs `node_id` with it), and
orchestration and reactor files on the hub. That is what Salt prints at
debug level, without the module loading around it. In the console
format the output follows the line as an indented block:

```sh
halostat-node state show_highstate --log-level debug --log-fmt console 2>&1 | less
```

```
debug: rendered file=/srv/salt/state/users.sls pipeline=jinja|yaml sls=users
  rendered:
    user_alice:
      user.present:
    ...
```

In JSON it is the `rendered` field, one escaped string. The record goes
through the redactor like any other, so a decrypted value a template
interpolated is masked. A file whose render failed in the render sandbox
(`render_sandbox`) brings back its error and no output, so it is not
logged; the error carries the rendered lines around the fault.

A YAML error in a templated file shows those lines wherever it is
reported, in a state run, a pillar compile, or `lint`: three lines either
side of the failing one, numbered, the failing one marked `>`, each with
the line of the template that produced it. A loop's output is usually
where an indentation error comes from, and it only exists rendered.

`lint --rendered` (on `halostat-hub` and `halostat-node`) prints each file's
whole rendered output the same way, whether or not it parsed, and a
template that does not render at all shows its source around the line
the engine stopped at. The node's `lint` renders with the node's own
grains and pillar; the hub's renders with none, and without the tree's
file roots, so a template that imports from the tree or reads a grain
renders differently there.

### Choosing the output

`--out` chooses how a command's result is rendered. For `halostat-node`,
`nested` is the human one and the default; `halostat-hub`'s default is
`summary`. `json` is the frozen, versioned schema for anything
downstream:

```sh
halostat-node state apply --local --out json | jq '.[] | select(.result == false)'
```

The JSON shape is SPEC section 11.8 and does not change without a
version bump, so a dashboard built on it keeps working.

### Secrets in the log

Every value the `gpg` renderer decrypts, and every setting whose name
says it holds a secret, is scrubbed from log records and error messages
before they are written. Redaction happens at the sink, so a diagnostic
added later cannot forget about it, and it covers every field of a
record rather than the message alone.

`halostat-api` also scrubs the secrets it reads from a file —
`ldap_bind_password_file` and `oidc_client_secret_file` — and every
webhook's `secret` or `secret_file`. The bearer tokens it issues are
not added: no record carries one, and a set that grew by one entry per
login would never shrink.

Requested data is a separate matter. `halostat-node pillar items`, `item`
and `get` mask the secrets in what they print — every value the `gpg`
renderer decrypted, and every value an external pillar source returned
unless that source is configured `secret: false` — as
`db_password: **********`, and print
everything else as it is. A value that only contains a secret, such as a
connection string built from a password, has that part replaced.
`--reveal` prints the secrets too. That masking is a choice made for the
command's output, not the log redaction described here. A node talking
to a hub older than DIVERGENCE 5.251 cannot tell which values are
secret, and masks every string.

A value shorter than six characters is not scrubbed. It cannot be
removed from text without removing everything that resembles it — a
pillar value of `1` would turn every number in every message into
asterisks — and a one-character secret was never secret.

The state return is scrubbed too, in both output formats and in the
`state_|-id_|-name_|-fun` key, because a `cmd.run` that curls an API
with a token from pillar puts the token in its own name. Every
occurrence of one value becomes the same placeholder, so a dashboard
parsing that key still parses it.

What is *not* scrubbed is the run's own data structures, only its
output: `onchanges` and `prereq` compare changes, and two different
secrets both becoming asterisks would make two different states look
alike.

**Not yet:** per-component levels (`--log-level-component fileserver=debug`)
and the journal sink.

## Running it on a schedule

halostat has its own scheduler — `schedule:` in the node configuration,
managed at runtime with `halostat-node call schedule.add`, and supporting
`cron`, `when`, `every`, `splay`, `maxrunning`, and `catchup`. [The
command reference](command-reference.md#the-scheduler) covers it.

The machine's own scheduler still does the job perfectly well, and there
is a real argument for leaving it there: it is one less thing in the
agent that can go wrong, and every operator already knows how to read a
crontab. Use the built-in one when you want the schedule to travel with
the node, to be changed without restarting it, or to catch up after an
outage.

### systemd

`contrib/systemd/` holds the units. The timer is the one that works
today:

```sh
sudo install -m 0644 contrib/systemd/halostat-highstate.service \
                     contrib/systemd/halostat-highstate.timer \
                     /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now halostat-highstate.timer
```

```sh
systemctl list-timers halostat-highstate.timer
journalctl -u halostat-highstate.service -n 50
```

Two details in that unit are worth understanding rather than copying.

`SuccessExitStatus=0 2` is what stops every converged run being recorded
as a failed unit.

`RandomizedDelaySec=10min` spreads a fleet out. Without it every machine
converges on the same second and hits the file server together; the
window should be a decent fraction of the interval.

### FreeBSD

`contrib/rc.d/` holds the scripts.

```sh
sudo install -m 0555 contrib/rc.d/halostat_highstate /usr/local/etc/rc.d/
sudo sysrc halostat_highstate_enable=YES
```

Run it by hand at any time:

```sh
sudo service halostat_highstate onestart
```

It translates exit 2 into "already converged" and returns 0, so a boot
run does not report a failure for a machine that had nothing to do.

For a periodic run, cron is the honest answer on FreeBSD:

```
# /etc/cron.d/halostat  — spread the fleet with a random delay
*/30 * * * * root sleep `jot -r 1 0 600`; /usr/local/bin/halostat-node state apply --local >> /var/log/halostat-highstate.log 2>&1
```

`jot`, not `$RANDOM`: cron runs the line with `/bin/sh`, which on
FreeBSD has no `$RANDOM`, and `$((RANDOM % 600))` there is an unset name
in arithmetic — zero — so every machine would sleep for no time at all.

### The daemons

`halostat-hub serve`, `halostat-node connect`, and `halostat-api serve` all
run. Unit files and rc.d scripts for the three are in `contrib/`.

```sh
sudo systemctl enable --now halostat-hub      # the control plane
sudo systemctl enable --now halostat-node     # the agent, once enrolled
```

```sh
sudo sysrc halostat_hub_enable=YES && sudo service halostat_hub start
sudo sysrc halostat_node_enable=YES && sudo service halostat_node start
```

The hub creates its enrollment CA under `pki_dir/hub` on first run and logs
the fingerprint. That directory has to be writable by the account the
hub runs as; the systemd unit grants exactly it with `ReadWritePaths`
and nothing else under `/etc`.

#### What is in `pki_dir`

`pki_dir` (and `--pki-dir`) is a root, and each program keeps its key
material in a directory of its own under it, so that a hub and a node on
one host cannot overwrite each other's `ca.crt`:

| Directory | Used by | Holds |
|---|---|---|
| `<pki_dir>/hub/` | `halostat-hub` and `halostat-api` | `ca.key`, `ca.crt` (the CA bundle), `ca-next.*`, `ca-prev.key`, `ca-retired.crt`, `ca-rotation.json`, `ca-mldsa87.*`, `hub.*`, `hub-mldsa87.*`, `operator-*` (with `operator-<name>-mldsa87.*` beside each, on a hub with the ML-DSA-87 CA), `extension-*`, `signer-*`, `template-random.key` |
| `<pki_dir>/node/` | `halostat-node` | `node.key`, `node.crt`, `node-mldsa87.key` and `node-mldsa87.crt` from its first renewal under a hub with the ML-DSA-87 CA, the node's copy of `ca.crt` and `ca-retired.crt`, `template-random.key` |

`relay_pki_dir` is a root in the same way: a relay's identity is in its
`node/`. Anything outside halostat that reads these files by path has to
name the new one: a scraper's client certificate or `metrics_client_ca`
(`<pki_dir>/hub/ca.crt`), a backup job, a monitor.

**Upgrading from the flat layout.** The first time a hub, a node, the API
or one of their commands (`doctor`, `keys`, `enroll`, `status`) starts and
finds files of the old layout at the top of `pki_dir`, it moves its own into
its directory, one rename each, so every file keeps its owner and mode, and
logs each one (`pki_dir layout: moved ca.key into ...`). There is no
operator step and no way back except moving the files up again; an older
binary started on a migrated directory will not find its files, and a hub
would make a new CA.

On a host that runs both a hub and a node, `ca.crt`, `ca-retired.crt` and
`template-random.key` are used by both. Whichever starts first *copies* them
and leaves the original for the other, which then moves it. Either may go
first. If a file of the old layout is beside a different file of the same
name in the new directory, nothing is moved and the program refuses to
start, naming each file: decide which is in use and remove the other.
Files whose names it does not recognise are left where they are.

The hub's unit runs with `ProtectSystem=strict`, so it can write only
`/etc/halostat/pki` (named in `ReadWritePaths=`) and the directories that
`StateDirectory=halostat`, `CacheDirectory=halostat` and
`LogsDirectory=halostat` create: `/var/lib/halostat`, `/var/cache/halostat`
and `/var/log/halostat`. These are the hub's default `state_dir`,
`cache_dir` and log directory on Linux, so `hub.yaml` does not need to
name them. If you move one of them in `hub.yaml`, you must make the new
path writable with a drop-in, because `serve` stops at startup when it
cannot write `<state dir>` or `<cache dir>/nodes`. Earlier units did not
have `CacheDirectory=`, so a hub on default paths stopped at startup. A
test (`TestUnitsMakeWritableEveryDirectoryTheirBinaryWrites`) now
compares each unit with the defaults of its program. That is a check
of the unit file only; the unit has not been run under systemd.

`halostat-node connect` reconnects on its own with backoff, so an
unreachable hub is not a unit failure. It exits 1 for the two things a
restart cannot fix — this node's enrollment was revoked, or `hub_tries`
was reached — and the node's unit carries `RestartPreventExitStatus=1`
so that stops the unit and leaves the reason in the journal.

The hub's and the API's units stop on 78 instead. `halostat-hub serve`
exits 78 (sysexits' `EX_CONFIG`) for a fault it finds before it is serving: a
setting that does not parse, an `ext_pillar` source with no extension
installed, key material that does not load, or a state or cache
directory it may not write. It exits 1 for a listen address that is not
on the host yet, for a port that is still held, and for a failure while
it is serving. A restart fixes those, so the unit restarts on 1. Before
this change, the unit restarted on every exit, and one hub with a
missing extension was restarted 427 times. See DIVERGENCE 5.287.

`halostat-api serve` makes the same split. It exits 78 for a fault it
finds before it is serving: a setting or a role map that does not
parse, an operator or serving certificate that does not load, or a
token store it may not write. It exits 1 for a listen address that is
not on the host yet, a port that is still held, and a failure while it
is serving, and the unit restarts on those. The API's unit used to stop
on 1, for both kinds, so an API whose listen address came up late at
boot stayed down until somebody started it. A hub, an identity provider
or a directory that is down when the API starts is not a start-up
failure: the API asks none of them anything until a request needs it.
See DIVERGENCE 5.289.

The agent runs the jobs that arrive on that stream, and compiles them
against the tree and the pillar the hub serves.

There is no reload. Nothing handles `SIGHUP`, so the signal terminates
the process, and the units deliberately carry no `ExecReload` — the
directive was there once and turned `systemctl reload` into an outage.
Changing configuration is a restart:

```sh
sudo systemctl restart halostat-hub
sudo service halostat_hub restart
```

Two things a revocation does not need a restart for: `keys revoke` on a
running hub takes effect within a couple of seconds, and a node whose
certificate was revoked exits on its own.

Set `file_roots` on the hub and the fleet follows it:

```yaml
# hub.yaml
file_roots:
  base:
    - /srv/halostat/states
pillar_roots:
  base:
    - /srv/halostat/pillar
```

Each node receives its own pillar and no other node's: the hub compiles
it against the grains that node reported, and the identity comes from
the certificate rather than from the request. A node cannot ask for
somebody else's.

A node fetches what it needs, verifies each file against the digest the
hub published before moving it into place, and caches it under
`cache_dir`. The next run asks conditionally, so a tree redeployed from
git — new timestamps, identical contents — costs a round trip and no
transfer.

`serve` refuses to start if a file root holds the hub's own `state_dir`,
`cache_dir`, or `pki_dir`. That arrangement serves the job cache, and so
every return in the estate, to every node that has enrolled.

## Driving the fleet

`halostat-hub run` is the old `salt` command. It authenticates with an
operator certificate — there is no "trusted because it is running on
the hub" — and every submission is authorized against the policy, which
denies by default. Issue a certificate and, the first time, a policy:

```sh
halostat-hub keys operator create ed --admin
```

`--admin` writes a bootstrap policy granting that one operator
everything, and only if there is no policy yet. It is a starting point
and not a destination: narrow it, and add roles for the people who do
not need all of it.

Without a policy file the hub starts, says so, and authorizes nothing.
That is deliberate: security that depends on a file existing is not
security.

```sh
halostat-hub run '*' test.ping
halostat-hub run '*' state.apply --test
halostat-hub run -G 'os:FreeBSD' state.apply
halostat-hub run -L 'web1,web2' service.restart nginx
halostat-hub run '*' state.apply --async        # print the jid and return
```

Exit codes say which of the three things happened:

| Code | Meaning |
|---|---|
| 0 | every node answered and succeeded |
| 1 | a node answered and failed |
| 3 | a node was sent the job and did not answer |

The third is deliberately not the second. "It said no" and "it said
nothing" call for different actions, and Salt reports both as an absence
in the output.

### Applying to a lot of machines at once

Don't. `--batch` runs against a slice at a time and waits for it to
return before advancing:

```sh
halostat-hub run '*' state.apply --batch 25% --batch-wait 30s
halostat-hub run '*' state.apply --batch 10 --batch-safe-limit 3
halostat-hub run '*' state.apply --subset 5     # a canary
```

The batch belongs to the hub, not to your terminal. In Salt `--batch`
is implemented in the CLI, so closing the laptop abandons the run with
half the estate updated and nothing recording where it stopped. Here:

```sh
halostat-hub jobs active           # what is in flight, and how far it got
halostat-hub jobs resume <jid>     # pick it up after a hub restart
```

`--batch-safe-limit` is the one worth setting. It stops the run once
that many nodes have failed, so the rest of the estate does not get the
same broken change. The job ends in state `aborted`, `run` exits 1, and
the nodes never reached are named.

`--subset` picks its nodes with `crypto/rand`: a canary set that can be
predicted is one that can be arranged to miss.

Every job and every return is recorded on the hub before delivery, so a
caller that disconnects loses nothing:

```sh
halostat-hub jobs list
halostat-hub jobs show <jid>
halostat-hub jobs missing <jid>       # who was sent it and has not answered
halostat-hub jobs prune               # retention runs hourly; this is now
halostat-hub jobs kill <jid>          # stop what has not happened yet
halostat-hub jobs export <jid>        # the job, every return, and who never answered
```

`jobs kill` stops a job reaching the nodes it has not reached, unspools
anything queued, and tells the nodes that have it. A node already
applying a state finishes it: a state run interrupted halfway leaves a
machine in neither the old state nor the new one, which is worse than
finishing something you changed your mind about. The command says so.

### A node that is switched off

```sh
halostat-hub run '*' state.apply --offline queue    # wait for it to come back
halostat-hub run '*' state.apply --offline require  # or refuse to run at all
```

The default reports it as unresponsive and sends it nothing. `queue`
spools the job for its next connection, bounded by the job's expiry —
an hour by default rather than fifteen minutes, because it is waiting
for a machine that is off. A node that comes back after the expiry does
**not** run a stale instruction, and the hub records that it did not,
because a node returning to find that nothing happened and no reason
why is the failure this bounds.

The cache is bounded by `job_cache_retention` and `job_cache_max_size`,
whichever binds first, and the hub enforces both. Salt's `local_cache` <!-- lexicon:allow -->
grows until the disk is full.

### Who may run what

The policy is one file with one grammar. A rule names a target **and**
the functions permitted against it, and a request must match one rule
entirely — Salt's `publisher_acl` and `external_auth` grant those
separately, with surprising precedence.

```yaml
roles:
  webops:
    - target: 'web*.prod'
      functions: ['state.apply', 'service.*', 'pkg.installed']
      args:
        'state.apply':
          allow_sls: ['webserver.*']
          deny_kwargs: ['pillar']
  readonly:
    - target: '*'
      functions: ['test.ping', 'grains.items', 'grains.item', 'grains.get', 'grains.has_value', 'grains.equals', 'grains.filter_by',
                  'state.show_*']

bindings:
  - principal: 'cert:CN=alice'
    roles: ['webops', 'readonly']
```

`deny_kwargs: ['pillar']` matters more than it looks: passing pillar on
the command line is otherwise a trivial way round pillar-based
authorization.

A wildcard never grants a function that runs arbitrary code. Salt's
`.*` grants everything, and everybody's Salt ACL grants `.*`; here
`functions: ['*']` covers `pkg.installed` and not `cmd.run`, which has
to be named. `halostat-hub policy show` prints the list for this build.

Test a policy before it is in production, and in CI:

```sh
halostat-hub policy test 'cert:CN=alice' 'web1.prod' state.apply webserver.nginx
halostat-hub policy test 'cert:CN=alice' 'db1.prod' state.apply    # exits 1
```

Every decision is logged with the rule that matched, or the reason for
the denial.

### What a node refuses

A job carries a nonce and an absolute expiry (SPEC 6.3). A node refuses
one it has already run, one whose nonce it has seen, and one past its
expiry — and returns the refusal rather than dropping it, so a job that
will not run says so instead of looking slow. `--ttl` sets the window;
the default is 15 minutes.

A node runs one job at a time. `job_queue_depth` bounds what waits, and
a full queue is refused out loud rather than held in memory.

## Enrolling a node

The hub issues, an operator decides, and the node's private key never
leaves it. SPEC section 7.

A node needs one thing from the hub by a route an attacker cannot
tamper with: the fingerprint of its CA. The CA certificate itself is
public, and the node fetches it from the hub and checks it against that
fingerprint — so the fingerprint is the whole of the trust decision, and
enrolling without one is refused.

```sh
# on the hub
halostat-hub keys fingerprint            # the CA digest, to deliver out of band

# on the node
halostat-node enroll --hub hub.example --hub-fingerprint 'ab:cd:...'
# prints this node's fingerprint and exits 2: the request is pending

# on the hub, after comparing the two fingerprints by another route
halostat-hub keys list
halostat-hub keys accept web1.example

# on the node
halostat-node enroll                     # collects the certificate
```

Exit 2 from `enroll` means pending, which is neither success nor
failure; `--wait` blocks until an operator decides instead.

Which is one line in `node.yaml` beside the hub, and all a provisioning
tool has to write:

```yaml
hub: hub.example
hub_fingerprint: 'ab:cd:...'
```

`hub_ca_file` still takes a CA you deliver yourself, and `--ca-file`
overrides it — but the fingerprint is required either way, because a CA
this node has not already pinned is one it is being asked to start
trusting. Only a CA already in `pki_dir` is exempt: it was checked when
it was written, which is why `connect` and `renew` on an enrolled node
need no fingerprint at all.

### Why fetching the CA is safe

The node dials the hub with certificate verification disabled, then does
something stricter than the default in its place: it looks through the
chain the hub presented for a certificate matching the pinned
fingerprint, and verifies the hub's own certificate against **that one
alone**. If either step fails, the handshake fails — so there is no
connection left over to accidentally keep using.

An attacker in the middle would have to present a certificate whose
SHA-256 matches the pinned fingerprint, which is a preimage. What they
cannot do instead is put the real CA in the chain beside their own
certificate: the CA is public, so they can send it, but their
certificate then does not chain to it and the handshake is refused.
There is a test for exactly that, and it fails if the verification step
is removed.

This is the only place in the build that disables certificate
verification, and it is why `hub_fingerprint` has no optional mode. The
guarantee is the fingerprint, so a missing one is not a weaker check but
no check at all.

A hub built before this served only its own certificate, so a newer node
enrolling against an older hub finds no CA in the chain to match. That is
reported as what it is rather than as a fingerprint mismatch — upgrade
the hub, or give the node the certificate directly with `hub_ca_file`.

### Enrolling from the service

On FreeBSD the rc.d script does the first two steps for you. `service
halostat_node start` enrols if this node holds no certificate, and refuses
to start until it does — because `connect` cannot run without one, and
says so into the log rather than to whoever ran the command:

```
# service halostat_node start
node        web1.example
fingerprint ab:cd:...
hub         https://hub.example:4510

the request is waiting for an operator to accept it.
on the hub: halostat-hub keys accept web1.example
run this again, or pass --wait, once it has been accepted.
/usr/local/etc/rc.d/halostat_node: WARNING: halostat_node is not enrolled yet; accept it on the hub and start again
```

Accept it on the hub, run `service halostat_node start` again, and it
collects the certificate and starts.

A node that already holds one skips straight through without touching
the network, so a reboot while the hub is down still starts the agent.
The knobs, all optional:

```sh
sysrc halostat_node_ca_file=/var/db/halostat-node/hub-ca.crt   # first enrollment only
sysrc halostat_node_token='<secret>'                    # for token enrollment
sysrc halostat_node_enroll=NO                           # provision certificates yourself
```

`halostat_node_ca_file` is unnecessary once `hub_fingerprint` is set in
`node.yaml` and the CA is on disk. Enrollment runs as
`halostat_node_user`, not as root, because it writes this node's private
key and key material owned by the wrong account is a node that cannot
read its own identity.

There is no equivalent in the systemd units. `ExecStartPre=` could carry
it, and has not been tried on a Linux host, so it is not shipped as
though it had been.


For an autoscaling group, a bootstrap token issues without an operator.
It has a mandatory lifetime of at most a day, a node-ID scope, a source
CIDR, and a record of what it admitted — none of which Salt's
`auto_accept` has, which is why there is no equivalent of that here.

```sh
halostat-hub keys token create --ttl 1h --nodes 'web*.example' --cidr 10.0.0.0/8
halostat-node enroll --token-file /root/enroll-token --hub-fingerprint 'ab:cd:...'
```

The token does not replace the fingerprint. A node enrolling for the
first time is refused without `hub_fingerprint`, whichever way it is
admitted.

Prefer `keys token revoke <id>` to `keys token delete <id>`: a revoked
token admits nothing and keeps the record of what it already admitted,
which is what answers "what did this token let in" after a leak.
Delete is for a fleet that mints a token per instance, where the list
would otherwise grow without bound; it says what it is forgetting.

The secret is printed once. The hub keeps only a SHA-256 digest of it.

### Renewal and revocation

A certificate lasts 90 days (the hub's `certificate_lifetime`) and is
renewed at half of that, with a new key, and no operator: a running
`halostat-node connect` checks its certificate when it starts and then
every twentieth of the certificate's life -- hourly for the default --
and renews once it is past halfway. The hub revokes the old serial and
asks the node to reconnect, and the node does so on the new certificate
within a second. A renewal that fails is logged at warning level and
tried again at the next check; the old certificate keeps working until
it expires, and `halostat-node doctor` warns a fortnight before that.

The previous key is kept beside the new one as
`node.key.renewed.<UTC time>`, in case the new identity turns out to be
bad. Once a renewal has succeeded -- the new key and its certificate both
written -- the keys earlier renewals set aside are removed, so a node
holds one at a time rather than one per renewal. A key `enroll --force`
moved aside, `node.key.<UTC time>`, is never removed: re-enrolling was an
operator's decision. Nor is a `node.key.<UTC time>` from a build before
this one, which named renewals that way too and so cannot be told apart;
remove those by hand once the node is renewing on a current build.

A node that is not running `connect` -- one that is stopped, or used
only for `--local` runs -- is not renewed. `halostat-node renew` does it by
hand; before the halfway point it says so and changes nothing, and
`--force` renews anyway. It keeps the node's key algorithm unless
`--key-algorithm` says otherwise.

```sh
halostat-node renew
```

**A node on a build before DIVERGENCE 5.195 does not renew itself.**
Nothing in those builds runs `renew`, so such a node stops
authenticating when its certificate runs out, 90 days after it was
issued. Until it is upgraded and its `connect` restarted, run `renew`
daily. Before the halfway point it prints when the certificate is good
until, changes nothing, and exits 0, so a daily run is safe -- and it
stays harmless after the upgrade, when `connect` will usually have
renewed first:

```
# /etc/cron.d/halostat-renew — the same line on FreeBSD and on Linux
17 3 * * * root /usr/local/bin/halostat-node renew >> /var/log/halostat/renew.log 2>&1
```

Run it as the account that owns the node's key material — root, under
the shipped units and the default `halostat_node_user`. The line has not
been run on a FreeBSD host: if that host's cron does not read
`/etc/cron.d`, put the same entry, without the `root` field, in root's
crontab with `crontab -e`.

Revocation takes effect at the next handshake and on every request over
a connection that is already open, so it does not wait for a CRL to
propagate:

```sh
halostat-hub keys revoke web1.example --reason "decommissioned"
halostat-hub keys export-crl --out /var/db/halostat/halostat.crl
```

`keys revoke` run beside a hub that is already serving reaches it within
a couple of seconds: the record on disk is the decision, and the running
hub follows it.

### Rotating the enrollment CA

`halostat-hub keys rotate-ca` replaces the hub's enrollment CA without any
node enrolling again (SPEC 7.5). It is how an estate whose CA is P-256
moves to P-384. Run each phase on the hub, as the account that owns the
PKI directory, while the hub is serving. Each phase changes files there
under the key store's lock, and the running hub reads them again within
a couple of seconds.

**1. Begin.** This makes the new CA and trusts it beside the old one.
The hub still issues from the old CA.

```sh
halostat-hub keys rotate-ca begin --key-algorithm ecdsa-p384
```

The running hub asks every node connected to it to renew. Each renewal
sends the node both CAs. It asks at most 50 nodes every two seconds, and
it asks a node that is not connected when that node connects. Copy the
new `ca.crt` to every `halostat-api` that verifies against the hub's CA.

**2. Wait, then switch.** `status` counts the nodes that have not been
sent the new CA:

```sh
halostat-hub keys rotate-ca status
halostat-hub keys rotate-ca switch
```

`switch` is refused while that count is above zero. A node without the
new CA would refuse the hub as soon as the hub's certificate comes from
the new CA. It could not then reach the hub to be sent the new CA, so it
would have to enroll again. Delete the records of nodes that are gone,
or wait for them. `--force` switches anyway.

After `switch` the hub issues from the new CA and renews its own
certificate. It asks every node to renew again, on a new P-384 key. A
node that enrolls from now on pins the new CA's fingerprint, which
`keys fingerprint` prints.

**3. Wait, then finish.** `status` counts what still holds a certificate
from the old CA: nodes, the hub itself, and operator certificates in the
PKI directory. Issue those operators again with `keys operator create`.

`status` cannot count a certificate that the enrollment CA signed and
that is kept outside the PKI directory: a metrics scraper's client
certificate from `x509.certificate_managed`, for example. The hub does
not sign those and keeps no record of them. Before `finish`, reissue
each one from the new CA (the state, run again with the new CA's
certificate and key) and check that its holder has it. `status` prints
a `not counted:` line while the old CA is trusted, and `finish` prints
the same warning before it drops the old CA.

```sh
halostat-hub keys rotate-ca status
halostat-hub keys rotate-ca finish
```

`finish` is refused while anything in that count remains; `--force`
finishes anyway, and cuts off what remains. Within one reconcile
interval (two seconds) the running hub closes every connection the old
CA admitted and refuses any request on one, so a node or operator that
was connected before `finish` is not still served afterwards. A node's
metrics listener whose `metrics_client_ca` is the node's `ca.crt` does
the same for a scraper: once the renewal below has rewritten `ca.crt`,
within five seconds, a scraper from the old CA is refused on its next
request with 403, on a connection it already holds as on a new one. The old CA goes to
`ca-retired.crt` and its key is deleted. The hub asks every node to
renew once more. That renewal takes the old CA out of the node's
`ca.crt` and into the node's own `ca-retired.crt`, where old evidence
receipts are still checked against it. Copy `ca.crt` to the API servers
again.

`keys rotate-ca abort` abandons a rotation before `switch`. After
`switch` it is refused, because nodes then hold the new CA's
certificates.

Through a rotation `keys export-crl` writes one revocation list for each
CA, in the same file. Each list names what that CA issued.

A relay has a CA of its own for the nodes behind it. A rotation on the
upstream renews the relay's own upstream certificate and does not touch
the nodes behind it. Rotate the relay's CA by running the same phases
on the relay.

**Moving an estate off P-256.** A build from DIVERGENCE 5.789 on makes
no P-256 key and certifies none. What that means for an estate made
before 5.724, whose CA and node keys are P-256:

- Upgrade each node before its next renewal. A node of an older build
  renews on its P-256 key, and the new hub refuses that request. Its
  certificate keeps working until it expires, so the deadline is the
  node's next renewal, not the hub's upgrade, and the hub can go first.
  A node of this build makes a P-384 key at every renewal.
  [Upgrading from 0.2.0](upgrading-from-0.2.0.md) is the whole order,
  run end to end, signer keys and extensions included.
- Remove `key_algorithm: ecdsa-p256` from the hub's configuration. The
  hub refuses to start with it.
- At its first start the hub replaces its own serving key, if P-256, and
  warns that its CA is P-256. The CA keeps working, issuing P-384
  certificates, until it is rotated as above with
  `--key-algorithm ecdsa-p384`. Do the same on each relay.
- Job- and tree-signing keys that are P-256 are refused by every node.
  Make P-384 ones with `keys signer create`, and replace the public keys
  in `job_signer_keys` and `state_signer_keys`.

The lab rotation of 2026-12-07 moved an upstream hub, a relay and five
nodes on FreeBSD 15.1 from P-256 to P-384 this way: the upstream's CA
in 68 seconds from `begin` to `finish`, the relay's in 9. It found that the hub's own serving key stayed P-256, which 5.789
fixed.

### The ML-DSA-87 CA

A hub of this build holds a second enrollment CA, ML-DSA-87, and a second
serving certificate under it (SPEC 7.6, DIVERGENCE 5.804). Nothing has to
be run for it. At its first start the hub makes both and logs:

```
created the ML-DSA-87 enrollment CA; nodes are sent it at their next renewal, and are shown the ML-DSA-87 chain once they hold it
```

It then asks every node to renew, at the same pace as a rotation, and each
renewal sends the node the ML-DSA CA after the P-384 one. From its next
connection on, the node offers `halite/1+ml-dsa-87` and the hub shows it
the ML-DSA-87 chain. From its next renewal after that, the node also asks
for an ML-DSA-87 certificate beside its P-384 one, `node-mldsa87.key` and
`node-mldsa87.crt`, and presents it on every connection where the hub
showed the ML-DSA-87 chain (DIVERGENCE 5.804.5). `keys operator create`
writes an ML-DSA-87 pair beside each operator's P-384 one,
`operator-<name>-mldsa87.*`, and the operator commands present it the same
way (5.804.6). The rest stays on the P-384 CA: enrollment, which issues a
P-384 certificate only; `keys fingerprint`, which is what a new node pins;
and `keys rotate-ca`, which neither moves nor needs the ML-DSA CA.
 `keys rotate-ca status` counts a node not yet sent the ML-DSA CA as
unsent, so a rotation begun before the fleet has it waits for it too.

The files are `ca-mldsa87.key`, `ca-mldsa87.crt`, `hub-mldsa87.key` and
`hub-mldsa87.crt` in the hub's PKI directory, `pki_dir/hub`. Back them up with the others.
`doctor` reports the CA's and the certificate's expiry. To see which chain
a client is shown:

```sh
cat pki/hub/ca.crt pki/hub/ca-mldsa87.crt > both.crt
openssl s_client -connect hub:4510 -alpn halite/1,halite/1+ml-dsa-87,http/1.1 \
  -CAfile both.crt </dev/null 2>&1 | grep -E 'Peer signature type|Verify return'
```

OpenSSL 4.1.1 prints `Peer signature type: mldsa87`; without
`halite/1+ml-dsa-87` in `-alpn` it prints `ecdsa_secp384r1_sha384`.

There is no rotation of the ML-DSA CA. Stop the hub, remove
`ca-mldsa87.*` and `hub-mldsa87.*`, and start it: it makes a new CA, every
node is sent it at its next renewal, and the old one goes to the node's
`ca-retired.crt`.

#### The API and a node's metrics endpoint

`halostat-api` and a node's `metrics_listen` serve a certificate you supply,
not one from the enrollment CA, so they get an ML-DSA-87 chain only if you
give them one: `tls_cert_mldsa87` and `tls_key_mldsa87` in `api.yaml`, and
`metrics_tls_cert_mldsa87` and `metrics_tls_key_mldsa87` in `node.yaml`,
beside the P-384 pair (DIVERGENCE 5.804.7). Set both of a pair or neither:
one alone, or a key that is not ML-DSA-87, stops the service at startup.

All three listeners, the hub's included, choose the same way. A client
that offers `halite/1+ml-dsa-87`, or that can verify no P-384 chain at all
(one under `GODEBUG=tlsauth=pq`), is shown the ML-DSA-87 chain. Every other
client is shown the P-384 one, so a stock Prometheus or browser that trusts
only your P-384 CA goes on working.

OpenSSL 3.5 can make the pair, but writes the key in a form Go refuses;
convert it to seed-only first:

```sh
openssl req -x509 -newkey mldsa87 -nodes -keyout ca-api.key -out ca-api.crt \
  -subj "/CN=api ML-DSA-87 CA" -days 3650 \
  -addext basicConstraints=critical,CA:true -addext keyUsage=critical,keyCertSign
printf "subjectAltName=DNS:api.example,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n" > api.ext
openssl req -newkey mldsa87 -nodes -keyout api-mldsa87.key -out api-mldsa87.csr -subj "/CN=api.example"
openssl x509 -req -in api-mldsa87.csr -CA ca-api.crt -CAkey ca-api.key -days 365 \
  -out api-mldsa87.crt -extfile api.ext
openssl pkey -in api-mldsa87.key -provparam ml-dsa.output_formats=seed-only -out api-mldsa87.key.seed
mv api-mldsa87.key.seed api-mldsa87.key && chmod 600 api-mldsa87.key
```

To see which chain a client is shown, `-sigalgs mldsa87` makes OpenSSL a
client that verifies ML-DSA alone:

```sh
openssl s_client -connect api.example:4511 -CAfile ca-api.crt -sigalgs mldsa87 </dev/null 2>&1 \
  | grep -E 'Peer signature type|Verify return'
```

#### Which certificates a process accepts: `GODEBUG=tlsauth`

Go's `tlsauth` setting decides which certificates and signatures a process
accepts on **every** TLS connection it makes or takes: halostat's own, and
LDAP, OIDC, webhooks, OTLP, SMTP and AWS too. It has three values, and it
is fixed when the process starts (DIVERGENCE 5.804.10):

| value | accepts | refuses |
|---|---|---|
| `all` | everything Go supports | nothing |
| `no256ecc` | P-384, P-521, RSA, ML-DSA | P-256 and Ed25519 certificates |
| `pq` | ML-DSA only | every classical certificate |

**`halostat-hub` and `halostat-api` default to `no256ecc`**, set in the binary
(`go version -m` shows `DefaultGODEBUG=tlsauth=no256ecc`). `halostat-node`
keeps Go's default, `all`, because a node fetches from servers it does not
choose: GitHub's, for one, has only a P-256 certificate. Every halostat chain is
P-384 or ML-DSA-87, so a current estate notices nothing. What the default
refuses:

- **A P-256 enrollment CA** (one made before DIVERGENCE 5.724). `serve`
  stops, saying the CA bundle holds a P-256 certificate, because such a
  hub would verify no node and no operator. The operator CLI, a relay and
  the API say the same for the CA they verify the hub with. Run them with
  `GODEBUG=tlsauth=all` in their environment, in the service unit or
  `rc.conf`, until `halostat-hub keys rotate-ca` has moved the estate to a
  P-384 CA (SPEC 7.5).
- **A node still on a P-256 certificate** (enrolled before 5.789 and not
  renewed since). It sends no certificate, so the hub sees an anonymous
  connection, and it cannot renew, because renewing needs that
  certificate. The hub names such nodes when it starts (`these nodes hold a
  P-256 certificate`). Run the hub with `GODEBUG=tlsauth=all` until each has
  run `halostat-node renew --force`.
- **The API's own serving certificate, if P-256** (`tls_cert`, which you
  issue). `serve` stops, saying `the serving certificate … holds a P-256
  certificate`: such an API would listen and then fail every handshake
  (DIVERGENCE 5.804.11). Issue it again on P-384, or give `halostat-api`
  `GODEBUG=tlsauth=all`.
- **A server the hub or the API reaches that has only a P-256 or Ed25519
  certificate**: an LDAP directory, an OIDC issuer, a webhook or OTLP
  receiver. Its handshake fails. The OIDC issuers, webhook and OTLP
  services tried answered under `no256ecc`; others may not. Give that
  process `GODEBUG=tlsauth=all`.

`GODEBUG` in a process's environment overrides the default for that process
only. In `rc.conf` it is `halostat_hub_env` or `halostat_api_env`. On a `-fips`
build those already hold `GODEBUG=fips140=on`, and a line that sets them
replaces it, so write `GODEBUG=fips140=on,tlsauth=all` there, or the process
runs out of FIPS mode. Commands a node runs for a state get an environment of their own
without it, and so do extensions.

**`pq`** accepts ML-DSA signatures only, across every chain and leaf. A hub
can run that way once every client of it has its ML-DSA-87 pair:
- each node, from its first renewal under the ML-DSA-87 CA;
- each operator, re-issued with `keys operator create`;
- `halostat-api`, which presents its `operator-api-mldsa87` pair when that
  and `ca-mldsa87.crt` are in its `pki_dir` (DIVERGENCE 5.804.8);
- a relay, once a renewal has written `node-mldsa87.crt` to its
  `relay_pki_dir` (5.804.9).

That hub can then reach **no server outside halostat**. None tried presents an
ML-DSA certificate: AWS, `pkg.freebsd.org`, `proxy.golang.org` and GitHub
all fail. So `pq` suits a hub that sends nothing out over TLS: no LDAP, OIDC,
webhook or OTLP from that process. A `-fips` binary built on FIPS module
v1.0.0, as every one before 2026-12-08 was, panics at start under `pq`,
because that module has no ML-DSA. One on v1.26.0 runs: a hub, a node and
an operator did, together.

What was run (DIVERGENCE 5.804.6 to 5.804.12):
- under `pq`, on FreeBSD in a lab: a hub with a node, an operator, the API
  and a relay;
- under `pq`, on a real estate: a FreeBSD hub, the API, an operator, three
  FreeBSD nodes and one Ubuntu 24.04 node, every node through a test
  highstate;
- under the `no256ecc` default: the lab estate, and the real one since.

No hub has run under either on Linux, and nothing on Windows or macOS.

## FIPS builds

`make fips` produces a parallel set of binaries — `halostat-hub-fips`,
`halostat-node-fips`, `halostat-api-fips` — built against the certified Go
Cryptographic Module (SPEC 27.4). `make fips-cross` is the release set,
built for Linux amd64 and arm64 only.

Ask a binary what it is rather than trusting its filename:

```sh
halostat-node-fips version
# halostat-node 1.0.0+abc123def456 (fips v1.26.0)
# fips mode on, module v1.26.0, self-tests passed
```

A binary that does not print a module version is not a FIPS artifact,
whatever it is called. `make fips` checks this itself and refuses to
finish otherwise.

Deploy with the mode stated by the service rather than inherited from
the environment. On systemd, the drop-ins in `contrib/systemd/fips/`
override the two lines that differ:

```sh
install -d /etc/systemd/system/halostat-node.service.d
install -m 0644 contrib/systemd/fips/halostat-node.service.d/fips.conf \
    /etc/systemd/system/halostat-node.service.d/
systemctl daemon-reload && systemctl restart halostat-node
```

On FreeBSD, set the matching knob in `rc.conf` — `halostat_hub_fips`,
`halostat_node_fips`, `halostat_api_fips`, or `halostat_highstate_fips`. Each
runs the `-fips` artifact with `GODEBUG=fips140=on` stated rather than
inherited, so a `GODEBUG` already in the environment cannot turn it off.

Keep it `on`. `fips140=only` is the stricter-sounding setting and is not
supported: it refuses SHA-1 by panicking, and the API's WebSocket event
stream (RFC 6455's accept key) and the `uuid` template filter (RFC 9562's
version 5 UUID) cannot be made without it. `doctor` warns when a process
runs `only` (DIVERGENCE 5.809). The restrictions FIPS mode is meant to
bring are applied by halostat itself under `on`; SPEC 27.4 lists them.

Two things change in FIPS mode, and each is refused rather than
silently substituted:

| Behaviour | What to do instead |
|---|---|
| TLS key exchange is SecP384r1MLKEM1024, ML-KEM-1024 or P-384; X25519, X25519MLKEM768 and P-256 are refused | Nothing between halostat components of one build. During an upgrade an old FIPS node reaches a new FIPS hub on P-384, with one extra round trip per connection. A scraper or API client limited to P-256 or X25519 has to offer P-384 |
| TOTP cannot be checked, so accounts with a second factor cannot log in | `halostat-api` names them at startup; remove the `totp` field or run those operators on a non-FIPS API |

That last one is the one that surprises people. RFC 6238 is defined on
HMAC-SHA-1, so a FIPS build has no way to check a code. It fails closed:
the account still declares that it needs a second factor and every code
is refused, rather than the password alone being accepted. Read the
startup log before cutting an API over.

Check what a running estate actually has:

```sh
halostat-hub run '*' grains.item fips_mode fips_build fips_module
```

`fips_mode` is the host kernel's state and `fips_build` is the binary's
own, so a `True`/`False` pair either way is a mismatch worth chasing.
Both are grains — a node's account of itself — so treat them as
inventory rather than as evidence.

## Relays

A relay is a hub that serves its own nodes and presents itself upstream
as a single client (SPEC 5.3). Use one for a segment that cannot reach
the main hub directly, or one whose returns must survive the link
between them going down.

The relay enrols with its upstream as an ordinary node, then runs as a
hub. Set it up in this order.

**1. On the upstream hub**, accept relays, say which nodes this one may
speak for, and grant it the right to proxy. In the hub configuration:

```yaml
accept_relays: true
relay_subordinates:
  relay1.example: ['*.dmz.example']
```

A relay with no `relay_subordinates` entry claims no nodes at all, and
no relay can claim a node enrolled with the upstream directly. A name
that is refused is logged and emitted as `halostat/relay/<relay>/refused`.

and in its policy, a role holding `relay.proxy` and a binding for the
relay's node certificate:

```yaml
roles:
  relay:
    - runners: ['relay.proxy']
bindings:
  - principal: 'node:relay1.example'
    roles: ['relay']
```

A hub reads both only when it starts (there is no reload), so restart
the upstream. Then
`halostat-hub policy test 'node:relay1.example' '*' relay.proxy --runner`
there should answer `allowed by role "relay" rule 0`. A rule that names
its principal inside the role — `principals:` beside `runners:` — loads
without complaint and grants nothing; the principal belongs in
`bindings`.

**2. On the relay, enrol with the upstream.** The enrolment is
`halostat-node`'s, with a configuration of its own whose `pki_dir` is where
the relay hub will look for the certificate:

```yaml
# /usr/local/etc/halostat/relay/node.yaml
hub: hub.example                          # the upstream
node_id: relay1.example                   # the name the binding above names
pki_dir: /var/db/halostat/relay-pki         # the relay hub's relay_pki_dir
```

```sh
halostat-node enroll --root /usr/local/etc/halostat/relay \
    --config /usr/local/etc/halostat/relay/node.yaml \
    --hub-fingerprint 'ab:cd:...'         # `halostat-hub keys fingerprint` on the upstream
halostat-hub keys accept relay1.example     # on the upstream
halostat-node enroll --root /usr/local/etc/halostat/relay \
    --config /usr/local/etc/halostat/relay/node.yaml   # again, to collect the certificate
```

The first `enroll` leaves the request pending and says so; the second,
after `keys accept`, writes `node.crt` beside the key. `--wait` on the
first does both in one command.

Give the enrolment its own `--root`, as above, and its own `node_id`.
`enroll` pins the identity it enrolled with in `<root>/node_id`, and a
node with no `node_id` in its configuration reads its identity from that
file: enrolling the relay under the default root, on a host whose own
node has not pinned an identity yet, would make that node call itself
`relay1.example`. Without a `node_id`, the relay's identity would be the
host's name, which is the name the host's own node goes by.

**3. Run the relay.** Its hub configuration names the upstream and the
directory it enrolled into:

```yaml
relay: true
relay_upstream: hub.example
relay_pki_dir: /var/db/halostat/relay-pki      # the enrolment's pki_dir
relay_spool_dir: /var/db/halostat/relay-spool  # returns during an outage
relay_event_tags:
    - halostat/job/**                          # empty forwards nothing
```

If `relay_upstream` is an address rather than a name in the upstream's
certificate, set `relay_server_name` to one that is.

There is no `node_id` here: a hub does not read one. The relay's identity
upstream is the one its certificate in `relay_pki_dir` names, and its
startup line says it (`relay starting ... relay=relay1.example`). A build
before DIVERGENCE 5.263 refused to start without `node_id`, and warned
that the setting was not recognised when it was given; on one of those,
set it to the certificate's name and ignore the warning.

**The relay renews that certificate itself**, at half its life, as a
node's `connect` renews a node's: a new key, the upstream's certificate
for it, both written to `relay_pki_dir`, the previous key kept beside
them as `node.key.renewed.<UTC time>`. The upstream ends the relay's
stream as it renews, and the relay reconnects on the new certificate at
its next retry, about ten seconds later. The log says
"renewed this relay's upstream certificate", then "the client certificate
changed on disk and is now being presented". A failure is logged at
warning level and tried again at the next check; the certificate keeps
working until it expires.

When the upstream has its ML-DSA-87 CA, that renewal also writes
`node-mldsa87.crt` and `.key` to `relay_pki_dir`, and the relay presents
them where the upstream shows its ML-DSA-87 chain, from its next
connection and without a restart. An upstream run under
`GODEBUG=tlsauth=pq` needs that pair. A relay enrolled before then has
none until its next renewal, and a relay cannot renew against an upstream
that already refuses it, so renew first, with the setting off:
`halostat-node renew --force` with the enrolment's `--root` and `--config`
(DIVERGENCE 5.804.9).

A relay whose certificate was given with `--upstream-cert` or
`--upstream-key` rather than `relay_pki_dir` is not renewed, and says so
at startup: a renewal writes to the directory. It presents no ML-DSA-87
certificate either, since the pair in the directory is not that
certificate's. On a build before
DIVERGENCE 5.263 nothing renews it either; run `halostat-node renew` with
the enrolment's `--root` and `--config` daily from cron — before the
halfway point it changes nothing and exits 0 — and, before 5.254,
restart the relay after each renewal.

Nodes behind the relay enrol with the relay, not with the upstream, and
their keys are accepted there. The upstream never holds a key for them —
`keys list` upstream shows the relay alone — but `manage.up` and
targeting see them, and a job submitted upstream reaches them through
the relay's stream.

Two things are worth knowing before deploying one. A job submitted to
the relay's own command line stays local and does not appear in the
upstream's job cache; run it upstream if it should. And the upstream
trusts the relay's word about which nodes it proxies for, bounded by the
`relay.proxy` grant — see DIVERGENCE 1.8 and 1.9 for what that does and
does not buy.

While the upstream is unreachable the relay keeps serving its segment
and spools returns to `relay_spool_dir`, draining them oldest-first when
the link comes back. Watch it with:

```sh
halostat-hub metrics --filter relay    # on the relay
```

A spool that is not shrinking after the upstream returns means the
returns are being refused rather than lost; the relay's log says which
jid and why.

## The API's serving certificate

`halostat-api serve` will not start without one:

```
this service needs a serving certificate; set `tls_cert` and `tls_key`,
or pass --tls-cert and --tls-key
```

**It does not come from the enrollment CA, and there is no command that
issues one.** That is deliberate. The API serves ordinary HTTPS clients
— browsers, `curl`, a Prometheus scraper — and those already trust some
set of certificate authorities. Issuing its certificate from the
enrollment CA would mean teaching every one of them to trust the
authority that also issues node identities, which is a much larger thing
to trust than a web server needs.

So it comes from wherever the rest of your HTTPS certificates come from:
an internal CA, ACME, or the estate's own tooling. **Renewing it needs no
restart.** `halostat-api` reads the two files on each new connection and
serves a replaced pair from then on; a pair that will not load (the key
written before its certificate) leaves the previous one in service and is
logged once. So an ACME client or a certificate state can renew it in
place. Before DIVERGENCE 5.250 the pair was loaded once at startup, and a
renewed certificate was not served until the process was restarted. For a lab, or a first
run, self-signed is enough:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
    -keyout /usr/local/etc/halostat/pki/api.key \
    -out /usr/local/etc/halostat/pki/api.crt \
    -days 365 -subj "/CN=$(hostname)" \
    -addext "subjectAltName=DNS:$(hostname),DNS:localhost,IP:127.0.0.1"
```

The names in `subjectAltName` are what a client verifies, and **only**
those: the `CN` is ignored by every current client. Put every name and
address the API will be reached by in there. `localhost` and `127.0.0.1`
are in the command above because they are what you will reach it by
while testing, and a certificate that omits them fails verification with
no useful message — under `curl -s`, with no message at all.

Add the external name too, if a scraper reaches it by one:

```sh
-addext "subjectAltName=DNS:$(hostname),DNS:api.example,DNS:localhost,IP:127.0.0.1,IP:10.0.0.5"
```

```yaml
# api.yaml
tls_cert: /usr/local/etc/halostat/pki/api.crt
tls_key: /usr/local/etc/halostat/pki/api.key
# optional: an ML-DSA-87 pair beside it; see "The ML-DSA-87 CA" below
# tls_cert_mldsa87: /usr/local/etc/halostat/pki/api-mldsa87.crt
# tls_key_mldsa87: /usr/local/etc/halostat/pki/api-mldsa87.key
```

Give the key mode 0600 and the account the API runs as. A scraper or any
other client then needs that certificate — or the CA that signed it — as
its `ca_file`; for a self-signed one they are the same file.

halostat can manage this itself once it is running: `x509.create_certificate`
and `x509.private_key_managed` are in the [module
reference](modules.md), so the API's own certificate can be a state in
the tree like anything else, renewed on a schedule.

### The API's certificate to the hub

The other certificate `halostat-api` holds is its operator certificate to
the hub, `operator-<api_operator>.crt` in `pki_dir/hub`, which
`halostat-hub keys operator create api` issued. It lasts 30 days unless
`--lifetime` said otherwise, and nothing renews it: an operator
certificate has no renewal, so it is issued again, in place, with the
same command, run as the account that owns the key material. Do it before
it expires, from a schedule or a state; `contrib/examples/tree`'s
`halostat.certs` does it a week ahead.

**A re-issue needs no restart.** `halostat-api` reads the pair again before
each request to the hub and presents a new one from the next request on.
A re-issue does not revoke the previous certificate, so nothing in flight
is refused. Before DIVERGENCE 5.271 the pair was loaded once at startup,
so a re-issue changed nothing until `halostat-api` was restarted, and an
API left running was refused by the hub once its original certificate
expired.

```sh
openssl x509 -noout -enddate -in /usr/local/etc/halostat/pki/operator-api.crt
```

## Metrics

Every component records Prometheus metrics. On by default;
`metrics: false` turns the recording off.

The hub and the API expose them at `/v1/metrics`. Point the scraper at
`halostat-api` on 4511, not at the hub: the API answers with both
expositions merged, and the hub speaks its own ALPN identifier that no
ordinary client can send.

A node serves its own on `metrics_listen`, and opens no port until that
is set — it dials the hub and is dialled by nothing otherwise. There is
no plaintext mode; the certificate is one you supply, because the
node's own `node.crt` is issued for client authentication and cannot
serve TLS:

```yaml
# node.yaml
metrics_listen: ':4512'
metrics_tls_cert: /usr/local/etc/halostat/pki/metrics.crt
metrics_tls_key: /usr/local/etc/halostat/pki/metrics.key
# optional: an ML-DSA-87 pair beside it; see "The ML-DSA-87 CA" below
# metrics_tls_cert_mldsa87: /usr/local/etc/halostat/pki/metrics-mldsa87.crt
# metrics_tls_key_mldsa87: /usr/local/etc/halostat/pki/metrics-mldsa87.key
# and, to refuse a scraper with no certificate of its own:
metrics_client_ca: /usr/local/etc/halostat/pki/node/ca.crt
```

The scraper's own certificate is
`halostat-hub keys operator create prometheus --lifetime 8760h` — pass
the lifetime, because the default is thirty days and a scraper cannot
notice its own expiring. Making the node's serving certificate is two
commands on the hub or a state that renews it; both are worked through
in [metrics.md](metrics.md) under "The two certificates, and how to
make them".

Only the agent serves it. Reading the hub's by hand:

```sh
halostat-hub metrics --as ed
halostat-hub metrics --as ed --filter reactor
```

[metrics.md](metrics.md) is the whole of it — the scraper configuration
end to end, every family with its labels and meaning, the alerting
rules, and what the specification names that this build does not have.

## Tracing

Off by default. On, a hub records a span for each job it dispatches, a
node records one for the job and one for each state that **ran**, and
each file a state fetches is a span on both ends. One highstate is one
trace, from the submission to the last file the last state pulled.

```yaml
# hub.yaml and node.yaml both
tracing: otlp
tracing_endpoint: http://collector.example:4318
tracing_sample_rate: 0.1
```

The export is OTLP over HTTP with JSON encoding, which any
OpenTelemetry collector accepts and which needs no SDK here.
`tracing_endpoint` takes the base URL; `/v1/traces` is appended when it
is not already there.

**Turn it on in both places or the trace stops at the boundary.** The
hub starts the trace and puts it on the job message; a node with
tracing off passes the identifiers along but records nothing, so the
trace exists with a hole in the middle exactly where the work happened.

**The sample rate is decided once, at the hub, and inherited all the
way down.** A job that is sampled is sampled through every state and
every file transfer it causes, so a trace is never half there. Zero is
refused rather than obeyed — it is `tracing: off` written in a way that
looks like it is on — and leaving the rate out gets a tenth.

Nothing else changes. A misconfigured endpoint logs an error at startup
and leaves tracing off rather than stopping the service, and a collector
that is slow or unreachable costs spans and never a job: a finished span
is dropped when the queue is full rather than waited on, and the drops
are counted and reported when the process stops.

What is not established: no span this build produces has yet been read
by a real collector. DIVERGENCE 5.34 says what that leaves open.

## Before you apply anything

```sh
halostat-node state show_lowstate --local     # the ordered run
halostat-node state apply --local --test      # what it would change
halostat-node lint /srv/halostat/states/web.sls # render and parse, no run
```

`lint` is the cheapest of the three: it renders the template and parses
the YAML without touching the machine, and it reports the things that are
easy to get wrong and hard to see — a regular expression RE2 cannot
express, a YAML 1.1 boolean coercion, a duplicate key, a `salt://`
reference that does not resolve.

## Reading the tree without applying it

```sh
halostat-node grains items --local              # every fact about this machine
halostat-node grains get os_family --local
halostat-node pillar items --local              # this machine's compiled pillar
halostat-node state show_top --local            # which SLS files match here
halostat-node call sys.list_modules --local     # what this build ships
halostat-node call sys.doc name=file.managed --local
```

`sys.doc` is the same information as the [module
reference](modules.md), read from the binary rather than from a file, so
it cannot be out of date with the build you are running.

## Accounts and permissions

The hub and the API run as an unprivileged account. A node runs as root,
because it applies state to the whole machine.

Every failure this section exists to prevent has the same shape: a
directory created by running a command **by hand as root**, then used by
a service running as `halostat`. Neither `mkdir -p` nor `[ -d ]` answers
"can this process use it" — they answer "does it exist" — so the service
starts and fails later, somewhere that does not name the directory.

### What each program needs

`<config root>` is `/usr/local/etc/halostat` on a BSD, `/etc/halostat` on
Linux and macOS, `%PROGRAMDATA%\Halostat` on Windows. `<state dir>` is
`/var/db/halostat` on a BSD, `%PROGRAMDATA%\Halostat\lib` on Windows, and
`/var/lib/halostat` elsewhere. `<node state dir>` is the node's own beside it:
`/var/db/halostat-node` on a BSD, `%PROGRAMDATA%\Halostat\node\lib` on Windows,
`/var/lib/halostat-node` elsewhere; `<node cache dir>` is
`/var/cache/halostat-node`, or `%PROGRAMDATA%\Halostat\node\cache`.

**`halostat-hub`**, as `halostat`:

| Setting | Path | Needs |
|---|---|---|
| `pki_dir` | `<config root>/pki` | **read/write**, 0700 — the root. It creates `hub/` and the enrollment CA in it on first run, moves a flat directory from an earlier release into `hub/`, and keeps its own serving certificate, which it renews here at half its life while running |
| `state_dir` | `<state dir>` | **read/write**, 0700 — keys, the job cache, the event bus, the mine, orchestration |
| `cache_dir` | `<cache dir>` | **read/write**, 0700 — cached node data, gitfs mirrors, s3 objects |
| `policy` | `<config root>/policy.yaml` | read |
| `file_roots`, `pillar_roots` | wherever the tree is | read |
| — | `<log dir>` | write, for the rc.d log file |

**`halostat-node`**, as `root`:

| Setting | Path | Needs |
|---|---|---|
| `pki_dir` | `<config root>/pki` | **read/write**, 0700 — the root. This node's private key lives in `node/` under it |
| `state_dir` | `<node state dir>` | **read/write**, 0700, root's and nobody else's — extensions, returner spools, the evidence chain, the signed-job replay record, the cached pillar |
| `cache_dir` | `<node cache dir>` | **read/write**, 0700, root's — the tree it fetched from the hub |

The node's two are apart from the hub's because the node runs as root and
reads back what it keeps there, and the hub's account owns `<state dir>`. A
node upgraded from a release that shared `<state dir>` moves its own entries
into `<node state dir>` the first time it starts, and only then: only entries
root left (root's, writable by nobody else, not a symlink, one hard link),
and only into a directory that is missing or empty. `ext` and `ext-work`,
which the hub used too, are copied rather than moved. A rename that fails
stops the node with a message, rather than starting it without its replay
record. A `state_dir` set in `node.yaml` is left as it is.

With `extension_user` set, extensions are kept beside the state directory
rather than in it, in `<state dir>-ext` (`/var/db/halostat-node-ext` for a
node on a BSD): `bundles/`, 0750 and in that account's group, which it may
read and run but not change, and `work/`, 0711, holding a 0700 directory
per extension that the account owns. `<state dir>` stays 0700, and the
account can reach nothing in it. Only root can start a process as another
account, so a program not running as root (the hub, as `halostat`) starts no
extension at all with `extension_user` set, and logs why. Bundles fetched
before the setting was turned on are not moved: run the sync once more.

**`halostat-api`**, as `halostat`:

| Setting | Path | Needs |
|---|---|---|
| `state_dir` | the platform's, as the hub's | **read/write** `<state_dir>/tokens` only, 0700 — the token store |
| `pki_dir` | `<config root>/pki` | read `hub/` — its own operator certificate and the CA. It needs write too the first time it starts after an upgrade, if the hub has not already moved a flat directory into `hub/` |
| `accounts`, `policy` | `<config root>/` | read |
| `tls_cert`, `tls_key` | wherever they are | read |

The API writes nothing under `state_dir` but its token store,
`<state_dir>/tokens`. On the built-in default that is inside the hub's
state directory, and the systemd unit makes that one subdirectory
writable — `StateDirectory=halostat/tokens`, with `ProtectSystem=strict`
leaving the hub's job cache, events and evidence read-only to the API.
Nothing needs setting in `api.yaml`. The unit also keeps
`/var/lib/halostat-api` writable, for an `api.yaml` that names it, as the
example used to.

### Setting it up

Worked configuration files for all three programs, plus a policy and an
account file, are in
[`contrib/examples/`](../contrib/examples/). Each is loaded by a test as
the program it is written for, so none of them can teach a setting that
does not exist.

[`contrib/examples/tree/`](../contrib/examples/tree/README.md) goes
further: states and pillar with which halostat manages itself. Every node
writes its own `node.yaml` and schedule; the hub host keeps the hub's
and the API's configuration and policy, and renews the API's
certificates daily; a signer node, never the hub, signs extensions and
publishes them into the tree. A test compiles it for every role, as
FreeBSD and as Linux, and loads everything it would write. It does not
apply it, and its README lists what has not been run.

Create the account, then let the build do the rest:

```sh
# FreeBSD
pw useradd halostat -c "halostat service account" -d /nonexistent -s /usr/sbin/nologin
# Linux
useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin halostat
# macOS: a UID below 500 that `dscl . -list /Users UniqueID` does not list
sysadminctl -addUser halostat -UID <uid> -shell /usr/bin/false -home /var/empty

make build
sudo make install
```

The macOS line follows `sysadminctl`'s own usage text and has not been
run here, because it needs root. On a Mac `make install` installs no
service files at all — there is no launchd job yet — and prints how to
run each program instead; see [Getting started](getting-started.md#installing).

`make install` does not build, so the build never runs as root and
leaves no root-owned binaries in `bin/`. It creates every directory
below owned by that account, for
the platform it runs on, and says so rather than continuing quietly if
the account is missing or a `chown` does not take. [Getting
started](getting-started.md#installing) has the paths it uses and how to
override them.

By hand, on FreeBSD:

```sh
install -d -o root -g wheel -m 0755 /usr/local/etc/halostat /usr/local/etc/halostat/pki
install -d -o halostat -g halostat -m 0700 /usr/local/etc/halostat/pki/hub
install -d -o halostat -g halostat -m 0700 /var/db/halostat
install -d -o halostat -g halostat -m 0700 /var/cache/halostat
install -d -o halostat -g halostat -m 0750 /var/log/halostat
install -d -o root -g wheel -m 0700 /var/db/halostat-node /var/cache/halostat-node
```

The last line is the node's, root's rather than `halostat`'s (see [What
each program needs](#what-each-program-needs)).

On Linux the state directory is `/var/lib/halostat`, and the node's
`/var/lib/halostat-node`. The hub's systemd
unit creates the state, cache and log directories itself, with the
right owner, through `StateDirectory=`, `CacheDirectory=` and
`LogsDirectory=`; the API's unit creates `/var/lib/halostat/tokens` the
same way. No unit creates `pki_dir`, so that one directory still needs doing
by hand or by `make install`: the hub's unit names it in
`ReadWritePaths=`, and systemd.exec(5) says such an entry must exist
unless it has a `-` prefix. See [The daemons](#the-daemons).
This is from the unit files and a test that reads them; the units have
not been run under systemd.

### Checking it

```sh
find /usr/local/etc/halostat/pki/hub /var/db/halostat /var/cache/halostat \
     /var/log/halostat ! -user halostat -print
find /usr/local/etc/halostat /usr/local/etc/halostat/pki \
     /var/db/halostat-node /var/cache/halostat-node -maxdepth 0 ! -user root -print
```

Anything the first command prints is a directory the hub cannot use. The usual cause
is a `halostat-hub` run by hand as root before the service was enabled,
which creates whatever was missing owned by root. (A `halostat-node` run
by hand used to do the same, when it shared the hub's directories; it
has its own now.)
Give that tree back to the account that runs the service — recursively,
because the files inside it are root's too.

Anything the second prints is the other way round, and worse: the
configuration root, `pki` itself, or the node's state or cache directory,
owned by an account other than root.
A node on that host runs as root and trusts what is in them, so their
owner can make it run anything; `make install` made them the hub
account's before DIVERGENCE 5.852. Give them to root, not recursively:
`pki/hub` stays the hub's, and running `make install` again does both.

### What it looks like when it is wrong

Three failures worth recognising, because none names the directory:

| Symptom | Cause |
|---|---|
| `daemon: open: Permission denied`, and the service does not start | The log directory is not writable by the account. rc.subr drops to it before `daemon` runs. |
| `no node matched "*"` immediately after `keys list` shows the node accepted | The hub cannot read `<cache dir>/nodes`, so every node is skipped during targeting. |
| `/v1/enroll: reading the record for <node>: permission denied`, on a node whose key you just accepted | A key record written by root into a store owned by the service account. `keys accept` now hands the record to whoever owns the store, but a record written before that is still root's. |

The second is refused at startup now — a hub whose node cache it cannot
write says so and stops, rather than starting and matching nothing. The
first is handled by the rc.d script creating the log file itself. Both
are worth knowing anyway, because an estate that upgrades meets them on
the directories it already has.

## The file modes halostat writes

A private key is written 0600, by an atomic write that sets the mode
before the rename — the key is never briefly visible with a temporary
file's default. A script fetched by `cmd.script` is 0700 and removed
after the run, because many carry a credential and the temporary
directory is world-readable.

Everything else takes the mode the state asked for, and refuses an
unquoted one.

## What a node sends to a child process

A command run by `cmd.run` gets a clean environment: `PATH`, `LC_ALL`,
`LANG`, and `HALOSTAT=1`. Not halostat's own environment, and not the
pillar. A state that needs a variable says so with `env`.

`runas` uses setuid and setgid with the target account's full
supplementary group set, rather than `su -c`, which would start a shell
and read that account's profile — changing the environment out from under
the command.

### Setting the search path

`PATH` is the one a state most often needs changed. Left alone it is
whatever started the program, and rc.d, systemd, and an operator's shell
each hand over a different one — so a state that finds its binary when
you run `halostat-node state apply` by hand fails under the service, and
the failure says only `executable file not found in $PATH`.

`exec_path` makes it explicit, which is what SPEC 25.4 asks for:

```yaml
# node.yaml
exec_path: /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
```

It replaces rather than extends, so name the whole path. It applies to
the program as well as to what it spawns, so `cmd.run`, the package
providers, and the hub's `git`, `gpg`, and `ssh` all resolve binaries the
same way — the hub reads it too, for exactly those.

Check what a node will actually search:

```sh
halostat-node call cmd.run printenv PATH
```

Left empty, the environment's `PATH` is used, and a built-in list when
there is none. That is the old behaviour and it still works; it is just
not reproducible between one way of starting the node and another.


## Signing a job

SPEC 25.6. A node with `require_job_signature` runs nothing that a key in
its own `job_signer_keys` did not sign, and the hub holds no such key —
so a hub that has been taken over can dispatch nothing that node will
act on.

```sh
halostat-hub keys signer create ops        # prints the line for node.yaml
halostat-hub run '*' state.apply --sign-key /path/to/signer-ops.key
```

Keep the private half off the hub. A signature the hub can produce
protects nobody from the hub; the command prints the reminder because
generating it on the hub is the convenient thing to do and the wrong one.

**Two keys, one signer.** `keys signer create` makes a P-384 key and an
ML-DSA-87 key, writes both into the one `.key` file, and prints two lines
under the signer's name (DIVERGENCE 5.801). Every signature it makes has
two halves, which travel as one string separated by a space. A node checks
the P-384 half always. Once it holds *any* ML-DSA-87 line, it requires
the ML-DSA-87 half too, from the same signer as the P-384 half. That
applies to every signer, so the order of a rollout matters:

1. Upgrade the nodes. A node older than 5.801 reads the signature as one
   base64 string and refuses a two-half signature as not base64.
2. Make every signer's key with `keys signer create` (or
   `--key-algorithm ecdsa-p384` for a P-384 key alone, while step 1 is
   under way), and sign with it.
3. Add the ML-DSA-87 lines to `job_signer_keys`. From then on a node
   refuses a signature without an ML-DSA-87 half, with a message that
   says so.

`--sign-extension` makes both halves when the signer extension holds an
ML-DSA-87 key as well as a P-384 one (DIVERGENCE 5.806). The hub computes
μ, the 64-byte value ML-DSA signs, from the message. The extension signs
μ, and the hub checks the result over the message before it sends
anything. `halostat-ext-signer-local` 2.1.0 does this with the ML-DSA key in
its key file, and `halostat-ext-signer-kms` 2.2.0 with a second KMS key
(below). A signer extension with a P-384 key alone still signs. The hub
then prints a note, because a node that holds ML-DSA-87 keys refuses
that signature.

**A signer that is not a file on this machine either.** `--sign-key`
still needs the private key readable by whoever runs `halostat-hub run`,
which a hardware token or a KMS does not allow. `--sign-extension` asks
a bridged `signer` extension (SPEC 24.2) for the signature instead:

```sh
HALOSTAT_EXT_SIGNER_KEY_FILE=/path/to/signer-ops.key \
    halostat-hub run '*' state.apply --sign-extension ./halostat-ext-signer-local
```

`halostat-ext-signer-local` ships as the reference implementation of the
bridge and nothing more — its own key is still a local PEM file, read
from `HALOSTAT_EXT_SIGNER_KEY_FILE` because this process is started
directly by `--sign-extension` rather than loaded from the fleet's
signed `_ext/` cache, so there is no `ext_pillar`-shaped configuration
block to carry the path in. It refuses a key file that any other account
can read (`chmod 600` it), as the node does for its own secrets. Reading it does not deliver the property
signing exists for; it demonstrates that the protocol does, and a
signer actually backed by a hardware token or a KMS is the same
functions against a different `handle`: `sign` a digest, `sign_mu` a μ,
and report `public_key`. The hub asks for `public_key` first. It hands
`sign` the digest that key takes: 48 bytes of SHA-384 for the P-384 key
it must be. When `public_key` also reports an ML-DSA-87 key
(`pq_public_key`), the hub hands `sign_mu` the 64-byte μ of the message,
as FIPS 204 section 6.2 defines it. A
P-256 key is refused, by this extension at start and by every node
(DIVERGENCE 5.789). `--sign-key` and `--sign-extension` name two different
signers and refuse together.

**A signer whose key never leaves AWS KMS.** `halostat-ext-signer-kms`
signs with an asymmetric key in KMS, so neither the hub nor the machine
running `halostat-hub run` holds anything that can sign: what an operator
holds is permission to ask for a signature, and every signature is a
CloudTrail record. The key is `ECC_NIST_P384` with usage `SIGN_VERIFY`,
signing `ECDSA_SHA_384` (an `ECC_NIST_P256` one, which this was until
DIVERGENCE 5.789, is refused by name);
give it its own alias, not the release key's, and a policy that grants
`kms:Sign` to the operators who submit jobs.

```sh
export HALOSTAT_EXT_SIGNER_KMS_KEY=alias/halostat-jobs   # an id, alias or ARN
export AWS_REGION=<region>                          # unless the key is an ARN
halostat-hub run '*' state.apply --sign-extension ./halostat-ext-signer-kms
```

For the ML-DSA-87 half, make a second key with key spec `ML_DSA_87` and
usage `SIGN_VERIFY`, and name it in `HALOSTAT_EXT_SIGNER_KMS_PQ_KEY`. KMS
keys are one algorithm each, so the pair is two keys. KMS is sent μ with
message type `EXTERNAL_MU`, so the job itself never reaches the service.
The extension asks for this key when it starts too, and refuses a key of
any other kind, an ML-DSA-44 or -65 key included:

```sh
aws kms create-key --key-spec ML_DSA_87 --key-usage SIGN_VERIFY --description 'halostat job signing (ML-DSA-87)'
aws kms create-alias --alias-name alias/halostat-jobs-mldsa87 --target-key-id <the KeyId it printed>
export HALOSTAT_EXT_SIGNER_KMS_PQ_KEY=alias/halostat-jobs-mldsa87
```

Credentials come from the environment, a container's credentials, or an
instance role; with the AWS CLI, `eval "$(aws configure
export-credentials --format env)"` puts a profile's where it looks.
`AWS_ENDPOINT_URL_KMS` names a KMS-compatible service instead of AWS.
A FIPS build reaches `kms-fips.<region>.amazonaws.com`, and so does any
build with `AWS_USE_FIPS_ENDPOINT=true`; `false` keeps the standard host.
The extension asks KMS for the key when it starts, so a key that does
not exist, cannot sign, or is on another curve stops the submission
before anything is sent.

A node accepts the signatures once the key's public half is in its
`job_signer_keys`, as `<name> <base64 DER>`. KMS hands out exactly that
DER, base64-encoded, so the line is:

```sh
echo "halostat-jobs $(aws kms get-public-key --key-id alias/halostat-jobs \
    --region <region> --query PublicKey --output text)"
```

With an ML-DSA-87 key, add its line under the **same name**. A node
requires the ML-DSA half to be signed by the key that shares the P-384
key's name (DIVERGENCE 5.801):

```sh
echo "halostat-jobs $(aws kms get-public-key --key-id alias/halostat-jobs-mldsa87 \
    --region <region> --query PublicKey --output text)"
```

**What the requirement can say.** `true` for every job, `false` for none,
or a list of function classes — `arbitrary_code`, `state`, `mutating`.
SPEC 25.6 recommends `[arbitrary_code, state]`. Whatever the list,
`grains.set` needs a signature once any class does, because signed grain
targets are checked against the grains it writes: a hub that could set
them unsigned could aim a signed job at any node. A setting this build
cannot parse stops the node at startup rather than being ignored: a node
that quietly required nothing would be worse than one that required
nothing loudly.

**Agentless mode does not check a signature.** `halostat-hub ssh` pushes
this binary to a machine and runs it over SSH, so the caller already has a
shell there: a hub that can do that can run anything without going
through halostat, and a signature check would establish nothing. A node
whose configuration requires one logs a line saying so when a job arrives
that way, rather than leaving it to be assumed.

**Targets.** A node checks that it matches the signed target, so the
signature says where as well as what. Sign by node ID, glob, grain,
list, regex or CIDR — anything a node can evaluate about itself.
A nodegroup is resolved from the hub's configuration, so a node cannot
check it and refuses a signed job targeted that way.
A pillar target (`-I`, `-J`, or `I@`/`J@` in a compound) is refused the
same way on a node whose pillar the hub compiles: that pillar is the
hub's to write, so it cannot be what decides where a signature applies.
On a node that renders its own pillar the target is checked against it,
and if that pillar does not compile the job is refused with the
compiler's error, whichever way the target would have gone: an empty
pillar is what `not I@role:db` matches.

**A signed job runs once.** A node keeps the identifier of every signed
job it accepts in `<state_dir>/signed-jobs`, written and synced before
the job is queued and kept until a day after the job's expiry (for ever,
for one signed with no expiry), so neither a restart nor any number of
other jobs lets a hub deliver the same signed job twice. The nonce does
not enter into it: the hub chooses the nonce, and the signature covers
the identifier. If that file cannot be read or written, signed jobs are
refused with the reason; unsigned jobs are unaffected. Deleting it
re-opens every signed job still within its expiry, so leave it alone.

### What is signed

For a signer that is not this program — a CI job, a KMS, a hardware
token — the bytes are these, and nothing else:

```
"halite-job-v2\x00"
jid:<len>:<value>;
target:<len>:<value>;
target_kind:<len>:<value>;
fun:<len>:<value>;
argc:<n>;  arg:<len>:<value>;  (once per positional argument, in order)
kwargc:<n>; kwarg:<len>:<name>; <typed value>  (sorted by name)
env:<len>:<value>;
expires:<len>:<RFC 3339 with nanoseconds, UTC>;
```

The length before each value is in bytes, and it is what stops two
adjacent fields being re-cut into one. A keyword argument's value is
written with its type, recursively:

```
null;
bool:true;   bool:false;
num:<len>:<decimal>;
str:<len>:<text>;
list:<n>;    then n typed values
map:<n>;     then n of  key:<len>:<name>;  and a typed value, sorted by name
```

A number is written by value rather than by the spelling it arrived in,
so `1` and `1.0` sign identically and a 64-bit integer keeps its last
digits. The type is what matters most: the boolean `true` and the
string `"true"` sign differently, and a node runs a dry run only for the
boolean. `--test` is a keyword argument named `test` on the wire, so a
signer must include it; a node refuses a job whose `test` is anything
but `true` or `false`.

So `--test` on a job with one mapping argument signs, after the
positional arguments, as

```
kwargc:2;kwarg:6:pillar;map:1;key:1:n;num:1:3;kwarg:4:test;bool:true;
```

The signature is ECDSA P-384, ASN.1 DER, base64, over SHA-384 of those
bytes. `openssl dgst -sha384 -sign key.pem` over exactly those bytes
produces one this build accepts; the test that says so runs `openssl`
rather than trusting that it would. The ML-DSA-87 half, after a space, is
base64 of a FIPS 204 signature over the same bytes, not hashed, with an
empty context: `openssl pkeyutl -sign -rawin` with OpenSSL 3.5 or later
makes one, and the test that checks this half runs `openssl pkeyutl
-verify -rawin` on it. A P-256 key is refused when it is
read, before any signature (DIVERGENCE 5.789). A node refuses a P-384 signature over
SHA-256, which signers before DIVERGENCE 5.786 made, and says so: sign
with a hub of the same version as the nodes.

**The expiry is required, and bounded.** A node refuses a signed job
with no expiry, and one whose expiry is more than
`job_signature_max_ttl` (an hour by default, with a minute of clock
difference allowed) ahead of it when the job arrives. `halostat-hub run`
signs for fifteen minutes unless given `--ttl`; an estate that signs
for longer raises the setting on the nodes that should accept it.

**`halite-job-v1` is refused.** The first format wrote a keyword value as
bare text, so `true` and `"true"` were the same bytes and a hub could turn
a signed dry run into a real one (DIVERGENCE 5.330). A node now refuses a
v1 signature and says so by name. Upgrade the signing side —
`halostat-hub` on the operators' machines and CI, and any signer that
builds these bytes itself — together with the nodes, and re-sign
anything signed before: a signed job still queued on the hub from
before the upgrade is refused when it is delivered. The signer
extensions this project ships (`halostat-ext-signer-local`,
`halostat-ext-signer-kms`) sign a digest the hub computes, so they need
no new build.

The two halves of a mixed estate say different things. An upgraded node
given a v1 signature names the format:

    the job is signed in the v1 format, which this node refuses because it cannot tell `true` from `"true"`; re-sign it with a current halostat-hub

A node *not* yet upgraded, given a v2 signature, cannot know about a
format newer than itself, and says only:

    the signature does not verify against any of this node's 1 trusted signer key(s)

During the rollout, read that second message as "this node is still on
the old build", not as a key problem.

## The record a node keeps of what it ran

Every node keeps an append-only, hash-chained record under
`<state_dir>/evidence`: every job it accepted, every job it refused, the
outcome of each, every extension bundle that changed, and the
configuration in effect each time the agent started. It is on by default.
SPEC section 25.7.

```sh
halostat-node verify-evidence            # on the node
halostat-node verify-evidence --out json # for a monitoring check
halostat-hub evidence anchors web1.example > web1.example.jsonl        # on the hub
halostat-node verify-evidence --anchors web1.example.jsonl             # on that node
```

It exits non-zero if the chain does not hold, and changes nothing —
including a chain it finds broken.

**Why it exists.** It is the account of what a node did that does not
depend on the hub being honest. A hub that has been taken over can
dispatch anything and then rewrite its own job cache; this record is on
the node, written before the job runs, and linked so that altering an
entry or removing one from the middle breaks every entry after it.

**The two records to compare.** The record holds who the hub *said* asked
for each job. A node authenticates its hub and nothing behind it, so that
is a claim, and the hub's job cache holds the same field:
`halostat-hub jobs show <jid>`. Agreement means little on its own;
disagreement is a finding.

**The anchor at the hub.** Anything with root on the node could
recompute the whole chain, so on its own this record establishes what a
compromised hub did rather than what a compromised node did. The agent
therefore reports its head — the record number and hash of the newest
record — to the hub when its stream opens and after every job. The hub
appends it to `<state_dir>/evidence-anchors/<node>.jsonl`, under the name
in the node's certificate, and answers with a receipt signed by the
enrollment CA's key, which the node checks against the CA it pinned and
files in its own chain as an `anchor.receipt` record. A hub with an
ML-DSA-87 CA (section 7.6 of SPEC.md) signs the receipt with that CA's key
as well, for a node that says it reads the second signature, which every
node from the same release does. A node whose `ca.crt` holds the ML-DSA-87
CA refuses a receipt without that second signature. One that does not yet
hold it checks the P-384 signature alone and files the receipt whole. A report never holds
up a job: a hub that is down or slow costs a log line.

Each node is held to a rate, a token bucket of `evidence_anchor_rate`
reports a second (default 1) with a burst of `evidence_anchor_burst`
(default 60). A report over it is refused with 429 before the hub reads,
signs or writes anything, and counted as
`halostat_hub_evidence_anchors_total{result="rate_limited"}`. The node says
so only at debug: its next report carries a later head, which covers the
one refused, so a node finishing jobs faster than the rate is anchored a
little later rather than not at all. What the rate bounds is a
compromised node reporting an ever-larger head as fast as the hub would
write it.

`verify-evidence --anchors <file>`, given what `halostat-hub evidence
anchors` prints for the node, checks that every head the hub accepted is
still the record at that number. A chain rewritten from its first record
verifies on its own and fails this. The receipts in the chain are checked
against the CA certificate on every run, `--anchors` or not — `--ca-file`,
or `ca.crt` under the node's `pki_dir`. The ML-DSA-87 signatures are
checked only when that file holds the ML-DSA-87 CA. When it does, every
receipt after the first one with an ML-DSA-87 signature must have one too.
A `--ca-file` holding the P-384 CA alone checks the P-384 signatures
alone. A hub that has lost or removed a
line it signed a receipt for is caught the same way, from the node's side.

What it does not cover: records written after the last head the hub
accepted, and a node and hub compromised together.

**When the hub records a conflict.** A head that contradicts one the hub
already holds — the same record number with another hash, or a number
below the highest — is written to the file as a `conflict` line, refused
with 409 and no receipt, logged as a warning naming the node, counted in
`halostat_hub_evidence_anchors_total{result="conflict"}` (which
[Metrics](metrics.md#alerting) has the alert for), and raised as
`halostat/node/<node>/evidence/conflict`. Treat the event as a prompt and
the file as the finding: a node can put an event on that same tag
itself, and only the hub writes the file. `verify-evidence --anchors`
reports every conflict line and exits non-zero.

Two ordinary operations produce one, and both are worth knowing before
the alert fires. Restoring a node from a snapshot rolls its chain back, so
its next report goes backwards; removing `<state_dir>/evidence` starts the
chain again at record 1. Either way the node's chain no longer contains
what it reported, and the hub's file will keep saying so. Once you have
satisfied yourself which it was, move the node's anchor file aside on the
hub — keep it, it is the record of what the node said before — and the
next report starts a new one. The hub's conflict check is a prompt rather
than the guarantee: a rewritten chain padded past the highest recorded
number before it is next reported is accepted there, and what catches it
is `verify-evidence --anchors` against the lines accepted before.

A hub older than the node answers the report with 404; the node says once
that its record is anchored nowhere and carries on.

**Disk.** Nothing prunes it: the current file is sealed at
`evidence_max_bytes` (64 MiB by default) and a new one started, and
sealed segments stay until somebody moves them. Once you have moved some,
`verify-evidence` reports one break saying the chain begins later than
record 1 and that the earlier records are not there — which is the honest
answer and is what an archived chain looks like. A monitoring check should
expect it on a node whose segments have been shipped off. A busy node writes two to
four records per job. Ship the sealed segments off if you keep machines
for years, and remember that removing one is a deliberate act — the point
of the record is that the audited system does not prune it.

**When it is not being kept.** A node whose evidence directory it cannot
write keeps running and says so at startup, loudly, because a node that
refused to start over its audit log would be one no highstate could reach
to fix. `halostat-node doctor` reports the same thing on demand, and
`halostat_node_evidence_failures_total` counts the records that were
attempted and lost. The quieter case — a node running jobs and recording
none — is an absence rather than a failure, and
[Metrics](metrics.md#alerting) has the alert for it.

**Agentless mode keeps no record.** `halostat-hub ssh` pushes a binary to a
machine, runs one job and discards the staging directory, so there is
nowhere durable to write; the hub's own record is the only one.

## Backups

`file.managed` takes `backup:`. `backup: node`, with Salt's own value
accepted beside it, keeps a timestamped copy of the previous contents
under `<cache_dir>/file_backup/<the file's absolute path>/` before
writing, and `file.list_backups` and `file.restore_backup` read that
cache. Any other value is a suffix: the copy is written beside the file
as `<path><suffix>`. A node with no `cache_dir` keeps no backups and
says so. [DIVERGENCE 5.63](DIVERGENCE.md) records the cache.
