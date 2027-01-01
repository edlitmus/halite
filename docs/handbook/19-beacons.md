# Beacons

<!-- abstract: Watchers on the node that put an event on the bus when something changes: configuration, every built beacon with real output, the loop-prevention controls, and runtime management. -->
<!-- kind: guide -->
<!-- index: beacon; beacons; diskusage; filechanges; kqueue; fanotify; load; memusage; proc; ps; service; cert_info; status; watchdirs; onchangeonly; interval; disable_during_state_run; rate_limit; coalesce_window; queue_depth; beacons.d; beacons.add; beacons.list; max_causality_depth; inotify; self-inflicted loop -->

A **beacon** is a small watcher that runs on a node and fires an event
when something it watches changes. It is the *senses* of the automation
half of halostat: the disk is filling, a configuration file was edited, a
service stopped, a certificate is about to expire. The event goes onto the
bus ([chapter 18](18-events.md)); what happens next is up to a **reactor**
([chapter 20](20-reactors.md)) or to a person reading the stream.

A beacon does not decide anything and does not change anything. It
observes and reports. That separation is deliberate: the thing that
notices and the thing that responds are written, reviewed and permitted
separately.

## Configuring beacons

Beacons are configured in the node's `node.yaml`, under `beacons:`, or in
files in a `beacons.d/` directory beside it. This is the configuration
used to produce every event shown in this chapter:

```yaml
beacons:
  diskusage:
    - /: 1%
    - interval: 5
  load:
    - 1m: ['>', 0.0]
    - interval: 5
    - onchangeonly: True
  filechanges:
    - files:
        - /tmp/halostat-watched.txt
    - interval: 2
  proc:
    - processes:
        sshd: running
    - interval: 6
  service:
    - services:
        ssh:
          onchangeonly: True
    - interval: 5
  cert_info:
    - files:
        - /etc/ssl/certs/site.pem
    - notify_days: 30
    - interval: 3600
  status:
    - functions:
        - status.uptime
    - interval: 8
```

(The thresholds are set artificially low so that the beacons fire at once.
Use real ones.)

The shape is a map from beacon name to a **list of single-key mappings**.
It looks odd and it is the shape the predecessor used, so existing
configuration works unchanged. The items of the list are the beacon's own
settings (`/: 85%`, `files:`, `processes:`) mixed with common ones:

| Setting | Meaning |
|---|---|
| `interval` | Seconds between checks. |
| `onchangeonly` | Fire only when the observation differs from the last one, not every interval. |
| `disable_during_state_run` | Do not fire while a state run is in progress on this node. With `filechanges`, also do not report afterwards what the run changed ([below](#what-disable_during_state_run-covers)). |
| `delay` | How long a condition must hold before it is reported. |
| `emitatstartup` | With `onchangeonly`, whether the first check after the node starts is reported. It is, by default, as in Salt: it is a change from nothing. `emitatstartup: False` makes it the baseline instead. |
| `rate_limit`, `coalesce_window`, `queue_depth` | The backpressure controls, below. |

Four beacons are told of a change by the kernel instead of reading a
condition: `kqueue`, `inotify`, `fanotify` and `watchdirs`. On them
`onchangeonly` does nothing, because two writes to one file are two changes,
and `delay` is refused. Changes over `rate_limit` wait for the next poll and
are not dropped. Past `queue_depth` the oldest are dropped, and the next poll
says how many: an `overflow` event with `gap: True` and `dropped`, or for
`watchdirs` a `gap` event.

A beacon this build does not have, or one that is declared and not built,
**stops the node starting** rather than being skipped: a watcher that is
configured and silently not running is indistinguishable from a quiet
machine.

## The tag

A beacon fires under

```
halostat/beacon/<node ID>/<beacon>/<what>
```

where `<what>` is the thing watched with its leading slash removed. So a
reactor can listen to exactly one filesystem, one file or one service:

| Beacon event | Tag |
|---|---|
| root filesystem | `halostat/beacon/db1.lab/diskusage/root` |
| the file `/tmp/halostat-watched.txt` | `halostat/beacon/db1.lab/filechanges/tmp/halostat-watched.txt` |
| the service `ssh` | `halostat/beacon/db1.lab/service/ssh` |
| the process `sshd` | `halostat/beacon/db1.lab/proc/sshd` |
| load, one minute | `halostat/beacon/db1.lab/load/1m` |
| the status beacon | `halostat/beacon/db1.lab/status` |

The root filesystem is `root`, not an empty string, because a tag that ends
at the beacon's own name could not be reached by `halostat/beacon/*/diskusage/**`.

A tag cannot hold `..`, so a file called `v1..2.txt` has `v1__2.txt` in its tag.
Take the name from the event's data, not from the tag.

## The beacons that ship

Each of these was configured on a node as above and the event shown is the
one that appeared on the bus. (For `watchdirs`, a Windows node, and the paths
are shortened.)

### `diskusage`: a filesystem is too full

Each key is a mount point, its value a percentage. Fires when usage is
above it.

```yaml
diskusage:
  - /: 85%
  - /var: 90%
  - interval: 60
```

```json
{"mount": "/", "percent_used": 38, "threshold": 1}
```

### `filechanges`: a file changed

Polls the digest, size and mode of each file in `files` and reports what it
reads. **Add `onchangeonly: True`**: without it the beacon reports the
reading on *every* interval, changed or not (verified: a file left alone
produced an identical event every two seconds), and it is `onchangeonly` that
turns the readings into "this file changed", or appeared, or disappeared.

```yaml
filechanges:
  - files:
      - /etc/nginx/nginx.conf
  - interval: 10
  - onchangeonly: True
```

```json
{"exists": true, "hash": "2c8b08da5ce6…", "mode": "0664",
 "path": "/tmp/halostat-watched.txt", "size": 4}
```

`filechanges` watches by **polling**, so very short intervals on large file
sets cost CPU. For configuration files, an interval of a few seconds is
ample. On FreeBSD and macOS, `kqueue` below asks the kernel instead, and on
Windows `watchdirs` does. On Linux, `inotify` below does, and `fanotify`
watches a whole filesystem as root.

### `kqueue`: the kernel says a file changed

FreeBSD and macOS only. The kernel reports each change to a watched file or
directory, and keeps each report until the beacon reads it on its next
interval. A file written and put back inside one interval is still reported as written, which `filechanges`, comparing
digests, cannot see.

The configuration is the shape of Salt's `inotify` beacon. `files` maps each
path to its settings:

```yaml
kqueue:
  - files:
      /usr/local/etc/nginx:
        mask: [create, delete, write]
        recurse: True
        auto_add: True
        exclude:
          - /usr/local/etc/nginx/cache
          - '*.swp'
  - interval: 5
```

An event, in the shape a lab node put on the bus (the path is this example's):

```json
{"change": "write", "path": "/usr/local/etc/nginx/nginx.conf"}
```

The tag is the directory the change happened in:
`halostat/beacon/<node>/kqueue/usr/local/etc/nginx`. A watched directory
reports its entries arriving (`create`) and leaving (`delete`), and changes
to the files directly in it. A rename inside a watched directory is a
`delete` and a `create`.

- **`mask`**: which changes to report. The default is `create`, `delete`
  and `write`. The others are `extend`, `attrib`, `link`, `rename` and
  `revoke`. They are kqueue's own names, not inotify's: `modify` is
  `write`.
- **`recurse`**: also watch the subdirectories there at the start.
  **`auto_add`** with it watches the subdirectories created later.
- **`exclude`**: a path prefix; a pattern with `*`, which crosses `/`; or a
  regular expression, written `{pattern: {regex: True}}`.

A watched path that is deleted is reported, and watched again when it comes
back, so a configuration file replaced by an editor or a package keeps being
watched. A path that does not exist yet is watched once it appears.

**Each watched file and directory holds a file descriptor** for as long as
the beacon runs. A watch the node cannot open for want of one is reported as
`watch_limit`, with the path, on every interval until it opens. Prefer a few
directories to a whole tree. An entry created and removed inside one interval
is not reported: the directory looks the same at both scans.

### `fanotify`: everything under a path, on Linux

Linux 5.9 or later, and root: marking a filesystem needs `CAP_SYS_ADMIN`.
`beacons.list available=True` says which is missing on a node that cannot
run it. One mark covers a whole filesystem, so a tree of any size costs no
more than one directory, which is where a watch per directory stops
scaling.

`mounts` maps each path to its settings. Changes are reported for that path
and everything under it, on the filesystem it is on:

```yaml
fanotify:
  - mounts:
      /srv:
        mask: [create, delete, modify, moved_from, moved_to]
        exclude:
          - /srv/cache
          - '*.tmp'
  - interval: 5
```

An event, in the shape the beacon reported on a test tmpfs (the path is
this example's):

```json
{"change": "create", "path": "/srv/www/index.html"}
```

The tag is the configured path: `halostat/beacon/<node>/fanotify/srv`. A
directory's own events carry `"dir": true`.

- **`mask`**: which changes to report. The default is `create`, `delete`
  and `modify`. The others are `access`, `attrib`, `close_write`,
  `close_nowrite`, `open`, `open_exec`, `delete_self`, `moved_from`,
  `moved_to` and `move_self`. A rename is `moved_from` and `moved_to`.
- **`exclude`**: as for `kqueue`.

**Notification events only.** fanotify can also ask a listener to allow or
deny an open, and the process waits for the answer. A node reads its queue
once an interval, and a slow or stopped node would hang every process
touching the filesystem, so this beacon does not ask for them.

When the kernel's queue fills between polls (16384 events by default,
`fs.fanotify.max_queued_events`), it drops the rest, and the beacon reports
an `overflow` event for each configured path: changes are missing, and
which ones is not known. A change in a directory that was removed before
the poll read it is still reported, with the entry's name for `path` and
an `unresolved` field saying why.

The beacon holds no descriptor on a watched filesystem between polls, so it
can still be unmounted. A node's own writes under a watched path are
reported too: exclude its directories, or set `disable_during_state_run`.
### `inotify`: the Linux kernel says a file changed

Linux only. Salt's `inotify` beacon, with the same configuration and the same
events, so a Salt configuration and the reactors that read its events carry
across unchanged. It needs no Python library: the kernel calls are made
directly.

```yaml
inotify:
  - files:
      /etc/nginx:
        mask: [create, delete, modify]
        recurse: True
        auto_add: True
        exclude:
          - /etc/nginx/cache
          - '*.swp'
  - interval: 5
```

An event, in the shape the tests read on a Linux host:

```json
{"change": "IN_MODIFY", "path": "/etc/nginx/nginx.conf"}
```

The tag is the directory the change happened in:
`halostat/beacon/<node>/inotify/etc/nginx`. `change` is the name Salt's beacon
reports, from pyinotify: `IN_CREATE`, `IN_MODIFY`, `IN_DELETE`, and
`IN_CREATE|IN_ISDIR` for a directory.

- **`mask`**: Salt's names. The default is `create`, `delete` and `modify`.
  The others are `access`, `attrib`, `close_nowrite`, `close_write`,
  `delete_self`, `moved_from`, `moved_to`, `move_self`, `open`, `ignored` and
  `unmount`, and the flags `oneshot`, `onlydir` and `excl_unlink`.
- **`recurse`**: also watch the subdirectories there at the start.
- **`auto_add`**: watch a directory created later. What was already put in it
  by the time it is watched is reported as created, as pyinotify does, so
  `mkdir -p a/b && touch a/b/f` reports all three.
- **`exclude`**: a path prefix; a pattern with `*`, which crosses `/`; or a
  regular expression, written `{pattern: {regex: True}}`.

A watched path that is deleted is watched again when it comes back, and one
that does not exist yet is watched once it appears.

**The kernel keeps a bounded queue between polls**, 16384 events by default
(`fs.inotify.max_queued_events`). When it fills, events are lost, and the
beacon reports that as one event tagged `halostat/beacon/<node>/inotify/overflow`,
with `change: IN_Q_OVERFLOW` and `gap: True`, then watches every path again. A
busy tree wants a short `interval`. A watch the kernel refuses because the
account has used `fs.inotify.max_user_watches` is reported as `watch_limit`,
with the path and the limit, on every interval until it is added.

Two differences from Salt. Salt's top-level `coalesce` is refused; the
`coalesce_window` every beacon takes does the same. `IN_IGNORED`, which the
kernel sends when a watch goes away, is reported only when the mask asks for
`ignored`.

### `watchdirs`: something in a directory changed (Windows)

Windows itself reports each change, so one that is undone a moment later is
still seen, and nothing is read from disk to find it. The settings are those
of Salt's `watchdog` beacon, plus `recurse`.

```yaml
watchdirs:
  - directories:
      'C:\inetpub\conf':
        mask:
          - create
          - modify
          - delete
          - move
      'D:\drop':
        recurse: True
  - disable_during_state_run: True
```

```json
{"change": "moved", "path": "C:\\inetpub\\conf\\a b.txt",
 "dest": "C:\\inetpub\\conf\\v1..2.txt"}
```

- `change` is `created`, `modified`, `deleted` or `moved`. `mask` picks among
  them and defaults to all four. A file moved in from another directory is
  `created`, and one moved out is `deleted`.
- One write is often two `modified` changes. They arrive as one event with
  `_count: 2`.
- Without `recurse: True`, only the directory's own entries are watched.
- Paths must be absolute. The tag uses forward slashes:
  `halostat/beacon/web1.lab/watchdirs/C:/inetpub/conf/a b.txt`. A tag cannot hold
  `..` or run on for ever, so those dots become underscores and a very deep
  path is cut short. Take the file name from `path`, not from the tag.
- The default interval is one second. It is how often changes are collected,
  not how often the disk is read.

**A `gap` event means changes may have been missed**, so a reactor that must
not miss one should look at the whole directory when it sees one. Its tag ends
`watchdirs/gap`, and it carries `directory` and `reason`. It fires when more
changed at once than Windows keeps, when more was waiting than `queue_depth`
allows (with `dropped`, the count), and when a directory that was deleted or
replaced is watched again. A directory that cannot be watched fires
`watchdirs/error` once, and is tried again on every poll.

Some common settings behave differently here. `onchangeonly` does nothing,
because two writes to one file are two changes. `coalesce_window` does nothing
either: only repeats that directly follow each other become one event, so that
changes arrive in the order they happened. `delay` is refused. Changes
over `rate_limit` wait for the next poll and are not dropped. With
`disable_during_state_run`, what changes *during* the run is forgotten, and
what changed before it is still reported. Disabling the beacon forgets what was
waiting.

### `load`: the load average

`1m`, `5m` and `15m` each take a comparison operator and a number.

```yaml
load:
  - 1m: ['>', 2.0]
  - 15m: ['>', 1.0]
  - interval: 30
  - onchangeonly: True
```

```json
{"comparison": ">", "load": 1.31, "threshold": 0, "window": "1m"}
```

A key that is not a valid identifier, such as `1m`, cannot be typed as a
keyword on the command line, so `beacons.add` takes the whole configuration
as JSON (below).

### `service`: a service changed state

Each key under `services` is a service name.

```yaml
service:
  - services:
      nginx:
        onchangeonly: True
  - interval: 5
```

```json
{"running": true, "service": "ssh"}
```

With `onchangeonly`, it fires when the service goes from running to stopped
or the other way, which is the event a reactor wants to attempt a restart.

### `proc`: a process is there, or is not

Each key under `processes` is a pattern matched against the process name
(or the whole command line with `full: true`). A value of `running` or
`stopped` emits only in that case.

```yaml
proc:
  - processes:
      sshd: running
      my-batch-job: stopped
  - interval: 10
```

```json
{"count": 3, "pids": [5321, 78544, 78769], "process": "sshd", "running": true}
```

### `ps`: a process crosses a resource threshold

Like `proc`, with a comparison on a field of the process table:

```yaml
ps:
  - processes:
      java:
        cpu_percent: ['>', 80]
  - interval: 30
```

### `cert_info`: a certificate is about to expire

Fires when a certificate in `files` expires within `notify_days`.

```yaml
cert_info:
  - files:
      - /etc/ssl/certs/site.pem
  - notify_days: 30
  - interval: 3600
```

```json
{"expires_within_days": 30, "path": "/…/test-cert.pem"}
```

This is the cheapest outage prevention in the system: a reactor on this
tag can renew the certificate, or open a ticket, or at least tell a
person, a month early. (Found while writing this chapter: the beacon asked
the certificate function a question it could not answer and so always fired
an error; it was fixed with a test that runs the two together. See the
ledger.)

### `status`: report a value on a clock

Emits the result of selected `status` functions every interval, so a
consumer can *pull* a metric by listening instead of polling each node.

```yaml
status:
  - functions:
      - status.uptime
  - interval: 60
```

```json
{"status.uptime": {"human": "16h36m0s", "seconds": 59751, "since": "2026-10-11T02:23:57Z"}}
```

### `memusage`: memory in use

Fires when the share of memory in use is at or above `percent`. The event
carries `percent_used` and `threshold`.

Memory in use is total memory less memory *available*, which the node reads
at every interval through `status.meminfo`'s `mem_available`. Available
memory is figured the way psutil figures it, so a threshold carried over
from Salt's `memusage` beacon means the same thing here:

- **Linux:** the kernel's `MemAvailable`.
- **FreeBSD:** free, inactive and cache pages.
- **macOS:** free, speculative and inactive pages, from `vm_stat`.
- **Windows:** `GlobalMemoryStatusEx`'s available physical memory.

Page cache and the ZFS ARC count differently. Cache the kernel can
reclaim counts as available. The ARC is wired memory on FreeBSD, so it
counts as in use, and a ZFS host with a large ARC can show a high figure
while it is healthy.

On OpenBSD, NetBSD, DragonFly and Solaris no formula is built. There the
node logs the warning "a beacon failed" on every interval, and the beacon
fires `halostat/beacon/<node>/memusage/error`, with an error that names the
platform.

## Not built

`halostat-node call beacons.list available=True` prints every beacon the
build knows of and, for each that is not usable, **why**. At the time of
writing these are named but not built, and listing one in the configuration
stops the node starting:

| Beacon | Platform | Status |
|---|---|---|
| `eventlog` | Windows | Not built. |
| `journald`, `pkg` | Linux | Not built. |
| `cpuusage`, `swapusage`, `network_info`, `network_settings`, `log`, `sh`, `wtmp`, `btmp` | various | Not built. |

Beacons delivered through pillar are also not built; beacon configuration
lives in `node.yaml` and `beacons.d/`, which you can manage with a state.

## Preventing the self-inflicted loop

Beacons invite one classic accident: a file that changes in a loop fires a
beacon that fires a reactor that changes the file. halostat addresses it at
every point on the path:

| Control | What it does |
|---|---|
| **Token-bucket rate limit** per beacon instance (`rate_limit`, default 10) | Caps events per second so a noisy source cannot flood the bus. `0.5` is one every two seconds. |
| **Coalescing** (`coalesce_window`, default 1 s) | Identical events in the window become one, carrying `_count`. |
| **Bounded queue** (`queue_depth`, default 1000) | On overflow the oldest are dropped, **and a single overflow event reports how many**: loss is reported, never silent. |
| **`disable_during_state_run`** | Stops a state run from setting off the beacon that watches the file the state is writing. |
| **Causality depth** | Meant to break a chain deeper than `max_causality_depth` (default 5) with an alert. **Not reliable in this build:** it does not catch a loop through a reaction's `event.send` ([chapter 20](20-reactors.md)). Do not rely on it. |

Use `disable_during_state_run: True` on any beacon that watches a file a
state manages. It is the single most useful setting here.

### What `disable_during_state_run` covers

No beacon with it set reports *during* a run what the run changes. What
happens *after* the run depends on the beacon:

- **`filechanges`**, with `onchangeonly: True` as well, does not report what
  the run changed. The node reads the files just before the run, which
  reports any edit made since the last check, and again just after it without
  reporting anything. Later checks compare with that second reading.
  The first check after the node starts is still reported unless
  `emitatstartup: False` is set, and a run in the node's first second can
  land right after it. That event says what the file was *before* the run
  (`exists: false` for a file the run creates), not what the run did
  (DIVERGENCE 5.1014).
- **`service`, `diskusage` and the other beacons that read a condition**
  report what they find at the next check. A service that a run left stopped,
  or a disk it filled, is news whoever did it.
- **`kqueue`, `inotify`, `fanotify` and `watchdirs`** do not report what changed
  during the run, because each is told of a change as it happens and forgets
  it then. A change from before the run is still reported, and that can be
  while the run is going.

Three limits, for `filechanges`. The first two hold for the four beacons the
kernel tells of changes as well:

- An edit somebody else makes *while the run is going*, or for `filechanges` in
  the fraction of a second after it, is not reported. None of these beacons can
  tell it from the run's.
- **It does not cover `halostat-node call state.apply` or `halostat-node state
  apply` typed on the machine.** That is a separate program, which the running
  node knows nothing of, so its edits are reported. Runs from the hub and from
  the node's own schedule are covered.
- If the files cannot be read within ten seconds of a run starting (a dead
  network mount, for example), the run goes on without waiting and the node
  logs a warning.

## Managing beacons at runtime

From the hub, with the usual functions:

```sh
halostat-hub run db1.lab beacons.list
halostat-hub run db1.lab beacons.disable_beacon name=memusage
halostat-hub run db1.lab beacons.add name=load beacon_data='{"5m": [">", 99.0], "interval": 30}'
```

| Function | Does |
|---|---|
| `beacons.list` | What is running, with intervals and whether enabled (`available=True` lists every beacon this build knows). |
| `beacons.add` / `modify` / `delete` | Change one beacon. |
| `beacons.enable` / `disable` | Hold every beacon. |
| `beacons.enable_beacon` / `disable_beacon` | Hold one. |
| `beacons.save` | Write runtime changes to `beacons.d/99-runtime.yaml`. |
| `beacons.reset` | Re-read the directory, discarding unsaved runtime changes. |

Two details. Changes made this way live **in memory** until `save`; and
`add`, `modify` and `delete` work on a node that already runs at least one
beacon, because with none configured there is no running set to add to
(the call is refused and says so). The durable way to change beacons is
declarative: manage `beacons.d/` with a state, and the change is
reviewed, versioned and applied to every node that should have it.

## Practical advice

- **Start with the worst day.** The five beacons that earn their keep:
  `diskusage` (full disks), `service` (a daemon stopped), `cert_info`
  (expiry), `filechanges` on files that must never change, `load` for
  runaway work.
- **Use `onchangeonly`** for facts (is the service up?) and leave it off
  for thresholds (is the disk above 85%?) where you may want repeated
  reminders at the interval.
- **Watch the files your states own** with `disable_during_state_run`.
- **A beacon produces data; filter at the reactor.** Do not try to
  encode policy in thresholds that have to be edited on every node.
- **Beacons add load.** `interval: 1` across thousands of nodes is a
  decision, not a default.

## Key ideas

- A **beacon** watches on the node and fires `halostat/beacon/<node>/<beacon>/<what>`
  when its condition holds.
- Configured in `node.yaml` or `beacons.d/` as a **list of single-key
  mappings**; common settings `interval`, `onchangeonly`,
  `disable_during_state_run`.
- Thirteen ship: `diskusage`, `filechanges`, `kqueue` (FreeBSD and macOS),
  `inotify` (Linux), `fanotify` (Linux, as root), `watchdirs` (Windows),
  `load`, `service`, `proc`, `ps`, `cert_info`, `status` and `memusage`; the
  rest are named but not built and stop the node starting.
- Rate limit, coalescing, a bounded queue, `onchangeonly` and
  `disable_during_state_run` keep a beacon-reactor loop from running away; the
  hub-side causality limit is not yet a dependable brake.
- Manage at runtime with `beacons.*`; make it durable with a state.

Next: [reactors](20-reactors.md), which respond.
