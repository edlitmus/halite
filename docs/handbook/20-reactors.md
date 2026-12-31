# Reactors

<!-- abstract: Rules that turn events into actions on the hub: configuration, reaction files, the four reaction types, authorization as a principal, rate and loop controls, and how to test one before it fires. -->
<!-- kind: guide -->
<!-- index: reactor; reaction; reaction SLS; reactor principal; reactor:default; local reaction; runner reaction; wheel reaction; caller reaction; debounce; dedupe_window; dedupe_key; rate_limit; reactor.test; reactor.list; halostat/reactor/error; reactor_workers; reactor_queue_depth; reactor_timeout; max_causality_depth; self-healing; run_parallel -->

A **reactor** connects an event to an action. It is a rule, held in the
hub's configuration:

> When an event whose tag matches *this pattern* arrives, run *that
> reaction file*.

With beacons ([chapter 19](19-beacons.md)) noticing things and the event
bus ([chapter 18](18-events.md)) carrying the news, reactors close the
loop: something happens on a machine, the hub notices, the hub acts.

Typical reactions:

- A watched configuration file changed on a node: record it, tell someone,
  or re-apply the state that owns it.
- A node connected: rehearse (or apply) its highstate.
- A disk crossed 90%: run a cleanup, or open a ticket.
- A service stopped: try to start it, and tell someone if that fails.
- A deployment finished (a node sent `deploy/finished`): start the next
  stage.

## Configuring a reactor

In `hub.yaml`. This is the working configuration from the example tree,
`contrib/examples/handbook/automation/hub-reactor.yaml`:

<!-- example: handbook/automation/hub-reactor.yaml -->
```yaml
# The reactor: section of hub.yaml.
reactor:
  # The Salt-shaped form: a tag glob and the reaction files it runs.
  - 'halostat/node/*/start':
      - /etc/halostat/reactor/node-started.sls

  # The form that carries the controls and the identity.
  - tag: 'halostat/beacon/*/filechanges/**'
    sls:
      - /etc/halostat/reactor/config-changed.sls
    principal: 'reactor:watch'
    debounce: 5s
    dedupe_window: 30s
    rate_limit: 600/m
```

Two forms:

- **The short form** is a single tag glob mapped to a list of files. It
  exists because an existing configuration uses it. It has nowhere to put a
  principal, so its reactions run as `reactor:default`, which is bound to
  nothing unless you bind it — so they are refused until you do.
- **The full form** is a mapping with `tag`, `sls` and any of `principal`,
  `debounce`, `dedupe_window`, `dedupe_key` and `rate_limit`.

Patterns follow the bus rules: `*` is one tag segment and `**` is many
([chapter 18](18-events.md)).

A reaction file is named by an absolute path on the hub, or by a
`salt://`/`halostat://` name in the hub's own tree, so reactions can live in
version control with everything else. The hub reads the configuration when
it starts; there is no reload, so changing a reactor means restarting the
hub.

## A reaction file

A reaction is an SLS file, rendered by the hub when its event arrives. It
declares what to do, using the same ID/function/arguments grammar as a
state, with functions from four families:

```yaml
# /etc/halostat/reactor/config-changed.sls
{% set node = data['id'] %}

announce_{{ node }}:
  runner.event.send:
    - args:
        tag: halostat/audit/config_changed
        data:
          node: {{ node }}
          path: {{ data['path'] | yaml_dquote }}
```

Everything in an event's body except `id` was written by the node that
sent it. So this reaction passes `path` on as data, and never into a
command line: a path of `x"; id; echo "` in a `cmd.run` line would run
`id`. It also quotes the path with `yaml_dquote`. A reaction renders to
YAML, and a path with a newline in it, written in bare, could add a key,
or a whole reaction, of its own.

The full file, with its comments, is in the example tree:

<!-- example: handbook/automation/reactor/config-changed.sls -->
```yaml
# Reaction to a watched file changing on a node.
#
# The context is `data`, `tag` and `id`. Nothing else: a reaction has no
# `salt` and no pillar. `data` is the body of the event, plus `id` (the node
# it concerns) and the envelope keys `_tag`, `_stamp` and `_correlation`.
# A filechanges event's body carries `path`, `hash`, `size` and `mode`.
#
# Everything in the body but `id` was written by the node, so it goes on as
# data, never into a command line: a `path` of `x"; id; echo "` in a shell
# line runs `id`. Nor into the YAML as bare text: `yaml_dquote` makes it one
# quoted string, so a path holding a newline cannot add a key, or a
# reaction, of its own. This reaction puts the change on the bus, where it
# is recorded with the principal that sent it, and runs nothing on a node.
{% set node = data['id'] %}

announce_{{ node }}:
  runner.event.send:
    - args:
        tag: halostat/audit/config_changed
        data:
          node: {{ node }}
          path: {{ data['path'] | yaml_dquote }}
```

### What a reaction can see

Only three names:

| Name | Is |
|---|---|
| `data` | The event's body, **plus** `id` (the node the event concerns) and the envelope keys `_tag`, `_stamp` and (when set) `_correlation`. For a node's event, `id` is the node whose certificate posted it, whatever the body said; a node cannot aim a reaction at another node by sending an `id`. For an event with no node behind it, `id` is whatever the body carries. |
| `tag` | The full tag. |
| `id` | The node ID. |

There is **no `salt` dispatcher and no pillar** in a reaction. Reactions
render on the hub, and the hub's template environment is deliberately
bare: a reaction that could call arbitrary functions while rendering would
be a way to run code on the hub from an event that any node could send.
The undefined-name rule applies, too: a reference to a key the event does
not have is an error, and the reaction does not fire.

The shape of `data` depends on who sent the event. The beacon examples of
chapter 19 show the shapes: `diskusage` gives `mount` and `percent_used`,
`service` gives `service` and `running`, `filechanges` gives `path`,
`hash`, `size`, `mode`. For an event a node sent with `event send`, it is
whatever it sent. Look at a real event with `halostat-hub event listen`
before you write the reaction that reads it.

### The four reaction types

The function name starts with the type:

| Type | Does | Example |
|---|---|---|
| `local` | Runs an **execution function on nodes**, as `halostat-hub run` would | `local.state.apply`, `local.cmd.run`, `local.service.restart` |
| `runner` | Runs a **hub runner** | `runner.event.send`, `runner.state.orchestrate` |
| `wheel` | Runs a hub management function (the key lifecycle, for instance) | see [the command reference](../command-reference.md#reactors) |
| `caller` | Runs on the node that fired the event, from a node's own reactor | see [the command reference](../command-reference.md#reactors) |

For `local`, `tgt` selects the nodes (any target expression; add
`tgt_type: compound` and the like), `arg` is the positional arguments and
`kwarg` the named ones:

```yaml
check_{{ id }}:
  local.state.apply:
    - tgt: {{ data['id'] }}
    - kwarg:
        test: True
```

For `runner`, `args` (or `kwarg`) are the runner's parameters.

The reactor refuses two mistakes and names the fix. A `caller` reaction
runs on the node that fired the event, and a `runner` or `wheel` reaction
runs on the hub. So `tgt` and `tgt_type` are refused on these three types.
A mapping or a list in a positional `arg` is also refused. Put structured
values in `kwarg`.

A `local` or `caller` reaction can add `run_parallel: true`. The job it
sends may then run beside other jobs on the node, as `halostat-hub run
--parallel` does ([chapter 12](12-hub-and-nodes.md)); without it, the job
waits its turn. The value must be `true` or `false`. Anything else is
refused, and so is `run_parallel` on a `runner` or `wheel` reaction, which
sends no job. `run_parallel: true` on a state run, such as
`local.state.apply`, is refused too: a state run always runs alone on a node.
A refused reaction is reported like any other reaction that does not parse
(see [When a reaction fails](#when-a-reaction-fails)).

## Authorization: a reaction is somebody

In the predecessor, the reactor ran with the control plane's full
privilege, so a node able to fire the right event could cause arbitrary
fleet-wide execution. Here **every reaction runs as a principal and is
authorized by the policy exactly as a person would be.** The full form's
`principal` names it; the short form uses `reactor:default`.

Give the principal a role in `policy.yaml`:

<!-- example: handbook/automation/hub-reactor-policy.yaml -->
```yaml
# The policy a reactor needs. A reaction is authorized as its principal,
# exactly like a person, so nothing runs until a role says it may.
#
# This role may put an event on the bus and do nothing else. It holds no
# execution function, because a reaction is driven by events a node writes:
# a role with `cmd.run` on '*' runs, on every node, whatever command a
# reaction file can be made to build from one.
roles:
  watch:
    - runners: ['event.send']

bindings:
  - principal: 'reactor:watch'
    roles: ['watch']
```

The role `watch` may call the `event.send` runner, and nothing else.
Anything outside is refused and logged. Test the policy the same way you
test a person's:

```
$ halostat-hub policy test reactor:watch '*' event.send --runner
allowed by role "watch" rule 0
it reaches no node: no rule granting it names a target
$ halostat-hub policy test reactor:watch web1.lab cmd.run 'echo hi'
denied: no rule in [watch] permits cmd.run against "web1.lab"
```

A reactor's role is the last check between an event a node wrote and
what runs. Give it the least that the reaction needs, and limit it with
argument rules where you can. The self-repairing file in
[chapter 24](24-scenarios.md#1-a-file-that-repairs-itself) holds
`state.apply` to one named SLS with `allow_sls`. Do not give a reactor
`cmd.run`, or any function that runs a command, on `'*'`. The policy cannot limit `cmd.run`'s arguments,
so that role runs on every node whatever command a reaction file can be
made to build. A wildcard never grants `cmd.run` in any case
([chapter 26](26-authorization.md)); it has to be named.

## Test a reactor before you trust it

`reactor.test` renders a reaction for a made-up event and prints what it
*would* dispatch, **with the authorization decision**, without dispatching
anything:

```sh
halostat-hub runner reactor.test \
  tag=halostat/beacon/db1.lab/filechanges/tmp/halostat-watched.txt \
  'data={"id":"db1.lab","path":"/tmp/halostat-watched.txt"}'
```

```
tag: halostat/beacon/db1.lab/filechanges/tmp/halostat-watched.txt
matched:
    - halostat/beacon/*/filechanges/**
reactions:
    -
        id: announce_db1.lab
        sls: /etc/halostat/reactor/config-changed.sls
        reactor: halostat/beacon/*/filechanges/**
        principal: reactor:watch
        kind: runner
        fun: event.send
        kwarg:
            data:
                node: db1.lab
                path: /tmp/halostat-watched.txt
            tag: halostat/audit/config_changed
        authorized: allowed by role "watch" rule 0
```

"It renders" and "it is permitted" are different questions, and the second
is the one that fails at three in the morning, which is why the
authorization is printed on the same page. `halostat-hub runner reactor.list`
prints the configured entries.

## Watching one fire

The sequence, run end to end on one machine (a node `db1.lab` whose
`filechanges` beacon watches a file; the reactor and policy above):

1. The beacon fires
   `halostat/beacon/db1.lab/filechanges/tmp/halostat-watched.txt`.
2. The reactor matches it, renders the reaction, and dispatches one
   `event.send` runner job as `reactor:watch`, which puts
   `halostat/audit/config_changed` on the bus with the principal recorded:

   ```json
   {"_tag":"halostat/audit/config_changed","_correlation":"20261214T160050635496",
    "data":{"_principal":"reactor:watch","node":"db1.lab","path":"/tmp/halostat-watched.txt"}}
   ```

The dispatch is an ordinary job in the job cache
([chapter 15](15-jobs.md)), submitted by `reactor:watch`:

```
20261214T160050635496  event.send               hub            complete
```

so what a reactor did is as auditable as what a person did.

The same run also sent the reactor an event a hostile node might send: a
body claiming `id: web1.lab`, with a `path` holding a newline and a
`local.cmd.run` reaction against `'*'`. The announcement named `db1.lab`,
the node whose certificate sent it, and carried the path as one string.
No job went to any node.

## When a reaction fails

A reaction that cannot render or dispatch never fails silently. It puts a
`halostat/reactor/error` event on the bus, with the file, the position and the
reason. This was one:

```json
{"_tag":"halostat/reactor/error","_node":"db1.lab","data":{"error":
 "…/config-changed.sls:11:30: data[path] is undefined (mapping has no key data);
  use `| default(...)`, `is defined`, or `.get(name, fallback)` to make it optional",
  "file":"…"}}
```

(The reaction had read `data['data']['path']`, but `data` already *is* the
body.) Make your own alert from the stream:

```sh
halostat-hub event listen --tag 'halostat/reactor/**'
```

## Controls: debounce, dedupe, rate limit

A busy event source will fire a reaction a great many times. The full form
has three controls, per pattern:

| Setting | Effect |
|---|---|
| `debounce: 5s` | A burst becomes **one** reaction, run when the burst has gone quiet (the latest event of the burst is the one used). |
| `dedupe_window: 30s` | The **first** event with a given key fires; further events with the same key inside the window are dropped. The key is the event's **tag** unless `dedupe_key` names a field of the event (`dedupe_key: path`), in which case it is the tag plus that field's value. |
| `rate_limit: 600/m` | A token bucket for the pattern, so one noisy source cannot starve the others. Over the limit, the event is dropped and a `halostat/reactor/throttled` event says so. |

Choose between the first two deliberately. **`debounce` loses nothing**: the
reaction runs once, after the burst, with the last event. **`dedupe_window`
drops events**: if the dropped one was the only signal of a real change (an
edit made ten seconds after the last), nothing will arrive later to cover
for it. Use `dedupe_window` to suppress repeats of a *condition* a beacon
reports every interval; use `debounce` for a burst around a *change*.

And across all reactions:

| Setting | Default | Meaning |
|---|---|---|
| `reactor_workers` | 2 × CPUs | How many reactions render and dispatch at once. Events with the same correlation (or node) are processed in order; unrelated events run in parallel. |
| `reactor_queue_depth` | 10000 | How many may wait. On overflow the oldest are dropped, a `halostat/reactor/overflow` event reports how many, and a counter increments. |
| `reactor_timeout` | 60s | How long one reaction may take to render and dispatch. (The job it starts has its own limit.) |
| `max_causality_depth` | 5 | How long a chain of cause and effect may grow before the hub breaks it with a `halostat/reactor/loop` event. **See the next paragraph: it does not catch a reaction that re-triggers itself through `event.send`.** |

**The loop breaker, and what it does not catch.** `max_causality_depth`
counts a chain of cause and effect by the `_correlation` an event carries, and
breaks a chain longer than the limit with a `halostat/reactor/loop` event. In
this build **it does not catch a reaction that re-triggers itself through
`event.send`**, because a runner call starts a new chain: the event it puts on
the bus is stamped with the runner job's own ID. This was tested, on purpose,
in the lab:

```yaml
# loop.sls: on halostat/audit/loop, send halostat/audit/loop
echo_again:
  runner.event.send:
    - args:
        tag: halostat/audit/loop
```

One event started it. In a few seconds there were more than two hundred events
on that tag, **each with a different `_correlation`**, no `halostat/reactor/loop`
event, and no end, until the hub was restarted without the entry. Adding
`dedupe_window: 30s` to the entry stopped it at **two** events: the first
fired, and every later one inside the window was dropped.

So do not rely on `max_causality_depth` alone (the ledger records the gap). The
brakes that work are:

- **Do not react to events your own reactions send.** Choose tags so that no
  reaction's output matches any reaction's pattern. A separate prefix for
  audit events (`halostat/audit/…`) that no reactor listens on is the habit.
- **`dedupe_window`** on any entry that could be re-triggered: the first
  fires, the rest are dropped.
- **`rate_limit`**, so a runaway is slow rather than fast (it throttles and
  emits `halostat/reactor/throttled`; it does not by itself end a loop).
- **`debounce`**, `onchangeonly` and `disable_during_state_run` on the beacon
  side, so the source is quiet.
- **Test with `reactor.test`**: if a reaction's rendered output (`tag:` of an
  `event.send`) matches a pattern in `reactor.list`, you have written a loop.

The reactor keeps its position in the event log, so a hub restart resumes
where it stopped and does not lose events that arrived while it was down.

## Patterns

**Self-healing, with a safety rail.** A `service` beacon on `nginx` fires
when it stops; a reaction restarts it. Give the principal only
`service.start` on that target, add `dedupe_window` so a flapping service
does not restart in a storm, and also have the reaction send an
`halostat/audit/…` event so a person sees that it happened.

**Onboarding.** `halostat/node/*/start` triggers `local.state.apply` for that
node. (Run it with `test: True` for a long time before you take the flag
off.) `startup_states` on the node does the same without the hub; the
reactor is useful when you want the *hub* to decide.

**Notification.** The hub has no outbound notification runner in this
build (`slack.post`, `smtp.send` and `http.query` are listed by `runner
list` as not built). Notification instead leaves from the return path: set
`event_return` on the hub to ship selected tags to a webhook, mail or
syslog **returner**, and your alerting sees `halostat/reactor/error`,
`halostat/key/**` or any `halostat/audit/…` event you put on the bus
([chapter 23](23-scheduler-and-returners.md)). A reaction that has
something to say sends an event, and the returner does the telling.

**Hand-off to a person's process.** An `halostat/node/*/deploy/finished`
event from a node can start an orchestration
(`runner.state.orchestrate`) that verifies and promotes
([chapter 21](21-orchestration.md)).

**Things to avoid.** Do not put policy in the pattern. Do not give the
principal `*` "to get it working": make the failing `reactor.test` tell you
what it needs. Do not react to your own audit events. Do not dispatch a
change at everything: `tgt: {{ data['id'] }}` reacts at the node that
spoke.

## Key ideas

- A **reactor** maps an event-tag glob to a **reaction SLS** in
  `hub.yaml`; a restart loads it.
- A reaction sees only `data`, `tag` and `id`; `data` is the event body
  plus `id` and the envelope keys.
- Four reaction types: `local`, `runner`, `wheel`, `caller`.
- `run_parallel: true` on a `local` or `caller` reaction lets its job run
  beside others on a node.
- **A reaction is authorized as its principal** (`reactor:default` unless
  you name one) by the same deny-by-default policy as a person.
- `halostat-hub runner reactor.test` shows what would be dispatched **and
  whether it is allowed**.
- Failures become `halostat/reactor/error` events; `debounce`,
  `dedupe_window`, `rate_limit`, a bounded queue and
  `max_causality_depth` (which, in this build, does not see a loop through `event.send`) bound the damage of a storm.

Next: [orchestration](21-orchestration.md), for steps that must happen in
order across many machines.
