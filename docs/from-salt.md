# Coming from Salt: a migration walkthrough

For an estate that looks like this today:

- one `salt-master`, serving `/srv/salt` and `/srv/pillar`; <!-- lexicon:allow -->
- a few dozen minions, enrolled and accepted; <!-- lexicon:allow -->
- a highstate on a schedule, from `schedule:` or from cron.

You will end up with the same shape: one hub, the same tree, the same
machines, the same nightly convergence. Nothing here asks you to rewrite
the tree first, and nothing here turns Salt off until the last step.

[migrating-from-salt.md](migrating-from-salt.md) is the reference for
*what differs*. This is the order to do it in.

If you have never used Salt, read [getting-started.md](getting-started.md)
instead; it builds a tree from nothing.

## The shape, side by side

| Salt | halostat |
|---|---|
| `salt-master` | `halostat-hub serve` | <!-- lexicon:allow -->
| `salt-minion` | `halostat-node connect` | <!-- lexicon:allow -->
| `/etc/salt/master` | `<config root>/hub.yaml` | <!-- lexicon:allow -->
| `/etc/salt/minion` | `<config root>/node.yaml` | <!-- lexicon:allow -->
| `salt-key -A` | `halostat-hub keys accept --all` — and there is no `auto_accept` |
| `salt '*' state.apply` | `halostat-hub run '*' state.apply` |
| `salt-call --local state.apply` | `halostat-node state apply --local` |
| `publisher_acl`, `external_auth`, `peer`, `peer_run`, `client_acl` | one `policy.yaml` |
| a minion's `schedule:` | a node's `schedule:`, same keys | <!-- lexicon:allow -->

Two ports become one. The tree does not move.

## Step 0: audit the tree

Do this before installing anything. It reads the tree and reports what
will not work, and it executes nothing:

```sh
halostat-hub migrate /srv/salt
```

The pillar tree is found automatically when it sits beside the states as
`pillar/`; pass `--pillar-root /srv/pillar` when it does not. The report
says which it read.

For a small tree — one `cmd.run`, one `user.present` with `groups:`, and
a GPG pillar targeted on a grain — the report looks like this (captured
from a real run; the long lines are wrapped here):

```
Migration report for /srv/salt
  by halostat-hub 0.0.0-dev+bb5a08dd8fe0
  3 state files, 2 pillar files
  pillar read from /srv/salt/pillar

Renderer inventory
  jinja|yaml               4 file(s)
  yaml|gpg                 1 file(s)

Module usage
  cmd.run                          1 reference(s)
  user.present                     1 reference(s)

Findings

  REVIEW (2)
    [semantics] state/users.sls:3
      `groups:` here means the groups this account must be in, and leaves
      any other membership alone; Salt's `remove_groups` defaults to true,
      so there it was the complete set and anything unlisted was removed
      -> If this state relied on memberships being pruned, add
         `remove_groups: true`. If it did not, nothing needs to change.
         docs/from-salt.md item 5.
    [pillar_grain] top.sls:2
      pillar targets on the grain "nodename", which a node controls and
      which is not trusted by default
      -> Add it to pillar_trusted_grains as a recorded decision, or move
         the attribute to a hub-authoritative node attribute. SPEC
         section 12.4.

Effort estimate
  pillar_grain     1
  semantics        1
  TOTAL            2
  BLOCKING         0

1 cmd state(s) name a program with arguments in it. They were not
reported, because cmd.run runs through a shell by default: as it stands
they work, and the day a node sets cmd_default_shell: false they stop.
Converting them to `name` plus `args` is how the tree stops depending on
the default, and is what lets an estate take the hardened setting.
SPEC section 15.2.

No blocking items. This tree can be applied once the review items are understood.
```

`--no-cmd-default-shell` audits as though the nodes had taken the
hardened setting, and then lists each of those shell lines as a review
finding with its file and line.

**BLOCKING** means it will not run. **REVIEW** means it will run and may
not do what the tree meant. **NOTE** means nothing breaks.

Fix the blocking items now and the review items before you trust the
first real apply. Two of the above are the ones almost every Salt tree
produces, and both are worth understanding rather than silencing (the
third, `groups:`, is item 5 of the list at the end):

- **`cmd.run` with arguments.** These run as they stand, because
  `cmd.run` goes through a shell by default as Salt's does — the audit
  counts them in the paragraph after the estimate rather than reporting
  each one. They matter the day you take the hardened setting: under
  `cmd_default_shell: false`,
  `bastille start plex` is one program name with spaces in it. Splitting
  each into `name` and `args` is better anyway, and is what lets an
  estate turn the shell off; `shell: true` opts a single state back in.
- **Pillar targeting on an untrusted grain.** A node controls its own
  grains, so a node that can name any grain in a pillar top file can ask
  for another node's secrets. Grains used for pillar targeting have to be
  named in `pillar_trusted_grains`. Salt does not enforce this and your
  tree probably relies on it; adding the grain to the list is a one-line
  decision, and it is now a recorded one.

## Step 1: the hub, beside what you already run

The hub does not use Salt's ports and does not read Salt's
configuration. It can run on the same machine.

One difference to settle before anything else: **the Salt daemon you are
replacing runs as root and the hub does not.** <!-- lexicon:allow -->
The hub runs as an unprivileged account, because it serves files and
compiles pillar and needs no more than that. Every directory Salt could
read by being root, the hub reads by being given access — and the
commonest migration failure is a directory it cannot use.

```sh
pw useradd halostat -c "halostat service account" -d /nonexistent -s /usr/sbin/nologin
make build
sudo make install
```

`make install` puts the binaries, the service files, and those
directories in place for the platform it runs on, owned by that account.
Create the account first: it says so if you have not, rather than
leaving root-owned directories behind quietly.

Resist running `halostat-hub` by hand as root before that. It creates
whatever is missing as root, and the service then cannot use it — with symptoms that name
neither the directory nor the account. `daemon: open: Permission denied`
and a service that will not start is one; a hub that starts and then
matches no node against any target is another. The
[operations guide](operations.md#accounts-and-permissions) has the full
table and a `find` that reports anything owned by the wrong account.

`<config root>/hub.yaml`:

```yaml
listen: 0.0.0.0:4510

# The tree Salt already serves. Nothing is copied.
file_roots:
  base:
    - /srv/salt
pillar_roots:
  base:
    - /srv/pillar

# The grains your pillar top targets on, from the Step 0 report.
pillar_trusted_grains:
  - id
  - os
  - os_family
  - osrelease
  - kernel
  - cpuarch
  - virtual
  - fips_mode
  - nodename

policy: /usr/local/etc/halostat/policy.yaml
```

Start it as the service, so that it runs as that account. It creates
its own enrollment CA on first run, and a CA created by a hub started
by hand as root is the root-owned directory the paragraph above warns
about:

```sh
# FreeBSD
sudo sysrc halostat_hub_enable=YES && sudo service halostat_hub start
# Linux
sudo systemctl enable --now halostat-hub
```

Take the CA fingerprint — a node checks it before trusting anything:

```sh
halostat-hub keys fingerprint
```

Then give yourself an operator certificate. This is your identity; it is
not a shared secret, and each operator gets their own:

```sh
sudo halostat-hub keys operator create alice
```

## Step 2: authorization, before the first node

An empty policy grants nothing, to anybody, including root at the
console. That is deliberate and it will stop you if you skip this.

Start from [`contrib/examples/policy.yaml`](../contrib/examples/policy.yaml).
The smallest thing that works:

```yaml
roles:
  administrator:
    - target: '*'
      functions: ['*']
    - target: '*'
      runners: ['*']
bindings:
  - principal: 'cert:CN=alice'
    roles: ['administrator']
```

Check it before you rely on it:

```sh
halostat-hub policy show
halostat-hub policy test 'cert:CN=alice' 'web1.example' state.apply
```

One thing to know now rather than at 3am: `functions: ['*']` does **not**
include `cmd.run`, `cmd.shell`, `cmd.script`, `module.run`, `file.write`,
or `file.replace`. Those run arbitrary code and have to be named. If your
tree applies states, you do not need them; if an operator runs ad-hoc
commands, give that role a rule naming exactly the ones it needs. Reading
a node's pillar is the same: `pillar.items`, `pillar.get`, `config.get`
and the `pillar.show_pillar` runner are never granted by `'*'`, so an
administrator who reads pillar needs them named too.

If you have a `publisher_acl` or an `external_auth` block,
`halostat-hub migrate --salt-config /usr/local/etc/salt/master` <!-- lexicon:allow -->
(`/etc/salt/master` on Linux) reports each ACL key it finds, at review <!-- lexicon:allow -->
severity. None of them is translated: the configuration shim keeps them
all under `legacy_acl`, which is never consulted, for you to read and
rewrite as `policy` by hand.

### If your pillar is encrypted

A `#!yaml|gpg` pillar file works unchanged, and Salt's `gpg_keydir` is
read as `gpg_home` through the compatibility shim. Decryption happens on
the hub, where pillar is compiled, so the setting belongs in `hub.yaml`
and the private key stays on the hub.

The part that catches people is the account. Salt decrypted as root and
read its keyring at `/usr/local/etc/salt/gpgkeys` by owning it; the hub
runs as `halostat` and does not. Give it a keyring of its own rather than
opening Salt's:

```sh
sudo install -d -o halostat -g halostat -m 0700 /usr/local/etc/halostat/gpgkeys
sudo cp /usr/local/etc/salt/gpgkeys/* /usr/local/etc/halostat/gpgkeys/
sudo chown halostat:halostat /usr/local/etc/halostat/gpgkeys/*
```

```yaml
# hub.yaml
gpg_home: /usr/local/etc/halostat/gpgkeys
```

That private key now decrypts your whole pillar and is readable by the
service account, which is worth being deliberate about — it is the same
exposure Salt had as root, moved to a smaller account.

Check it before you point a node at it:

```sh
halostat-hub runner pillar.show_pillar node=web1.example --as <operator>
```

Every value that will not decrypt is reported by the pillar key it sits
at, never by its contents. A hub that cannot decrypt fails the whole
compilation rather than serving a pillar with the secrets missing — and
a node whose hub cannot compile pillar refuses to render states that
read it, rather than rendering them against nothing.

### If your pillar comes from AWS Secrets Manager

A tree carrying `_pillar/aws_secrets_manager.py` does not need it. The
`aws_secrets_manager` extension lands everything under the same
`aws_secrets` key, parses a JSON secret the same way, and nests a dotted
name the same way, so every `pillar.get('aws_secrets:...')` in the tree
resolves unchanged.

It is an extension rather than something built into the hub, so there is
a build-and-sign step the Python file did not have.
[extensions.md](extensions.md) is the walkthrough; the short version is
`go build`, `extbundle`, publish under `_ext/` in the tree, trust the
key, then:

```sh
halostat-hub extensions sync
```

Delete the Python file and configure the source:

```yaml
# hub.yaml
ext_pillar:
  - aws_secrets_manager:
      region: us-east-1
      secrets:
        - name: database.creds
          secret_id: arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf
```

Two things to know before the first compile.

**Only the hub needs the IAM permission.** Pillar compiles on the hub,
so `secretsmanager:GetSecretValue` belongs on the hub's role and on
nothing else. If your nodes hold that permission today because something
on them reads a secret directly, that is now a permission to take away
rather than one to keep.

**A failed fetch fails the whole compilation.** Salt's module logged the
failure and returned the secrets it did get, so a state applied with an
empty password and nothing said so. Here the node gets no pillar and
says why. Check it before you point a node at it, the same way you would
a GPG tree:

```sh
halostat-hub runner pillar.show_pillar node=web1.example --as <operator>
```

If your tree names secrets per machine rather than listing them all on
the hub, `pillar_list` in the block reads that list out of the pillar —
which is what the Python module's own `aws_secrets_ext_pillar` key did.
There is also `node_grain`, which reads it from a grain; it is what some
trees use, and it means a node's own grains decide what the hub fetches.
Prefer the pillar form if you have the choice. **`node_grain` needs
`node_grain_allow`**: the secret IDs or ARN patterns a node may name. The
Python module had no such list and fetched whatever a node asked for; here
a block with `node_grain` and no list fails every pillar it is compiled
for, saying so. A pattern's `*` does not match `/`, so `vmop/*` admits
`vmop/db` but not `vmop/prod/db`.

**A node's `region` grain no longer picks the region on its own.** The
Python module read the grain and used it. Here a region a node supplies
— the grain, or one in a `node_grain` entry — is used only when it is
the block's `region` or is listed in `node_region_allow`; a fleet that
spans regions and names its secrets without ARNs needs that list, and a
node outside it fails its pillar with a message naming the setting.

## Step 3: one node, alongside the agent already on it

Pick one machine. Leave `salt-minion` running; the two do not <!-- lexicon:allow -->
interfere.

```sh
sudo install -m 0755 bin/halostat-node /usr/local/bin/
```

`<config root>/node.yaml`:

```yaml
node_id: web1.example.com
hub: hub.example.com
hub_fingerprint: '6d:1f:8d:...'   # from Step 1
```

The fingerprint is all a new node needs: it fetches the hub's CA and
trusts it only if it matches, so there is no certificate to distribute.
It is also required — enrolling without one is refused, because the
fingerprint is the whole of the trust decision at first contact.

Enrol. The node asks; the hub holds the request until you accept it:

```sh
sudo halostat-node enroll
```

On the hub, compare the fingerprint out of band and accept:

```sh
halostat-hub keys list --state pending
halostat-hub keys fingerprint web1.example.com
halostat-hub keys accept web1.example.com
```

There is no `auto_accept`. This is the one manual step, and it is the
step that decides what is in your estate.

Then connect:

```sh
sudo halostat-node connect
```

On the hub:

```sh
halostat-hub run 'web1.example.com' test.ping
halostat-hub run 'web1.example.com' grains.items
```

### If your tree reads instance metadata

A tree carrying `_grains/metadata.py` does not need it either. Set
`cloud_grains: true` in `node.yaml` and the node collects the same
`meta-data` and `dynamic` trees, so `grains.get('meta-data:local-ipv4')`
and `meta-data:services:partition` keep working — plus the flat grains
`region`, `instance_id`, `account_id` and the rest, which are the names
SPEC 14.1 fixes for any provider and are what a new state should read.
EC2's metadata service is the only one this build collects from.

`grains.items` above is how you check it arrived. Two differences from
the Python module:

- **IMDSv2 only**, with no fallback. An instance whose metadata service
  still requires v1 answers nothing and the node warns once.
- **The instance's own credentials are never collected.** Salt's module
  walks into the IAM credentials path and publishes the access key,
  secret key and session token as grains, where they reach the hub and
  `grains.items`. If anything in your tree reads them from a grain, it
  has to get them another way.

It is opt-in because collecting it costs a round trip at every
collection, which on a machine that is not in a cloud is a timeout
rather than a fast failure.

## Step 4: compare a highstate before applying one

This is the step worth not skipping. Render on both systems and compare
what each says it would do:

```sh
# What Salt says
salt 'web1.example.com' state.apply test=True > /tmp/salt.txt   # lexicon:allow

# What halostat says
halostat-hub run 'web1.example.com' state.apply --test --out json > /tmp/halostat.json
```

They will not be byte-identical — the output formats differ — but the set
of states, their ordering, and which ones report changes should match.
Where they do not, the Step 0 report usually says why.

`halostat-hub lint` renders and parses a file without executing it, which
is the fastest way to check one SLS while you are working through a
difference:

```sh
halostat-hub lint /srv/salt/state/plex.sls
halostat-hub lint --rendered /srv/salt/state/plex.sls   # and print what it rendered to
```

A YAML error shows the rendered lines around it, each with the template
line it came from. Where Salt shows rendered SLS at `-l debug`, halostat
logs them at `--log-level debug` without the module loading around them;
`docs/operations.md` has the detail.

## Step 5: apply for real, on that one machine

```sh
halostat-hub run 'web1.example.com' state.apply
```

Then run it again. The second run should report no changes. A state that
reports changes on every run is not converging, and finding that on one
machine is much cheaper than finding it on forty.

```sh
halostat-hub jobs list
halostat-hub jobs show <jid>
```

## Step 6: move the schedule

Only after Step 5 has converged twice. Turn off the Salt schedule for
this machine, and put it in `node.yaml`:

```yaml
schedule:
  nightly_highstate:
    function: state.apply
    cron: '17 3 * * *'
    splay: 900
    maxrunning: 1
```

The keys are Salt's — `cron`, `when`, `seconds`/`minutes`/`hours`/`days`,
`range`, `after`, `until`, `splay`, `maxrunning` — plus two of halostat's
own that SPEC 20.1 adds: `every`, a duration, and `catchup`.

Two settings worth having:

- `splay: 900` spreads the fleet over fifteen minutes. Without it every
  machine converges on the same second and hits the file server together.
- `maxrunning: 1` stops a slow run overlapping the next one, which is how
  a machine ends up in neither state.

Set `timezone:` explicitly if the fleet spans zones, or `17 3 * * *` means
a different moment on every machine.

If you would rather keep the schedule in the machine's own scheduler,
that is a legitimate choice: `contrib/systemd/halostat-highstate.timer` on
Linux, and `contrib/rc.d/halostat_highstate` run from cron on FreeBSD.
Both apply from local roots (`state apply --local`), which is the
arrangement for a node with no hub, so for a node whose tree is on the
hub change the command to drop `--local` first. The built-in one is worth using when
you want the schedule to travel with the configuration, to change
without a restart, or to catch up after an outage.

## Step 7: widen

Repeat Steps 3 and 6 for the rest, in batches. `--batch` is a property of
the job here rather than of your terminal, so closing the terminal does
not abandon it half-done:

```sh
halostat-hub run '*' state.apply --batch 10%
halostat-hub jobs resume <jid>      # if it was interrupted
```

Watch it happen:

```sh
halostat-hub event listen
halostat-hub metrics | grep halostat_jobs
```

## Step 8: turn Salt off

Once every machine has converged twice under halostat and a scheduled run
has fired at least once:

```sh
# FreeBSD
sudo service salt_minion stop && sudo sysrc salt_minion_enable=NO   # lexicon:allow
# Linux
sudo systemctl disable --now salt-minion   # lexicon:allow
```

Keep the master installed and stopped for a while. It costs nothing and <!-- lexicon:allow -->
it is the rollback.

## Rolling back

At every step before Step 8, Salt is still installed and still works.
Rolling back is stopping `halostat-node` and starting `salt-minion`. <!-- lexicon:allow -->
Nothing in halostat modifies Salt's configuration, its keys, or its cache,
and the tree is read-only to both.

The one thing that is not reversible is a state that has already been
applied — but that is true of Salt too, and it is why Step 4 and Step 5
happen on one machine.

## What will be different

Seven things bite in practice. Five of them — 1, 2, 4, 5 and 7 — are in
the Step 0 report; the other two are not, because item 3 is about the
policy and item 6 is about the estate, and the audit reads only the tree.
[migrating-from-salt.md](migrating-from-salt.md) covers them in
full:

1. **`cmd.run` uses a shell, as Salt's does.** Pipes, redirections and
   `&&` work as they stand. `cmd_default_shell: false` is the hardened
   setting, and under it each of those needs `shell: true` or splitting
   into `name` and `args`.
2. **Pillar targeting is restricted to trusted grains.** A node controls
   its own grains, so this is the one place Salt trusts something it
   should not.
3. **`functions: ['*']` does not include the arbitrary-code functions.**
   Name them or do not get them.
4. **YAML 1.1 booleans are on, and warn.** `yes`, `no`, `on`, `off`
   resolve to booleans, as PyYAML and therefore Salt do — so a tree that
   says `enabled: no` and means `false` keeps working. Every one of them
   produces a warning naming the file and line, which is the list to grep
   your tree with; `yaml_bool_11: false` switches to YAML 1.2 semantics,
   where `no` is the string, and it is what you set *after* the audit
   rather than before it.

   This paragraph used to say the opposite — that the words were strings
   unless you set `yaml_bool_11: true` — which made the advice a no-op and
   the stated behaviour inverted.
5. **`user.present` leaves groups it was not asked about alone.**
   Salt's `remove_groups` defaults to **true**, so Salt's `groups:` is the
   account's complete supplementary set and anything not listed is taken
   away. Here it defaults to **false**: `groups:` means "the groups this
   account must be in", and a membership added by hand survives a run that
   never named it. Set `remove_groups: true` for Salt's behaviour, on the
   states that want it.

   **The Step 0 audit flags it**, as a `semantics` finding at review
   severity, naming the file and the line of the `groups:` key. It used to
   say nothing, because it read the tree for things that will not work
   rather than for things that will work differently — and this is the
   second kind, which is the kind an operator never finds out about: a
   tree relying on Salt's pruning gets a run that prunes nothing and
   reports success.

   A declaration that already states `remove_groups`, either way, is not
   reported: that is a decision, and an audit that reports decisions back
   is describing work that does not exist.

6. **The hub runs unprivileged.** Salt's daemon ran as root and read
   whatever it liked. <!-- lexicon:allow --> Every directory the hub
   touches — its PKI, its state, its cache, its GPG keyring — has to be
   readable by the account it runs as, and the symptoms of one that is
   not name neither the directory nor the account. The Step 0 audit
   cannot see this one, for the same reason as item 3: it is about the
   estate rather than the tree, and the audit reads only the tree.
7. **Blackout set in a grain does not carry over; blackout set in pillar
   does.** Salt reads `minion_blackout` and `minion_blackout_whitelist` <!-- lexicon:allow -->
   from pillar and grains, and never from its configuration file. A
   halostat node reads `quiesce` from its configuration and from its
   pillar, and in pillar it reads Salt's two keys as well, so a pillar
   tree that blacks a machine out keeps doing so after migration. It does
   not read grains, so a node blacked out through a grain goes back into
   automation. Set `quiesce: true` in that node's configuration instead.

   Two smaller differences in pillar. A pillar can set quiesce and never
   lift one the node's configuration sets. And Salt always lets
   `saltutil.refresh_pillar` through so that a pillar can lift its own
   blackout; halostat needs no such exception, because the node reads its
   pillar again before refusing a job for a pillar's quiesce.

   The reverse also happens. A Salt configuration file that sets the key
   at the top level did nothing in Salt, but the shim converts it to
   `quiesce`, so that node starts refusing jobs.

   **The Step 0 audit flags all three**: a `grains:` entry in a
   configuration file given with `--salt-config`, each state file line
   that names the key, and the converted top-level key, at review
   severity; and each pillar line that names it, as a note, since the
   node honours it. It does not read a grains file such as
   `/etc/salt/grains`.

And two that are better rather than different:

- A converged run exits 2, not 0, so a timer can tell "nothing to do"
  from "did something".
- Template randomness is deterministic per node, so `--test` means
  something and a highstate does not report changes it is about to make
  differently next time.

## Where to go next

- [configuration.md](configuration.md) — every setting, grouped, with
  which of the three programs reads it.
- [operations.md](operations.md) — running it: keys, backups, metrics,
  relays, FIPS.
- [migrating-from-salt.md](migrating-from-salt.md) — the differences in
  full, and what is not there yet.
- [DIVERGENCE.md](DIVERGENCE.md) — what has been verified and what has
  not, which is worth reading before trusting any of it.
