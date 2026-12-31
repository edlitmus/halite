# Upgrading from halite

halostat is halite under its new name (DIVERGENCE 5.1008). The first
halostat release does not read any of the old names: not the paths, the
service names, the `HALITE_*` variables, the event tags, the metrics, or
`halite://`. This page moves a host from one to the other. Use it once per
host, from halite 0.9.0.

**Warning: move the directories before the new binaries start, and before
`make install`.** A `halostat-hub` that finds no `pki/hub` makes a **new
CA**, and every node then refuses it. `make install` creates the new
directories, and `mv` into a directory that exists puts the old one
*inside* it. Both were seen in the rehearsal.

What does not change, so nothing has to be enrolled or signed again:
certificates (`halite://node/<id>`), the transport identifier `halite/1`,
job, tree and extension signatures, stored jobs and evidence, and the
`_halite/` directory of a signed tree.

The order is: the tree and the extensions, then the hub and the API, then
one node, then the rest. An old node keeps working against a new hub while
the tree still says `halite://`; a new node cannot read `halite://`. So a
tree that uses it needs `salt://` in the meantime, which both read.

## 1. The tree, before any host

```sh
grep -rnE 'halite://|haliteversion|halite/|halite_|/halite|halite-(node|hub|api)|HALITE' <your tree>
```

- `halite://` becomes `salt://` now. Change it to `halostat://` once every
  node is upgraded, or leave it.
- States that install or run halite itself (paths, `halite_node`,
  `halite-node.service`) must not run during the move: an old node would
  put the old files back. Take them out of the top file first.
- Reactors, returners and dashboards that match `halite/...` tags,
  `halite_*` metrics or `X-Halite-*` headers match nothing afterwards, and
  nothing reports it. Change them with the hub.
- Sign the tree again if you sign it.

**Extensions.** Build, sign and pin the `halostat-ext-*` versions. Do not
run a `halite-ext-*` build under halostat: the host sends its limits as
`HALOSTAT_EXT_*`, and an extension built before the rename reads only
`HALITE_EXT_*`, so it applies no resource limit and does not know that the
network was denied. Rename the `HALITE_EXT_SIGNER_*` settings too.

## 2. Move a host

Take a backup of `pki/` and the state directories first. Stop every halite
service on the host. Then, on Linux:

```sh
set -e
for d in /etc/halite /var/lib/halite /var/cache/halite /var/log/halite \
         /var/lib/halite-node /var/cache/halite-node /srv/halite; do
    new=$(echo "$d" | sed 's/halite/halostat/')
    [ -e "$d" ] || continue
    [ ! -e "$new" ] || { echo "$new exists; stop and look"; exit 1; }
    mv "$d" "$new"
done
if id halite >/dev/null 2>&1; then
    usermod -l halostat halite
    groupmod -n halostat halite
fi
grep -rn halite /etc/halostat --include='*.yaml'     # read this before the next line
sed -i 's#/halite#/halostat#g' /etc/halostat/*.yaml
```

On FreeBSD the directories are `/usr/local/etc/halite`, `/var/db/halite`,
`/var/db/halite-node`, `/var/cache/halite`, `/var/cache/halite-node` and
`/var/log/halite`. The account is renamed with
`pw usermod halite -l halostat` and `pw groupmod halite -l halostat`, and
`sed` takes `-i ''`. Each `halite_*` line of `sysrc -a` has to be set again
under its `halostat_*` name, and removed:

```sh
sysrc -a | grep '^halite_'
```

`pw groupmod` takes the new name with `-l`, as `pw usermod` does. With `-n`
it names the group to change, so `pw groupmod halite -n halostat` looks for
a group called `halostat` and fails with "unknown group".

**Files that are not YAML.** The `sed` above reads only the `*.yaml` files.
A `gpg-agent.conf` under the gpg home, a token file named after halite, or
anything else that holds a path keeps the old one: on the hub the agent's
`log-file` still named `/var/log/halite/gpg-agent.log`, a directory that
no longer existed. `grep -rn halite` the whole configuration directory, not
only its YAML.

**Managed crontabs.** Do this before the first highstate, for each account
that has one. A job with an `identifier` is found by its marker, and with
the old marker it is added a second time:

```sh
crontab -u <account> -l | sed \
    -e 's/managed by halite, do not edit/managed by halostat, do not edit/' \
    -e 's/^#HALITE_CRON_IDENTIFIER:/#HALOSTAT_CRON_IDENTIFIER:/' \
    -e 's#halite-node#halostat-node#g' | crontab -u <account> -
```

A queued `at.present` job cannot be edited: remove it with `atrm`, and the
next run queues it again.

**Drop-in files, on Linux.** Rename `/etc/sysctl.d/99-halite.conf` to
`99-halostat.conf` and `/etc/modules-load.d/halite_managed.conf` to
`halostat_managed.conf`. Left behind, they go on applying settings that no
state manages.

Now install the new binaries and service files (`make install`, or the
archive), remove the old ones, and start the services.

## 3. The pf anchor

halostat loads its rules into `anchor "halostat"`, and refuses to load them
while `pf.conf` does not name it. Keep both anchors until the new one holds
the rules, or the host runs without them. Do one host at a time, with a
console open.

1. Beside `anchor "halite"` in `/etc/pf.conf`, add `anchor "halostat"`.
   Check with `pfctl -nf /etc/pf.conf`, then load with
   `pfctl -f /etc/pf.conf`.
2. Apply the firewall states, and compare:
   `pfctl -a halite -s rules` and `pfctl -a halostat -s rules`.
3. Remove `anchor "halite"` from `pf.conf`, load it again, and empty the
   old anchor: `pfctl -a halite -F rules`.

## 4. Check it

```sh
halostat-hub keys list                 # the same nodes, the same fingerprints
halostat-hub run '*' test.version
halostat-hub run '*' state.apply --test
halostat-node verify-evidence
grep 'created a new enrollment CA' <the hub's log>     # must print nothing
```

If the hub made a new CA, stop it. Its `pki/hub` is new and the real one is
still under the old name: put the real one back before anything enrolls.

**To go back,** stop the services and reverse the moves; the formats did not
change.

## Releases before the rename

They keep their names: `halite-<version>-<platform>.tar.gz`, attested by
`edlitmus/halite`. The signing keys are the same keys. `make release-sign`
now asks KMS for `alias/halostat-release` and
`alias/halostat-release-mldsa87`. Both were created on 2026-12-31 beside
the old aliases, on the same keys, with `alias/halostat-release-p256` for
the retired P-256 key. Each public half read through its new alias is
byte-for-byte the file in `contrib/keys`. The `halite` aliases are still
there. No signature has been made through the new names yet.

## What was run, and what was not

On 2026-12-30, on one Linux amd64 machine: a hub and a node built from the
last halite commit, enrolled and holding returns; then section 2's move,
the new hub with the old node, and the new node. The node kept its
certificate, applied a highstate from both hubs, opened the pillar it had
cached under the old build with the hub down, and its evidence log verified.
The crontab edit was run against a stand-in for `crontab`.

The same evening this guide moved the estate it was written for: a FreeBSD
15.2 hub with its API and node, two more FreeBSD nodes and the Ubuntu 24.04
one. Each host kept its directories and its account under the new names.
The hub kept its CA: its `pki/hub` files hashed the same before and after,
and its log never said it made a new one. `keys list` showed the same four
nodes, and every node answered `test.version` from the new hub while the
other three were still halite. Each then took `state.apply test=True` with
nothing failed, and `verify-evidence` passed on all four. On the one host
with pf the old anchor held no rules, so section 3 was a reload with both
anchors and then with one. That host's managed crontab marker was rewritten
with the real `crontab`. DIVERGENCE 5.1008.1.

**Not run:** section 3 with rules in the old anchor, a relay, a signed
tree, an extension across the rename, and `at`.
