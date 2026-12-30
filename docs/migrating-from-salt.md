# Migrating from Salt

halostat exists to run an estate's existing Salt tree. The compatibility is
deliberate and it is close, but it is not total, and the places it is not
are choices rather than omissions. This page is what to expect.

## Start with the audit

`halostat-hub migrate` reads a Salt tree and reports what would happen,
without applying anything or needing a node:

```sh
halostat-hub migrate /srv/salt --pillar-root /srv/pillar
```

```
Migration report for /srv/salt
  by halostat-hub 0.0.0-dev+bb5a08dd8fe0
  1 state files, 0 pillar files
  pillar read from /srv/pillar

Renderer inventory
  jinja|yaml               1 file(s)

Module usage
  file.managed                     1 reference(s)

Findings

  REVIEW (1)
    [yaml] bad.sls:4
      "0644" has a leading zero and is read as octal 420 under YAML 1.1; quote it to keep the string
      -> Quote the value; an unquoted 0644 is read as the decimal 420. SPEC section 10.1.3.

Effort estimate
  yaml             1
  TOTAL            1
  BLOCKING         0

No blocking items. This tree can be applied once the review items are understood.
```

Findings come at three levels, and the exit code follows whichever you
ask it to care about:

| Level | Meaning |
|---|---|
| BLOCKING | The tree will not compile until this is dealt with. |
| REVIEW | It will compile, and it may not mean what it meant before. |
| NOTE | Worth knowing; nothing breaks. |

```sh
halostat-hub migrate /srv/salt --fail-on blocking   # default
halostat-hub migrate /srv/salt --fail-on review     # stricter
halostat-hub migrate /srv/salt --out json           # for a pipeline
```

Run it before anything else. It answers "how big is this?" in seconds,
and the answer is usually smaller than expected.

## The six differences that will actually bite

### Undefined names are an error

Salt's default is strict too: `salt/utils/templates.py` builds its Jinja
environment with `StrictUndefined` unless `allow_undefined: True` is set,
in 3006.0, 3007.0 and 3008.0 alike (read from the source, not run). So a
tree that renders under Salt's default renders here. What differs is the
error: halostat's names the file, the line, and the identifier.

The tree to watch is one that set `allow_undefined: True`. There
`{{ pillar['missing'] }}` renders as an empty string, and the state
built from it silently does the wrong thing — a `file.managed` with no
contents, a `user.present` with no name.

Migrating such a tree: start with `undefined: permissive`, which is the
same behaviour and logs every resolution at warning level with its
position. Fix what the log names, then turn it off. The warnings are,
almost every time, real defects that were never visible.

### `cmd.run` can take an argument vector instead of a shell line

```yaml
# Salt, and halostat as it ships
run_it:
  cmd.run:
    - name: systemctl restart nginx && systemctl status nginx

# halostat under cmd_default_shell: false
run_it:
  cmd.run:
    - name: /usr/bin/systemctl
    - args: [restart, nginx]
```

A tree carried over from Salt needs no change here: `cmd.run` runs
through a shell by default, as Salt's does, and `shell: /bin/bash` names
a different interpreter the way Salt's does too.

**The hardened setting is `cmd_default_shell: false`, and it is worth
taking.** Salt's default of a shell for `cmd.run` is the root of most of
its injection findings: any pillar value that reaches a command line is
a shell injection waiting for the right input. With the setting off,
`name` is the program and `args` its arguments, and an argument vector
cannot be reinterpreted by anything — there is no shell to re-read it.

This build inverted the default until 2026-09-14, and the inversion is
what changed rather than the argument for it. What it cost was a
migration that could not start: every `cmd.run` in an existing tree is a
shell line, and reading them all as program names fails loudly at best
and, where a program of that name exists, quietly runs the wrong one.

So the order is the other way round now. Migrate with the default, then
convert, then take the setting. Audit with `--no-cmd-default-shell` to
see the work: the report counts the shell lines whether or not it lists
them, because a tree that reports no work and stops running the day
someone turns a setting off is not a tree with no work. A command that
fails with "no such file" and a path containing a space is this, and
halostat says so in the error.

The setting applies only to a state that has not been converted. One
that gives `args` is already an argument vector and stays one, so a tree
can be converted a state at a time, and each state stops going through a
shell the moment it is rewritten. Asking for both — `shell: true` beside
`args` — is refused rather than resolved in either direction.

### Unquoted file modes

`mode: 0644` is the integer 420 in YAML. Salt accepts it and writes the
wrong permissions. halostat refuses it and says to quote it. The audit
finds every one.

### `y`, `n`, `on`, `off`

halostat reads YAML 1.1's boolean spellings, as PyYAML does, so `on:` is a
boolean key and not the string "on". Every coercion is reported by
`lint`, so a tree can be audited for them.

The exception: PyYAML does *not* treat the single letters `y`, `Y`, `n`,
and `N` as booleans, whatever the YAML 1.1 specification says, so neither
does halostat. A bare `n` is the string. This is documented in
[DIVERGENCE.md](DIVERGENCE.md) section 1.1 because SPEC.md says otherwise
and SPEC.md is wrong.

### `environ.setenv` persists

Salt's `environ.setenv` sets a variable in the agent process and nothing
else. It does not survive a restart, and it does not reach anything the
agent runs, so a state that uses it changes nothing an operator can
observe afterwards.

halostat's `permanent` defaults to **true**, and the state manages the
place the platform actually keeps the variable: `/etc/environment` on a
unix, `HKCU\Environment` or the machine key on Windows. A tree carrying
`environ.setenv` will therefore write a file or a registry value that
Salt never wrote. Set `permanent: False` for Salt's behaviour.

`clear_all: True` is refused rather than ignored, with the reason: in
Salt it empties the whole environment, and here the variables it would
remove are the ones the agent is running on. Salt's other option, the one
asking for the agent's own copy to be written too, is not a parameter of
this state at all — this build always writes that copy — so a tree
carrying it gets the unknown-argument error naming the file, the line and
the key.

### `user.present` does not prune groups

Salt's `remove_groups` defaults to **true**, so a Salt `user.present` with
`groups:` declares the account's *complete* supplementary set: every
membership the tree does not name is removed on every run.

Here it defaults to **false**. `groups:` means "the groups this account
must be in", and anything else the account belongs to is left alone. Set
`remove_groups: true` on the states that want Salt's meaning.

The default is inverted deliberately, and the reason is the first run
rather than the steady state: with Salt's default, the first highstate
after a migration would strip every membership added by hand on every host
at once — an operator's own account removed from `wheel`, a service
account removed from a group some other tool granted — and nothing in the
tree would record what had been taken away. Reversing it makes the
destructive reading the one you have to ask for.

Two details worth knowing before you set it:

- `remove_groups: true` with no `groups:` is refused rather than treated as
  "remove everything", because the two readings are too far apart to guess
  between.
- The account's primary group is never removed, whatever the list says.

A `user.present` with `groups:` is valid either way — it works, and it
works differently — so the audit reports it rather than refusing it: every
one that has `groups:` and does not state `remove_groups` is a `semantics`
finding at review severity, with its file and line. A declaration that
already states `remove_groups`, either way, is not reported.

## Encrypted pillar

A `#!yaml|gpg` pillar file works. halostat drives the system `gpg` binary,
as Salt does, and links no OpenPGP library; the ciphertext goes to it on
standard input and never on a command line. Salt's `gpg_keydir` is read
as `gpg_home` through the compatibility shim, so the setting's name needs
no edit — its value usually does, for the reason at the end of this
section.

```yaml
# hub.yaml with a hub; node.yaml only for a node applying with --local
gpg_home: /usr/local/etc/halostat/gpgkeys
gpg_binary: gpg          # the default
gpg_timeout: 30s         # per value
```

If `gpg` is not installed, a tree that names the renderer fails at load
with that reason rather than at the first encrypted value. A value that
cannot be decrypted names the pillar key it sits at, and never its
contents.

The `crypt` renderer of SPEC section 12.5, which is halostat's own, is not
built yet. Until it is, an encrypted tree stays on gpg.

With a hub, the decryption happens on the hub, where the pillar is
compiled — so `gpg_home` belongs in `hub.yaml` and the private key
lives on the hub, not on every node. That is the arrangement Salt has
and the one worth keeping.

One thing that does need an edit, whatever the shim reads: the hub runs
as an unprivileged account and Salt decrypted as root. A keyring at
`/usr/local/etc/salt/gpgkeys` that root owned is one the hub cannot
read, and the failure is `gpg: public key decryption failed: No secret
key` against every encrypted value. Give the hub a keyring of its own,
owned by the account it runs as.

## Every command, side by side

[The command reference](command-reference.md) is the table this section
would otherwise repeat: each Salt command, what to type instead, and
whether it works in this build or waits on a phase.

## Vocabulary

halostat does not use the role names Salt uses. The audit translates a
configuration file; a tree needs the same edits:

| Salt | halostat |
|---|---|
| master | hub | <!-- lexicon:allow -->
| minion | node | <!-- lexicon:allow -->
| `salt://` | works unchanged, and `halostat://` is the same thing |
| `__grains__`, `__pillar__` | bound, for compatibility |
| `saltenv` | works in templates, `salt://` URLs and configuration, and `env` is the same thing; on the command line it is `--env`, and `saltenv=` is refused |
| `saltversion` | reports the Salt compatibility level this build targets |

## What is not there

halostat ships a subset of Salt's roughly 400 modules, chosen by what a
real estate applies. This build has 694 execution functions across 98
modules and 152 state functions across 55. The [module
reference](modules.md) lists all of them and
[DIVERGENCE.md](DIVERGENCE.md) lists what is missing, module by module,
with the reason.

The larger absences today:

- **External pillar, most of it.** `ext_pillar` takes Salt's own shape,
  and a source is a signed, pinned extension of kind `pillar` rather
  than a Python file the hub imports. One ships —
  `aws_secrets_manager`, which reads AWS Secrets Manager into
  `pillar['aws_secrets']` the way the Python external pillar of that
  name did — and it is the worked example of the extension model rather
  than a built-in: see [extensions.md](extensions.md). Every other
  source Salt ships is still absent, and a name with no installed
  extension behind it stops the hub at startup rather than contributing
  nothing in silence. `ext_pillar_fail` now governs something: a source
  that fails fails the compilation unless it is set to `ignore`.
- **`halostat-hub files`**, the push in the other direction from `salt-cp`.
  The file server serves; pushing a file to a node is not built.
- **Windows and macOS modules.** Phase 5, and the only platform work
  left. macOS is past cross-compilation: a CI leg drives its `mac_*`
  modules as root on every change, all seven of them are `hardware`, and
  the launchd service provider has been driven. Windows runs the suite
  natively and four of its eighteen modules ship, three of them
  `hardware`; `win_service` reads the real service control manager but
  nothing has watched it start or stop a service. DIVERGENCE 4 is the
  platform matrix and `sys.evidence` is the per-module answer.
- **`_modules/` and friends.** A formula carrying custom Python is not
  portable without conversion. `migrate --bridge-skeleton <dir>`
  generates a Go bridge for each one, with the signatures filled in from
  the source, which makes the job bounded rather than removing it. Two
  are exceptions and the audit says so rather than sending you to write
  a bridge: `_grains/metadata.py` is `cloud_grains: true`, and
  `_pillar/aws_secrets_manager.py` is the `aws_secrets_manager` source
  in `ext_pillar`. Both keep the pillar and grain paths an existing tree
  already reads.
- **`publisher_acl` and friends.** halostat has one authorization file
  with one grammar (SPEC 23.5), not five overlapping mechanisms. The
  shape is different enough that an existing Salt ACL is rewritten
  rather than translated, and nothing translates it: the audit reports
  each ACL key it finds, and the configuration shim keeps them under
  `legacy_acl`, which is never consulted, for you to read. The
  difference worth knowing before you start: `functions: ['*']` does
  not grant `cmd.run` here, and everybody's Salt ACL grants `.*`.
- **`file.accumulated`**. Salt's `backup:` option is there: `backup: node`
  keeps timestamped copies in the cache, and `file.list_backups` and
  `file.restore_backup` read them.

## What is better, and worth using

- **`--test` is a contract**, held by a shared harness: 150 of the 152
  state functions have a conformance case, 97 of those run only on a live
  machine in the fleet legs, and the two without one are excused by name
  rather than forgotten. Salt's `test=True` is unreliable for a fair number of modules
  and there is no way to tell which from the outside.
- **Errors carry a position in the file you wrote**, not in the rendered
  output. Diagnosing a templated highstate in Salt is a well-known
  misery; fixing it was a goal of the design rather than a nicety.
- **The compiler reports every error at once** rather than stopping at
  the first.
- **`x509` needs nothing installed.** Salt's legacy `x509` (Salt's
  default before 3008) needs M2Crypto; 3008's default, `x509_v2`, needs
  `cryptography`. And `certificate_managed` here
  converges: it re-issues only when the certificate is missing, no longer
  matches its key, was not signed by the configured CA, or has entered
  the renewal window. A wrong owner or group is corrected where it
  stands, because re-issuing gives a new serial and a new expiry and so
  reports a change on every run for ever.
- **Templates are deterministically seeded**, so `random` and `shuffle`
  give the same answer in a `--test` run and the real run that follows,
  and on the run after that. Salt's do not, which produces phantom
  diffs. The seed is the node and the template, so two machines differ
  and two files differ, and nothing else does, keyed by
  `pki_dir/template-random.key` so that nobody without that file can
  work out what a template drew. Losing the file changes every drawn
  value once. `random_seed: nondeterministic` restores Salt's
  behaviour.

## Running both at once

They can share a machine. halostat's control plane does not use Salt's
port, its configuration lives in `/usr/local/etc/halostat` on a BSD and
`/etc/halostat` on Linux, and its state tree can be
the same directory Salt reads. A sensible order is:

1. `halostat-hub migrate` the tree, and read the report.
2. Fix the blocking items, if any.
3. Apply with `--test` on one machine and compare it against what Salt
   says it would do.
4. Apply for real on that one machine.
5. Widen.

Step 3 is the one worth not skipping. It is, at estate scale, the
differential test SPEC section 31 calls the primary correctness gate.
A small version of it runs in this project's own test suite: ten trees
compiled by both halostat and Salt, with the low state, the pillar and
(opt-in) each state's test-mode prediction compared, against Salt 3008
(it was also run against 3006.25 and 3007.1 until those were dropped,
DIVERGENCE 5.774). It found four defects on its
first run. What it does not do is compare what actually *changes* when a
tree is applied, and it does not run against a real estate's trees —
yours. See [DIVERGENCE.md](DIVERGENCE.md) section 5.7 for exactly where
the line is.
