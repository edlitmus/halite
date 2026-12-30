# Writing an extension

Salt's extensibility is a Python file dropped in `_modules/`, `_grains/`
or `_pillar/` on the file server, which the agent imports in process, as
root, with no signature requirement. It is load-bearing — most formulas
carry one — and it is a code distribution channel with no controls on
it.

This is the replacement. An extension is a separate executable speaking
a JSON protocol over stdio, packaged as a signed bundle, delivered
through the same file server, verified on every load, pinned by digest,
and run out of process in a sandbox.

There are four complete ones in this repository.
[`cmd/halostat-ext-aws-secrets`](../cmd/halostat-ext-aws-secrets) is the AWS
Secrets Manager external pillar in Go — the same job
`_pillar/aws_secrets_manager.py` does in a Salt tree, and what this page
walks through.
[`contrib/extensions/python/example_pillar.py`](../contrib/extensions/python/example_pillar.py)
is a smaller one in Python, written against the wire with nothing but a
standard library, and it is there to prove the protocol does not need
Go. All three are driven by the test suite, so none can drift from the
protocol without something failing.

The third,
[`cmd/halostat-ext-signer-local`](../cmd/halostat-ext-signer-local), is a
different shape and worth naming as one: a `signer`-kind extension for
SPEC 25.6's optional detached job signing, started directly by
`halostat-hub run --sign-extension` rather than loaded from the fleet's
signed `_ext/` cache the other two go through. Signing a job needs a key
the hub does not have, so a signer has nothing to gain from the trust
model built for code the fleet distributes to itself — it is invoked the
way an operator invokes any program they already trust, by naming its
path. Its key is a local file, so it proves the protocol rather than the
property; the fourth,
[`cmd/halostat-ext-signer-kms`](../cmd/halostat-ext-signer-kms), is the same
functions (`sign`, `sign_mu`, `public_key`) with the keys held in AWS KMS,
which is the signer SPEC 25.6 names. See [Operations](operations.md#signing-a-job).

## The Go package

`github.com/halostat/halostat/ext` is the half of the protocol an author
needs, and it is the only package in this project that is not
`internal`. Importing it pulls one module with no third-party
dependencies of its own, and links one package.

```go
import "github.com/halostat/halostat/ext"

func main() {
	// Applies the resource limits the host asked for. See "What the
	// sandbox is" below for what this does and does not buy.
	ext.Confine()

	e := &ext.Extension{
		Name:      "aws_secrets_manager",
		Version:   "1.0.0",
		Kind:      ext.KindPillar,
		Declares:  []string{ext.DeclareNetwork},
		Functions: functions(),
		Handler:   handle,
	}
	if err := e.Serve(); err != nil {
		fmt.Fprintln(os.Stderr, "aws_secrets_manager:", err)
		os.Exit(1)
	}
}
```

That is the whole of it. `Serve` does the handshake, reads calls, and
writes results.

**`Kind`** is what it provides: `module`, `state`, `grain`, `beacon`,
`returner`, `pillar`, `runner`, `renderer`, `auth`, `roster`,
`fileserver`, or `signer`. The host names the kind it wants in the
handshake, and an extension asked for one it does not provide refuses
rather than pretending. A `pillar` extension runs on the hub, because
that is where pillar compiles; `module` and `returner` run on nodes.

**`Declares`** is what it needs beyond a bare process: `root`, or
`network`. Anything not declared is not granted — the sandbox denies the
network by default — and the declaration is signed, so an extension
cannot ask for more at handshake than its manifest says. Declare the
minimum: this one reads a secret over HTTPS and needs no privilege at
all, so it asks for the network and not for `root`. An extension that
does not declare `root` runs as the account `extension_user` names;
with that unset, it runs as the host's own identity, and
`sys.list_extensions` says so.

**`Functions`** is what it provides, in the shape of SPEC 15.6, which
the host reads at handshake and `sys.list_extensions` reports. A pillar
extension provides exactly one, `ext_pillar` — Salt's name, because a
person porting one is reading Salt's documentation.

```go
func functions() []ext.Signature {
	return []ext.Signature{{
		Module: "aws_secrets_manager", Function: "ext_pillar",
		Doc: "Fetch secrets into pillar['aws_secrets'].",
		Params: []ext.Param{
			{Name: "node_id", Type: ext.TypeString, Required: true},
			{Name: "config", Type: ext.TypeMap, Doc: "This source's ext_pillar block."},
		},
	}}
}
```

A parameter's type is its *name* — `ext.TypeString`, not an integer.
This field used to be `[]json.RawMessage` and the first extension
written here marshalled the host's own signature type into it, which
serialised the types as the integers they are internally. The host
refused every signature and reported an extension with no functions,
four steps from the cause. The typed field is why that is now impossible
to write.

**`Handler`** runs one call. It gets the function name, the arguments,
and `Log`, `Progress` and `Event` for the streaming frames.

**`ext.Confine()` is not optional**, and it is the one line that is easy
to leave out. The resource limits of SPEC 24.3 are applied by the child
to itself, because `setrlimit` bounds the *calling* process: a host
cannot set a child's limits without setting its own, so it names them in
the environment and a cooperating extension applies them.

An extension that skips it runs unbounded while `sys.list_extensions`
reports cpu, open-file and process limits as being in force — which is
worse than reporting none, because somebody reads it. Call it first
thing in `main`. An extension in another language does the same work
against `HALOSTAT_EXT_RLIMIT_AS`, `_CPU`, `_NOFILE` and `_NPROC`;
`contrib/extensions/python/example_pillar.py` has it in about fifteen
lines.

**`ext.NetworkDenied()`** reports whether the host granted the network.
It is a declaration honoured rather than a boundary enforced, so an
extension that needs the network should check it and say so, rather than
failing later as a connection that timed out against a link-local
address.

## Writing to stdout will break it

Stdout is the protocol. A stray `fmt.Println` in a handler is a frame
the host cannot read, and the host kills a process that violates the
protocol rather than failing the call — it has lost its place in the
stream. Everything for a person goes to stderr, or through `call.Log`,
which the host records against the extension's name.

## What a pillar extension is asked

One object per compilation:

```json
{
  "node_id": "web1.prod",
  "env": "base",
  "grains":  { "os": "Ubuntu", "region": "us-east-1" },
  "pillar":  { "java_home": "/usr/lib/jdk17" },
  "config":  { "region": "us-east-1", "secrets": [ ... ] }
}
```

`grains` and `pillar` are what Salt handed
`ext_pillar(minion_id, pillar, *args)`: the node's own grains, and the <!-- lexicon:allow -->
pillar the tree has produced so far. Both are always objects, never
null.

`config` is the block written under this source's name in `ext_pillar`,
handed over untouched. **The hub does not read it.** It belongs to the
extension, and a host that validated it would be a second place to keep
the schema — so there are no `aws_secrets_*` settings in `hub.yaml`.
Validate it yourself, and refuse a key you do not know: a misspelt
setting that silently does nothing is the failure this project's
configuration handling exists to prevent, and arriving over a pipe does
not exempt it.

Answer with a mapping, which is merged into pillar. Answer `null` to
contribute nothing. Return an error and the hub fails that node's
compilation — which is the behaviour to want, and the one place this
deliberately differs from the Python module it replaces. Salt logged a
failed fetch and returned the secrets it *did* get, so a state applied
with an empty password and nothing said so.

Every string an extension returns is treated as secret and goes to the
redactor. The hub cannot tell which of an out-of-process source's values
are credentials, so it assumes all of them are.

## Running it while you write it

Packaging is four steps, and a one-line change does not deserve four
steps. `run` starts the file where it lies:

```sh
halostat-hub extensions run ./my-source ext_pillar \
  --kwargs '{"node_id":"web1.prod","config":{"region":"us-east-1"}}'
```

No bundle, no signature, no cache, no restart. The result goes to
stdout, so it pipes; everything else — the handshake, `log`, `progress`
and `event` frames, and whatever the extension wrote to stderr — goes to
stderr, so you can see it.

It also reports what the handshake got wrong, which is where the
mistakes that surface furthest from their cause live:

```
$ halostat-hub extensions run ./broken
broken  (kind not declared)
  go()
  ! go(): the how_many parameter declares no type; a type is its name, "string" and not a number
  ! it declared no version, so it cannot be pinned
```

**`--sandbox` is how you find out whether it works anywhere but here.**
By default `run` applies no confinement at all — your identity, your
limits, your network — because that is the fast loop. A node applies the
sandbox of SPEC 24.3, and an extension that has only ever been run
without one is an extension nobody has tested:

```
$ halostat-hub extensions run ./my-source --kind pillar --sandbox
my_source 1.0.0 (pillar)
  declares: network
  sandbox: process boundary; network not granted; cpu 60s; open files 256; …
  ! it declares "network" and this run did not grant it; pass --declare network
```

`--declare network` grants it, the way a signed manifest would. Running
with less than the extension declares is the useful test: it is what
happens when somebody signs a bundle whose manifest is out of date. An
extension that checks `ext.NetworkDenied()` at startup, as the AWS one
does, exits during the handshake instead, and `run` reports what it wrote
to stderr rather than the hint above.

The kind in the header comes from `--kind`, because the handshake answer
does not carry one: without the flag, `run` prints `(kind not declared)`
whatever the extension is.

## Building and installing it

Four steps. The first is `go build`; the rest are the supply chain.

**1. Build.** One executable per platform you will run it on.

```sh
GOOS=linux GOARCH=amd64 go build -o build/aws-secrets ./cmd/halostat-ext-aws-secrets
```

`make extensions` builds the ones in this tree for the host platform,
into `bin/`, which is enough to try it on one machine.

Cross-compiling is enough: steps 1 and 2 can run on any machine.
`extbundle` reads the platform from the executable itself, not from the
machine running it — the architecture from its ELF, Mach-O or PE
header, and the operating system from the header where it says
(Mach-O is `darwin`, PE is `windows`, an ELF marked FreeBSD is
`freebsd`) and from the build information `go build` writes into every
Go binary. A `linux/amd64` binary bundled on a Mac is filed under
`linux/amd64`. (It used to be filed under the Mac's own platform, which
every Linux host then refused.)

`-platform goos/goarch` names the platform explicitly. It is checked,
not believed: when it disagrees with what the file says, `extbundle`
refuses and writes nothing. Two cases need it:

- **A script.** It has no header to read, so `-platform` is the only
  answer.
- **An ELF executable not built by Go.** A Linux ELF header does not
  name Linux — Linux and illumos both write 0 where FreeBSD writes 9 —
  so a C or Rust binary for Linux is refused until `-platform` names
  it, rather than guessed. Its architecture is still checked against
  the header.

A universal (fat) Mach-O file is refused: bundle each architecture's
thin binary separately.

**2. Bundle and sign.** With the shipped binary, on the machine that
signs -- not the hub; see below:

```sh
halostat-hub extensions key create release        # once; prints the trust lines
halostat-hub extensions sign ./build \
  --name aws_secrets_manager --ext-version 1.2.0 --kind pillar \
  --exe aws-secrets --declares network --key release \
  --publish /srv/halostat/states                  # optional: step 4 as well
```

`key create` writes `<pki_dir>/extension-release.key` and refuses to
replace one. The file holds two keys, P-384 and ML-DSA-87, and the command
prints a trust line for each (DIVERGENCE 5.802); `--key-algorithm
ecdsa-p384` makes the P-384 key alone. `sign` refuses a key that does not exist, rather than
making one nobody trusts, and prints the root and the `extension_pins`
entry. `--publish` copies the bundle to `_ext/<name>/<version>/` under
the tree and refuses a version that is already there.

From a source checkout, `tools/extbundle` does the same, and `-key`
generates the key the first time, so the key and the signature come
from one command:

```sh
go run ./tools/extbundle \
  -dir      ./build \
  -name     aws_secrets_manager \
  -version  1.2.0 \
  -kind     pillar \
  -exe      aws-secrets \
  -declares network \
  -key      ./ext-signing.key
```

That writes `manifest.json` — the digest of every file — and
`manifest.sig`, an ECDSA P-384 signature and an ML-DSA-87 signature over a
root that covers those files and every other field of the manifest. It
prints the trust keys to put in `hub.yaml` and the root to pin (the lines
are shortened here):

```
trust_key: lab MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEeFaLJ047Sxy9GubDAIOZZazGZO1m21L+GtnY8Etej2KZVZ+AGQISm+W3rhyOZUObeHR…
trust_key: lab MIIKMjALBglghkgBZQMEAxMDggohAIeOPGt50gyU06F+rrdPlANlV0yqkdixm8AERi0sXkJ5HtTJGL+Ga5dlJfjJaFiOiQyjBWu…
root: 20dc4eb62e6826bafb0eb213ad1662330a079cf0c37b88efe694e814a9aeb117a4463890bbec4ae503f4f929f86d1454
```

The first key is an ECDSA P-384 public key and the second an ML-DSA-87
one, each DER SubjectPublicKeyInfo in base64 -- what `openssl pkey
-pubout -outform DER` prints, so a key held in an HSM or a KMS can be
trusted without this binary -- and the key file is PKCS #8 PEM, one block
per key.

**Two keys, one publisher** (DIVERGENCE 5.802). A node checks the P-384
signature always. Once it trusts *any* ML-DSA-87 key, it requires the
ML-DSA-87 signature too, by the key with the same name, on every bundle,
which is the rule jobs and trees follow (5.801). So the order of a
rollout is: upgrade the hub and the nodes, which an older build needs
because it refuses a `manifest.sig` with anything after its P-384
signature; sign every bundle again with a key made by this release; and
only then add the ML-DSA-87 lines to `extension_trust_keys`. From then on
a bundle signed before is refused, and says it has only a P-384 half. `lab` is only the name `extbundle` always
prints; the name in `hub.yaml` is yours to choose. Keep `ext-signing.key` off the hub: a machine holding both the
signing key and the extensions it verifies is verifying its own
signature.

**3. Check what it declared**, because the manifest is what the sandbox
is built from and an undeclared permission is one the extension will not
have:

```sh
grep -A3 '"declares"' ./build/manifest.json
```

The manifest is indented JSON, so a bare `grep declares` prints only the
line that opens the list.

**What the signature covers.** Every file, and every field of the
manifest: `name`, `version`, `kind`, `executables`, `declares` and
`description`. Editing `manifest.json` after signing, even to add a
declaration the extension really needs, breaks the signature, and a
node refuses the bundle. Re-sign instead. A field the node does not
know is refused too, because it would be outside the signature. For
anybody writing a signer of their own, the bytes are:

```
digest   = SHA-384 of each file, 96 hexadecimal characters in the manifest
files    = the Merkle root of the files
           (leaves SHA-384(path || 0x00 || digest), sorted by path,
            each node above SHA-384(left || right), an odd node carried up)
metadata = "halite-extension-manifest-v2\x00", then for each of
           name, version, kind, description: the field's name and its
           value; then "declares", a count and each value sorted; then
           "executables", a count and each platform and path, sorted by
           platform. Every string is preceded by its length as a
           uvarint, and every count is a uvarint.
root     = SHA-384("halite-extension-root-v3\x00" || files || SHA-384(metadata))
signed   = ECDSA P-384 over SHA-384("halite-extension-bundle-v3\x00" || root),
           ASN.1 DER, which `openssl dgst -sha384 -verify` reads
pq       = ML-DSA-87 (FIPS 204, pure, empty context) over
           "halite-extension-bundle-v3\x00" || root, unhashed: 4,627
           bytes, which `openssl pkeyutl -verify -rawin` reads (3.5 or later)
manifest.sig = signed, then pq for a hybrid key; nothing else
```

The DER says its own length, so the two halves need no separator. A
`manifest.sig` with anything after `signed` that is not one `pq` is
refused by name.

`root` is also what a pin's `root` holds. `TestTheSigningFormatIsPinned`
in `internal/extension` fixes one reference manifest's root, and it
agrees with a separate implementation written from this description.

Until DIVERGENCE 5.791 bundles were Ed25519 over the same construction in
SHA-256 (`-v2`), with SHA-256 file digests; before 5.333 the signature
covered only the files (`-v1`). Neither verifies now, and each is refused
by name rather than as a bad signature: a manifest of SHA-256 digests, an
Ed25519 signature, an Ed25519 trust key or signing key file, and a pin of
a 64-character root all say what they are. The remedy is the same for all
of them: make a P-384 key (`halostat-hub extensions key create`), trust it
in place of the old one, sign every bundle again, and move each pin to the
root that prints. A node that still lists an Ed25519 trust key skips it
with a warning rather than refusing to start, so the highstate that
replaces the line can still reach it.

**4. Publish it into the tree** under `_ext/<name>/<version>/`, where the
file server already serves everything else:

```
/srv/halostat/states/_ext/aws_secrets_manager/1.2.0/
    aws-secrets
    manifest.json
    manifest.sig
```

Then tell the hub which key to trust and pin what may run:

```yaml
# hub.yaml
extension_trust_keys:
  - 'release MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEeFaLJ047Sxy9GubDAIOZZazGZO1m21L+GtnY8Etej2KZVZ+AGQISm+W3rhyOZUObeHR…'   # from extbundle's first trust_key line
  - 'release MIIKMjALBglghkgBZQMEAxMDggohAIeOPGt50gyU06F+rrdPlANlV0yqkdixm8AERi0sXkJ5HtTJGL+Ga5dlJfjJaFiOiQyjBWu…'   # and its second, the ML-DSA-87 key
extension_require_signature: true
extension_pins:
  aws_secrets_manager:
    version: 1.2.0
    root: 9f2c...        # printed by extbundle, and by `extensions sync`
```

Both halves of the pin matter. The version is a label the publisher
controls; the digest is not.

Fetch it, and see what will run:

```sh
halostat-hub extensions sync
halostat-hub extensions list
```

**Synchronizing fetches; it does not load.** Publishing an extension
into the tree cannot change a running hub — restart it to pick one up.
That is the difference SPEC 24.5 states plainly, and it is the point: in
Salt, syncing means "the agent will now execute new code from the file
server".

## Using it as a pillar source

```yaml
# hub.yaml
ext_pillar:
  - aws_secrets_manager:
      secret: true
      region: us-east-1
      secrets:
        - name: database.creds
          secret_id: arn:aws:secretsmanager:us-east-1:1:secret:prod/db-AbCdEf
```

The list keeps Salt's shape: one mapping per source, the key naming it.
The name is the *extension's* name, and a name with no installed
extension behind it stops the hub at startup rather than quietly
compiling a pillar without it.

Sources run after the top file, in the order listed, each seeing what
the ones before it produced. They run as part of the hub's pillar
compile, so the hub needs `pillar_roots`; with `ext_pillar` set and none,
it refuses to start. A root holding a `top.sls` that lists nothing is
enough for a pillar of external sources alone. A source that fails fails the whole
compilation; `fail: ignore` inside a source's own block is the exception
for one that is genuinely optional.

What a source returns is masked wherever it would print — state comments
and changes, the hub's and nodes' logs, `halostat-node pillar items` —
because the hub cannot tell which of its values are credentials. A
source of ordinary data, such as an inventory whose host names and
addresses should be readable, says `secret: false` in its block. Like
`fail`, `secret` is the hub's and is not passed to the extension. It is
refused on `aws_secrets_manager`, which returns credentials and nothing
else, so that source is secret however it is configured.

## Writing one without Go

The protocol is JSON over stdio and nothing about it is Go's. An
extension in any language that can read a pipe and parse JSON works the
same way, and
[`contrib/extensions/python/example_pillar.py`](../contrib/extensions/python/example_pillar.py)
is one, in under three hundred lines with no dependencies, much of it
comment. The
test suite starts it with the real host and asks it for pillar, so it
cannot quietly stop being correct.

The wire is four bytes of big-endian length, then that many bytes of a
JSON object:

```
+--------+--------+--------+--------+---------------------------+
|              length (uint32 BE)   |  JSON object, `length` bytes
+--------+--------+--------+--------+---------------------------+
```

Length-prefixed rather than newline-delimited, so a frame boundary does
not depend on nobody ever emitting a newline inside a string. A JSON
encoder that pretty-prints would otherwise break the stream, and it
would look like a protocol error in the host. A frame larger than 16 MiB
is refused before anything is allocated for it.

The host opens:

```json
{"kind": "hello", "protocol": 1, "extension_kind": "pillar"}
```

Answer, or exit non-zero having written the reason to stderr:

```json
{"kind": "hello_ok", "name": "example_pillar", "version": "1.0.0",
 "functions": [{"module": "example_pillar", "function": "ext_pillar",
                "params": [{"name": "node_id", "type": "string", "required": true}]}],
 "declares": []}
```

Then read frames until the stream ends or a `shutdown` arrives. For each
`call`, write zero or more of `log`, `progress` and `event`, then
**exactly one** `result`:

```json
{"kind": "call", "id": "1", "function": "ext_pillar", "kwargs": { … }}
{"kind": "result", "id": "1", "ok": true, "value": { … }}
{"kind": "result", "id": "1", "error": "the role cannot read that secret"}
```

Exactly one, whatever happens. An exception that escapes leaves the host
waiting for an answer that is not coming until the timeout kills the
process — a correct outcome reached slowly, and reported as a hang
rather than as the error it was.

Three things bite:

- **Stdout is the protocol.** A `print()` is a frame the host cannot
  read. Everything for a person goes to stderr.
- **A parameter's type is its name**, `"string"`, never a number. An
  enum serialised as an integer has every signature refused, and the
  extension then reports no functions at all.
- **Flush after every frame.** A buffered writer that holds the result
  until exit is an extension that hangs.

A bundle carrying a script rather than a compiled binary runs by its
shebang, so it needs an interpreter on the machine that runs it and it
is not portable to Windows, which has no such mechanism. A bundle for
Windows names the interpreter as the executable instead.

## Checking it against the protocol

`run` tells you whether an extension answered. Whether it is *right* is
a different question, and one an author working outside Go has had no
way to ask — the host is written to run extensions, not to diagnose
them, and its complaints surface a long way from their cause.

```sh
halostat-hub extensions verify ./my-source --kind pillar
```

It drives the candidate through the protocol deliberately: a good call,
a call that cannot succeed, a version it should refuse, a shutdown it
should honour. Each rule is reported by name with what happened and why
the rule is there.

```
  pass  handshake/answers                    it answers hello with hello_ok
  fail  handshake/parameters-are-typed       every parameter declares a name and a type
        go(): how_many declares its type as 1, which is not a string
        A parameter's type is its name -- "string", "map" -- never a number.
        A language that serialises an enum as an integer produces exactly
        this, and the host refuses the whole signature: the extension then
        reports no functions at all, which is several steps from the cause.
  fail  call/answers-with-one-result         a call is answered with exactly one result
        calling go(): nothing arrived within the 10s timeout. It answered
        the handshake, so it was running: the handler never answered, or its
        answer is held in a buffer -- flush after every frame.
  skip  call/the-result-carries-the-call-id  the result carries the id of the call
        no result arrived

  5 pass, 3 fail, 3 skip
```

Fourteen rules, in four groups: the handshake, the calls, the lifecycle,
and what it refuses and tolerates. `--kind` is worth passing — without it the rules
about refusing the wrong kind are skipped, because there is no other
kind to ask for.

Three things to know about what it establishes.

**A skip is not a pass.** Each one says what could not be established
and why. A run with skips has checked less than it looks like.

**It exits non-zero on a failure**, so it belongs in whatever builds
your extension.

**It checks the protocol and nothing else.** A conforming extension can
still be entirely wrong about its own job. This is the part that can be
checked without knowing what the extension is for.

There are two timeouts, because there are two kinds of wait. `--timeout`
(10s) bounds one exchange with a process that has already answered.
`--start-timeout` (30s, never less than `--timeout`) bounds the first
answer of each session, whose wait includes starting the process — the
loader, a runtime or an interpreter coming up, and on macOS the first-exec
check of a freshly built binary — none of which is the extension's
doing, and all of which a loaded machine stretches. When that first
answer does not come, `verify` closes the extension's stdin and looks at
what is left in the pipe before it says why. If the hello is still
there, the process never got as far as reading it: it was still
starting. If the hello was read and the answer turns up only once stdin
closes, the extension is holding its output until exit, and the report
says to flush:

```
  fail  handshake/answers                              it answers hello with hello_ok
        it read the hello but sent nothing within the 30s start allowance;
        its answer arrived only once its stdin was closed, which is a writer
        that buffers until exit: flush after every frame
```

The two pillar extensions in this repository pass all fourteen, and
`internal/extconform` asserts it — an example that has quietly stopped
conforming teaches the wrong thing to everyone who copies it. The Python
one is skipped on a machine without `python3`. The signer passes them
too, but only when `HALOSTAT_EXT_SIGNER_KEY_FILE` names a key — without
one it exits before the handshake — and no test runs it through
`verify` yet:

```sh
HALOSTAT_EXT_SIGNER_KEY_FILE=./signer.key \
  halostat-hub extensions verify ./halostat-ext-signer-local --kind signer
```

## What you can rely on, and what will break you

The protocol is a published interface now, which means the version is a
promise rather than a constant. SPEC 24.7 is the policy; this is what it
means for somebody maintaining an extension.

**One version, offered, not negotiated.** The host names a single
integer in its `hello`. Speak it or refuse and exit non-zero. There is
no range and no fallback — a host that negotiated down would have a path
in it that nothing tests, and an extension that answered a version it
had never seen would be agreeing to a contract it cannot have read.

**Ignore a field you do not recognise.** This is the one rule that costs
nothing to follow and breaks everybody if you do not. It is what makes a
field addable at all. A strict decoder is a reasonable instinct and this
is the one place it is wrong: an extension that refuses an unknown field
works today and stops working the first time anything is added, on every
host it is installed on. `extensions verify` checks it.

**Refuse a frame kind you do not recognise.** The other direction, and
deliberately not symmetric with fields: a receiver that skipped an
unknown kind would also skip a misspelt one, leaving the sender waiting
for an answer to a frame that was silently dropped.

These can happen without a new version, and an extension built against
an earlier one keeps working:

- a new optional field on an existing frame;
- a new extension kind, parameter type name, or value in an enumerated
  field — an unknown type name means untyped, not refused;
- a new function, or a new parameter on one.

These require a new version, and you will be told:

- any change to the framing, the length prefix, or the size limit;
- a frame kind added, removed, or renamed;
- a field removed, renamed, or given a new meaning;
- an optional field made required;
- a change to the order of the handshake.

**Declaring something new is neither.** An extension that declares a
permission an older host does not know is refused by it — correctly,
because the host cannot grant what it cannot enforce, and running as
though it had is the failure the declaration exists to prevent. Your
extension will not run there. That is not a break to be fixed; it is a
permission an older host is right to withhold.

## Further reading

- SPEC.md section 24 — the extension model, specified.
- [command-reference.md](command-reference.md) — the trust, pinning and
  sync surface in full.
- [DIVERGENCE.md](DIVERGENCE.md) 5.79 — what this change found.
