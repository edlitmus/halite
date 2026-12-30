# Releasing

How a tag becomes a release, what each step proves, how an operator
checks a download, and how the detached signatures SPEC 4.3 asks for are
made. The first three are what `.github/workflows/release.yml` does
today. The fourth is a tool that exists and a step that has not yet been
taken, and this page says which is which.

## What a tag does

Pushing a `v*` tag runs `release.yml`, five jobs in a line, each one a
precondition of the next.

1. **The release gate.** `make release-gate` refuses to go on while any
   module that changes a machine as root is still at the *assumed*
   evidence level, where nobody has run it against the tool it drives.
   `make release-gate` locally says what the gate will say.
2. **Two builders.** `make dist` runs on two different runner images,
   `ubuntu-24.04` and `ubuntu-22.04`, with the pinned toolchain, vendored
   and offline. Each cross-compiles the three binaries for every platform
   in SPEC 27.1 and the `-fips` binaries for the two Linux FIPS targets
   (SPEC 27.4), assembles one archive per platform and one `-fips` archive
   per FIPS target with `tools/disttar`, writes a CycloneDX SBOM per archive
   with `tools/sbom`, and writes `dist/SHA256SUMS` over the lot: 90 lines,
   54 binaries, 18 archives and 18 SBOMs. Each builder's `dist/` is kept as a workflow artifact for
   three days.
3. **Compare.** The two manifests must be byte-identical, and each must
   list at least 80 artifacts so that two empty manifests cannot agree.
   This is the reproducibility property SPEC 4.3 asks for, and the one
   thing a single machine cannot prove about itself.
4. **Attest.** Keyless SLSA build provenance, signed through Sigstore
   with the workflow's own GitHub identity, over exactly the digests the
   two builders agreed on. There is no long-lived key anywhere in this
   step. The gate must have passed for this job to run at all.
5. **Publish, as a draft.** The archives, SBOMs and `SHA256SUMS` from the
   first builder are checked against the compared manifest once more,
   then `gh release create --draft` uploads them. A draft is visible
   only to the repository's maintainers; it becomes public when an
   operator has signed it and `make release-publish` has checked the
   signatures (below). A `v0.*` tag, or any tag with a suffix such as
   `-rc1`, is marked a pre-release.

A manual run of the workflow, from the Actions tab, does everything but
publish. It is how the build and the compare are exercised without
minting a tag, which is not free: a tag is fetched by other people and
changes what `git describe` reports for everything after it.

Before tagging, `make check` should be green and `main` should be what
you are tagging. The version is read from the tag by `git describe`; the
tag `v0.1.0` stamps the binaries `0.1.0` and names the archives
`halostat-0.1.0-<os>-<arch>`.

## Checking a download

Three things can be checked, each independent of the others. Releases up to
0.9.0 were made under the old name: their archives are `halite-*`, and the
repository and workflow that attested them are `edlitmus/halite`.

The digest, against the published manifest:

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

The provenance, which needs the network and Sigstore's trust root:

```sh
gh attestation verify halostat-0.1.0-linux-amd64.tar.gz --repo halostat/halostat \
    --signer-workflow halostat/halostat/.github/workflows/release.yml \
    --source-ref refs/tags/v0.1.0
```

Both flags matter. `--repo` alone accepts an attestation from any
workflow and any ref in the repository, and `release.yml` can be
dispatched from any branch, so a manual run on an unreviewed branch
mints a real attestation that `--repo` alone would accept. The two
flags hold it to the release workflow, run for that tag.

And, once a release carries them, the detached signatures, which need
nothing but the public key and an `openssl`. The public key is
[`contrib/keys/halostat-release.pub`](../contrib/keys/halostat-release.pub)
in this repository, fingerprint
`SHA256:cc909f72744db6db8d86b82912b1f6d8de565be67a31969b626b894407152150`
(the SHA-256 of its DER form,
`openssl pkey -pubin -in halostat-release.pub -outform DER | sha256sum`).
A signature is ECDSA P-384 over the file's SHA-384 (DIVERGENCE 5.789):

```sh
openssl dgst -sha384 -verify halostat-release.pub -signature SHA256SUMS.sig SHA256SUMS
openssl dgst -sha384 -verify halostat-release.pub -signature halostat-0.1.0-linux-amd64.tar.gz.sig halostat-0.1.0-linux-amd64.tar.gz
```

**And ML-DSA-87, from the first release signed after DIVERGENCE 5.807.**
Every `.sig` has a second half beside it, `<name>.mldsa87.sig`: pure
ML-DSA-87 over the file itself, by a second key, whose public half is
[`contrib/keys/halostat-release-mldsa87.pub`](../contrib/keys/halostat-release-mldsa87.pub),
fingerprint
`SHA256:25339a01e3b1692a4c6b6b7df4c71c3aa74c5a77cbcf06e7fe1ec0096ba13da3`.
It needs OpenSSL 3.5 or later; older ones do not know the algorithm:

```sh
openssl pkeyutl -verify -pubin -inkey halostat-release-mldsa87.pub -rawin \
    -in SHA256SUMS -sigfile SHA256SUMS.mldsa87.sig
```

`Signature Verified Successfully` is the answer to look for. Check both
halves where you can; the two are separate files so that each is the
plain form its own command reads, and a release is published only when
both verify for every file.

**Releases signed before 5.789** -- v0.1.0 onwards, until the new key
signs one -- are P-256 over SHA-256, by the key in
[`contrib/keys/halostat-release-p256.pub`](../contrib/keys/halostat-release-p256.pub),
fingerprint
`SHA256:7d7ba7ce8588637565d3c76770e3ff3f51f106b029f1b901287b4c8c16000a2b`.
Check those with `openssl dgst -sha256` and that key:

```sh
openssl dgst -sha256 -verify halostat-release-p256.pub -signature SHA256SUMS.sig SHA256SUMS
```
 `tools/relsign`
refuses a P-256 key outright and no longer verifies them, and nor does
`verify-release.yml` dispatched for one of those tags.

The manifest's signature covers every line in it, so checking it and
then running `sha256sum -c` checks every file; the per-file signatures
are for a site that fetched one archive and not the manifest.

What is inside an archive is in its SBOM,
`halostat-<version>-<os>-<arch>.cdx.json` (CycloneDX 1.5, SPEC 4.3). It is
taken from the shipped binaries rather than from the source tree -- the
module list, toolchain and build settings `go version -m` prints for
each of the archive's three binaries -- and it names the archive and
each binary by SHA-256. It is in `SHA256SUMS`, so the attestation and the
signatures cover it like everything else:

```sh
jq -r '.components[] | select(.type == "library") | .purl' halostat-0.1.0-linux-amd64.cdx.json
```

## Signing a release

**v0.1.0 is the first signed release** (2026-10-10). This project's key
is in AWS KMS as `alias/halostat-release`, and its public half is committed
as `contrib/keys/halostat-release.pub`.

**The key is P-384 since 2026-12-07** (DIVERGENCE 5.789.1):
`arn:aws:kms:us-west-2:499819560179:key/10fa242f-c458-41bc-a8d8-833ada09abd6`,
`ECC_NIST_P384`, made by the setup below with the old key's policy, and
`alias/halostat-release` moved to it. The P-256 key it replaced is
`alias/halostat-release-p256`, still enabled, and its public half is
`contrib/keys/halostat-release-p256.pub`. No release has been signed with
the new key yet.

**The ML-DSA-87 key since 2026-12-09** (DIVERGENCE 5.807):
`alias/halostat-release-mldsa87`,
`arn:aws:kms:us-west-2:499819560179:key/52ab666d-e4c0-49a1-9cd2-067c7ac54325`,
`ML_DSA_87`, usage `SIGN_VERIFY`, public half
`contrib/keys/halostat-release-mldsa87.pub`. It signs the second half of
every signature, `<name>.mldsa87.sig`. No release has been signed with
it yet. What has been shown of it is that it signs and that what it
signs verifies: `TestLiveKMSSignsWithMLDSA`, on beastie, 2026-12-09
(5.806).

Everything here works with any key: `RELEASE_KEY` names the KMS key (an
id, `alias/<name>`, or an ARN) and `RELEASE_PUB` the public key file it
must match, `RELEASE_PQ_KEY` and `RELEASE_PQ_PUB` the same for the
ML-DSA-87 key, and the region comes from `AWS_REGION` (both keys are in
it). An operator signing their own builds sets those five and keeps
their own public key files; the names used below are this project's
defaults.

### Why the key is in KMS, and why a person signs

SPEC 4.3 deferred the detached signature on one question: where the key
lives, given that a long-lived key does not belong on a hosted runner. An
asymmetric key in AWS KMS answers it by not living anywhere a process can
read. The private half is generated inside the service's HSMs and never
leaves them; what a caller holds is permission to ask for a signature
over a digest, and every such request is a CloudTrail record naming who
asked and when.

The workflow does not sign. The attestation already says "this workflow
built these bytes", and a signature the workflow could make would say the
same thing again with a different key. What a signature can add is that
a person with the key looked first: that the gate passed, the two
builders agreed, and the thing being signed is the thing that was
attested. So the signing step is an operator at a workstation, with
credentials that needed a person to obtain them, and the tool refuses to
sign anything it has not checked.

### Setting up the key, once

An `ECC_NIST_P384` key with usage `SIGN_VERIFY`. KMS pairs that curve
with `ECDSA_SHA_384` and nothing else, so the tool hashes each file with
SHA-384 and signs that; the manifest is still `SHA256SUMS`, and each
file's SHA-256 is checked against it before its SHA-384 is signed. A
P-256 key -- what this was until 5.789 -- is refused by name, as is any
other curve.

```sh
aws kms create-key --key-spec ECC_NIST_P384 --key-usage SIGN_VERIFY \
    --description 'halostat release signing' --tags TagKey=project,TagValue=halostat
aws kms create-alias --alias-name alias/halostat-release --target-key-id <the KeyId it printed>
```

And the ML-DSA-87 key, `ML_DSA_87` with usage `SIGN_VERIFY`. KMS signs
with it `ML_DSA_SHAKE_256`, and takes at most 4 KB of message, so the
tool never sends a file: it computes μ, FIPS 204's 64-byte message
representative, in the same read that checks the file against the
manifest, and KMS signs μ with `MessageType` `EXTERNAL_MU`, which is the
signature over the whole file. Any other key spec is refused by name.

```sh
aws kms create-key --key-spec ML_DSA_87 --key-usage SIGN_VERIFY \
    --description 'halostat release signing, ML-DSA-87' --tags TagKey=project,TagValue=halostat
aws kms create-alias --alias-name alias/halostat-release-mldsa87 --target-key-id <the KeyId it printed>
```

The key policy should grant `kms:Sign` to the one principal that
releases and `kms:GetPublicKey` to anyone who needs to export the public
half; the same for both keys. Asymmetric KMS keys do not rotate in place: a rotation is a new
key, a new public key file, a note in `docs/DIVERGENCE.md`, and the old
public key kept so old releases still verify.

Then the public half, committed so that every operator verifies against
the same bytes:

```sh
make release-pubkey > contrib/keys/halostat-release.pub
make release-pubkey-pq > contrib/keys/halostat-release-mldsa87.pub
```

It prints the key's ARN and fingerprint on standard error. `release-sign`
holds the KMS key to this file byte for byte and refuses any other key,
because a release signed with a key whose public half is not the
committed one is a release nobody can check.

### Signing one release

A signature is added to a release that already exists, over the files
the workflow built and attested for it. So the order is: tag, let
`release.yml` publish, download what it built, sign that, upload the
signatures. A `dist/` from a local `make dist` is not something to sign
for upload: its names come from `git describe`, so on a commit with no
tag of its own they read like `halostat-0.12.0-827-g29e75b4f0153-...`,
with `-dirty` added for a tree with uncommitted changes, and no release
carries files with those names. Build locally only as the third builder
described below, on the tagged commit, with a clean tree.

**1. Tag, from a clean `main` that matches `origin/main`.** First rename
`CHANGELOG.md`'s `## Unreleased` heading to `## <version> — <date>` in a
commit on `main`, so that the tagged commit's changelog says what the tag
is (v0.1.1 was tagged with its entries still under "Unreleased"; the heading
was fixed afterwards). Run `make check` and `make release-gate` first; the workflow runs the gate
and stops if it fails. The gate holds this rename too: on a `v*` tag it refuses a
changelog with no `## <version> — <date>` heading or with entries still under
`## Unreleased`, and on any other commit it skips and says so. Then push that one tag:

```sh
git tag -a <tag> -m 'halostat <version>'
git push origin <tag>
```

Push the tag by name, not with `git push --tags`, which pushes every
tag the clone holds. A clone of this repository made before the rewrite
holds the proof of concept's tags, `v0.7.0` to `v0.12.0`, which are not
on GitHub; `git describe` reads them, which is where a version like
`0.12.0-827` comes from, and pushing them would publish them.

**2. Let the workflow build the draft.** The tag starts `release.yml`;
find the run and wait for all five jobs:

```sh
gh run list --repo halostat/halostat --workflow release.yml --limit 3
gh run watch <run id> --repo halostat/halostat
gh release view <tag> --repo halostat/halostat
```

Until `gh release view` answers, there is no release to upload to, and
`gh release upload` says `release not found`. It answers with a draft:
nobody outside the repository's maintainers can see it yet. A `v0.*`
tag makes a pre-release.

**3. Download what it built**, into an empty `dist/`: `release-sign`
refuses a directory that already holds a `.sig`.

The set to sign is the full `dist/` the attestation names, not the
release's assets: `SHA256SUMS` lists the 54 bare binaries as well as the
18 archives and their SBOMs, and the tool signs what the manifest lists
or nothing.
Within three days of the run, the first builder's `dist/` is a workflow
artifact:

```sh
rm -rf dist
gh run download <run id> --repo halostat/halostat -n dist-ubuntu-24.04 -D dist
gh attestation verify dist/halostat-0.1.0-linux-amd64.tar.gz --repo halostat/halostat \
    --signer-workflow halostat/halostat/.github/workflows/release.yml \
    --source-ref refs/heads/<the branch the run was dispatched from>
```

`gh attestation` needs GitHub CLI 2.49 or later. Ubuntu 24.04's own
package is 2.45, and Ubuntu Pro's esm-apps repository pins it above
GitHub's, so installing from cli.github.com needs a pin to take effect:
`Package: gh`, `Pin: origin cli.github.com`, `Pin-Priority: 600` in a
file under `/etc/apt/preferences.d/`.

The second line is the operator's own check that what was downloaded is
what was attested; do it for more than one file if you like, since
every digest in the manifest is a subject of the same attestation. The
alternative, after three days or as a stronger check, is to be a third
builder: `make dist` on the tagged commit, then `cmp dist/SHA256SUMS`
against the manifest in the release. Whether a Mac reproduces the two
Linux builders' digests byte for byte has not been demonstrated, and on
a Mac `make` must be `bmake` or `gmake`.

**4. Sign, check, upload** to the draft, naming its tag. Credentials come from the environment, from whatever identity
the key's policy lets sign (an SSO login, an assumed role). The key
policy must grant `kms:Sign` to that identity. v0.2.0 was signed through
an assumed role, and no release yet through SSO (see "What is and is not
covered"). With the AWS CLI:

```sh
eval "$(aws configure export-credentials --format env)"
export AWS_REGION=<region>        # the key's region; KMS keys are regional
```

```sh
make release-sign
make release-verify
gh release upload <tag> dist/SHA256SUMS.sig dist/*.tar.gz.sig dist/*.zip.sig \
    dist/*.cdx.json.sig --repo halostat/halostat
gh release upload <tag> dist/SHA256SUMS.mldsa87.sig dist/*.tar.gz.mldsa87.sig \
    dist/*.zip.mldsa87.sig dist/*.cdx.json.mldsa87.sig --repo halostat/halostat
```

The first upload's globs do not match the second's files -- `*.tar.gz.sig`
is not `*.tar.gz.mldsa87.sig` -- so both lines are needed, and the
publish gate refuses a release that has only the first.

Upload the signatures of what the release publishes -- the manifest, the
archives and their SBOMs -- and not `dist/*.sig`. `release-sign` signs every line of
the manifest, the 54 bare binaries included, because it signs what the
manifest lists or nothing; but the release does not carry the bare
binaries, so their signatures there would sit beside nothing.

`release-sign` checks, before its first call to KMS, that every file
matches its line in the manifest, that no `.sig` or `.mldsa87.sig`
exists yet, and that each KMS key is its committed public key. It then
makes two `Sign` calls per line and two for the manifest, one per key,
verifies each answer against its public key before writing it -- the
ML-DSA-87 one over the file, read a second time, since nothing verifies
over μ -- and writes `<name>.sig` (DER) and `<name>.mldsa87.sig` beside
each file. `release-verify` reads the set back with both public keys and
no credentials, requires both halves, and lists every problem rather
than the first.

**5. Publish.** The release becomes public only through the gate:

```sh
make release-publish TAG=<tag>
```

(In this section `<tag>` is the tag you pushed, such as `v0.1.1`, and
`<version>` is the same without the `v`.)

It refuses a release that is not a draft, downloads the draft as GitHub
holds it into a temporary directory, and runs `relsign verify
-published` over it. Every archive and SBOM in the manifest must be
there, match its line and carry both halves of a signature, each
verifying against its committed key; the manifest must be signed, both
halves; and nothing may be in the
release that the manifest does not list. Only then does it make the
release public. Anything wrong leaves it a draft and says what. Before
DIVERGENCE 5.278 the workflow published the release live and the
signatures followed, so a release was public and unsigned in between;
v0.1.0 was.

### Who may publish

The gate is a procedure. It is not a permission. `make release-publish`
runs the check, but nothing makes a person run it.

Two accounts have write access to the repository, and both belong to the
owner. One is the admin account. The other is a work account with write
access. A workflow token with `contents: write` can also publish a
draft. Any of these can publish a draft from the release page without
the gate.

GitHub has no setting that closes this. A protected environment with
required reviewers gates only a workflow job that names the environment.
A tag ruleset controls who can create, update or delete `v*` tags. It
does not control who publishes a draft. If publishing moves into a
workflow behind an environment, the button on the release page stays.

Four options were put to the owner:

1. Detect. Check the signatures after any publish. This costs one
   workflow job and prevents nothing.
2. Detect, and add a `v*` tag ruleset. This costs an admin-only setting,
   and the ruleset still does not stop a publish.
3. Accept the risk and document it. This costs nothing, and a bad
   release can stay public without notice.
4. Publish through a dispatch workflow behind a protected `release`
   environment. This costs a new workflow, and it does not close the gap
   alone.

The owner chose option 1 on 2026-11-06. No repository setting changed.

Two callers now run one script, `tools/verify-signatures.sh`. It
downloads the published release and runs `relsign verify -published`
against `contrib/keys/halostat-release.pub`. `make release-publish` calls
it before it makes the release public. The `signatures` job in
`.github/workflows/verify-release.yml` calls it on `release: published`,
and by dispatch with a tag. The job has no AWS credentials. It uses only
the public key.

This detects. It does not prevent. A failed run does not unpublish the
release. The job does not start for a release that a workflow publishes
with its `GITHUB_TOKEN`. GitHub does not send the event for such a
release. Its first run on GitHub was v0.2.0's publish, on 2026-11-21 (run
44848061166): it and the archives job beside it both passed.

To run the check by hand:

```sh
sh tools/verify-signatures.sh <tag>
```

Run from a macOS workstation on 2026-11-07, it exited 0 for v0.1.1 (36 published artifacts) and
for v0.1.0 (16, which has no SBOMs). With a freshly generated public key
in place of the committed one, it reported every archive and SBOM of
v0.1.1 as "the signature does not verify", and exited 1. See DIVERGENCE
5.618, and 5.278 for the gate itself.

### What is and is not covered

`internal/awskms` has been run against a fake written from the KMS API
reference, which holds it to the documentation and not to the service.
`TestLiveKMSSignsADigestThisBuildVerifies` holds it to the service, and
to `openssl`, with a real key:

```sh
HALOSTAT_KMS_LIVE=1 HALOSTAT_KMS_KEY=<key id, alias or ARN> AWS_REGION=<region> \
    go test -count=1 -v -run TestLiveKMS ./internal/awskms
```

It makes one billed `Sign` call per run. It is not in the fleet
workflow, which carries no AWS credentials.

It has been run against this project's first key: KMS signed a digest,
and both this build and OpenSSL verified the signature, and `make
release-pubkey` printed a file byte-identical to the committed one. That
key was replaced, before any release was signed with it, by one whose
policy does not involve the account's root user, so there is no old
public key to keep. With the current key, `make release-sign` -- which
holds the KMS key to the committed public key before it signs -- and
`make release-verify` have been run over a local `make dist`, which is
not a release's `dist/`.
The client reads credentials from the environment, a container's
credentials, or an instance role, and not from `~/.aws/credentials`;
with the AWS CLI, `aws configure export-credentials --format env`
puts them where it looks.

The whole procedure has been run once, for v0.1.0 on 2026-10-10: the
tag pushed by name, `release.yml` publishing a pre-release from commit
`e8d2560`, the first builder's `dist/` downloaded, signed with the
current key, checked with `release-verify`, and the signatures uploaded.
Checked afterwards from the release itself, downloaded fresh: all 16
archives match `SHA256SUMS`; `SHA256SUMS.sig` and every archive's
signature verify under `openssl` with the committed key; and
`gh attestation verify` finds one SLSA v1 attestation over all 64
artifacts, signed by `release.yml` at `refs/tags/v0.1.0`.

v0.1.0 was first uploaded with `dist/*.sig`, before the command above
was narrowed; the 48 bare binaries' signatures that put on it were
deleted the same day, and its notes, written before it was signed and
saying it had no detached signature, were corrected to the text the
workflow now writes. Downloaded again afterwards, it holds 34 assets --
16 archives, `SHA256SUMS`, and 17 signatures -- and every signature
verifies.

v0.1.1 (2026-10-12) is the first release to go through the draft path of
5.278, and the first to carry the FIPS archives and `service/` and
`handbook/` in its archives. It was dry-run first by a manual run of the
workflow on the same commit (nothing published). The tag was then pushed
by name, `release.yml` created a pre-release **draft** with 37 assets (18
archives, 18 SBOMs, `SHA256SUMS`), and the first builder's `dist/` was
downloaded from the run: its manifest was byte-identical to the draft's,
all 90 files matched their lines, and `gh attestation verify` passed on
one archive. `release-sign` then signed all 91 entries with the current
key, `release-verify` passed, and the 37 signatures for the files the
release carries (not the bare binaries') were uploaded, making 74
assets. `make release-publish TAG=v0.1.1` downloaded the draft fresh,
verified its 36 archives and SBOMs and the manifest, and made it public
(`gh release edit --draft=false`, the step 5.278 had not run). From the
public URLs with no authentication, `SHA256SUMS`, its signature and one
archive's signature verified under `openssl` with the committed key.

**Checked afterwards, on all 18 archives** (2026-10-29, `make
release-verify-archives TAG=v0.1.1`, `tools/verify-archives.sh`, from a
Linux x86-64 host with `gh`; DIVERGENCE 5.480): every archive's SHA-256
matches `SHA256SUMS`; `gh attestation verify` passes on every one, pinned
to `release.yml` at `refs/tags/v0.1.1`; and every one holds exactly
`EVIDENCE.md LICENSE bin examples handbook man service`, the zips included.
The first binary in each is the format its platform's name says, per
`file`: Mach-O arm64 for darwin, ELF with the FreeBSD, NetBSD and OpenBSD
OS markers for those, ELF x86-64 and aarch64, ppc64le, riscv64 and s390x
(big-endian) for Linux, PE32+ x86-64 and Aarch64 for Windows, and the
`-fips` archives hold `-fips`-suffixed binaries. The same script against
v0.1.0 exits non-zero on all 16 of its archives, on layout alone, which is
right: they predate the handbook and service files.

v0.2.0 (2026-11-20/21) went the same way as v0.1.1.
- **Before the tag.** The changelog rename was merged first, and the
  gate's changelog check passed with `GITHUB_REF_NAME=v0.2.0`. `make check`
  passed on that commit, `13efcb54`, and a manual run of the workflow there
  passed every job and published nothing.
- **The tag** was pushed by name. `release.yml` (run 44845177973) made a
  pre-release draft of 37 assets.
- **What it built.** The first builder's `dist/` was 91 files: 90 manifest
  entries and the manifest. Its `SHA256SUMS` was byte-identical to the
  draft's, all 90 entries matched, and the draft's assets were exactly the
  manifest's archives, SBOMs and `SHA256SUMS`. `gh attestation verify`,
  pinned to `release.yml` at `refs/tags/v0.2.0`, passed on the
  linux-amd64, linux-arm64-fips, freebsd-amd64 and windows-amd64 archives.
- **Signing.** The owner then signed, uploaded and ran `make
  release-publish`. The first `release-sign` failed before signing
  anything, with `UnrecognizedClientException`: credentials in the
  environment that KMS did not accept. The signing that succeeded used
  temporary credentials for an assumed signing role. That makes v0.2.0 the
  first release signed through a role. v0.1.1 used an IAM user's static
  keys.
- **Afterwards.** `sh tools/verify-signatures.sh v0.2.0` passed for
  `SHA256SUMS` and the 36 archives and SBOMs. From the public URLs with no
  authentication, `openssl` verified `SHA256SUMS.sig` and the
  freebsd-amd64 archive's signature, and the archive matched its line.
  `verify-release.yml` ran on the publish and passed both its jobs.

**Signing through a role** was done for the first time at v0.2.0. v0.1.1,
the first signing with the current key, used the static key and secret of
an IAM user, in the environment. The owner decided on 2026-11-06 that the
next real release would use SSO or a role, and not a local `dist/` made for
the purpose, and v0.2.0 used a role. So the role's `Sign` calls succeeded,
which shows the key policy grants it `kms:Sign`, and `release-verify` and
the published checks above passed on what it signed. The key is in an AWS
account that the workstation used for this work cannot reach.

Before that, less had been shown. `go run ./tools/relsign pubkey` uses the
KMS client of halostat (`internal/awskms`). It ran with temporary credentials
from `aws configure export-credentials --format env`, so the environment
held a session token. The request asked the real KMS service for the key of
an alias that does not exist, in us-east-2. KMS answered
`NotFoundException`, which shows that KMS accepted the authentication, with
the token. With the token removed, and with one middle character of the
token changed, KMS answered `UnrecognizedClientException`. With the secret
changed, it answered `InvalidSignatureException`. v0.2.0's first attempt
got the same `UnrecognizedClientException`. What was wrong with the
credentials in that environment was not recorded.

**Not covered:** an IAM Identity Center (SSO) permission set has not signed
a release. The role that signed v0.2.0 is not named in this document. Step
5 below asks for it, and CloudTrail's `Sign` records hold it.

Signing through a role or SSO takes these steps. v0.2.0 did them with a
role:

1. In the account of the key, make a role or an Identity Center
   permission set, if there is none. The key policy must grant it
   `kms:Sign` and `kms:GetPublicKey`.
2. On the signing workstation, make an AWS CLI profile for it, with
   `sso_session`, with `role_arn` and `source_profile`, or with `aws
   login`.
3. Log in with `aws sso login --profile <profile>`, or `aws login`. Then
   run `eval "$(aws configure export-credentials --profile <profile>
   --format env)"` and `export AWS_REGION=<the key's region>`.
4. Run the steps above: `make release-sign`, `make release-verify`, the
   upload and `make release-publish`.
5. Write in this document the identity that signed. The CloudTrail
   `Sign` records name the principal.

The archives' contents below the top level were not compared with a checkout, and only
the first binary of each was inspected, by `file`, which says what format a
binary is and not that it runs: none of them but linux-amd64 has been run
on its platform, and no `-fips` binary has run on a host in kernel FIPS
mode. `.github/workflows/verify-release.yml` runs `verify-archives.sh` when a
release is published, and by hand for any tag; for v0.1.1 itself the
run above was by hand. Who may publish a draft is
not checked by the gate. See "Who may publish" above (5.618).
