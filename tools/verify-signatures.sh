#!/bin/sh
# verify-signatures.sh TAG [REPO]
#
# Downloads a release as GitHub holds it -- a draft, for someone who can
# see drafts, or a published release -- and runs `relsign verify
# -published` over it with the committed public key: every archive and
# SBOM the manifest lists is present, matches its line and carries a
# signature that verifies; the manifest is signed; and nothing else is in the
# release: not a file the manifest does not list, and not a bare binary
# it lists that a release does not carry (which would be unchecked).
#
# Two callers, and they must ask the same question:
#   - `make release-publish`, before it makes a draft public;
#   - `.github/workflows/verify-release.yml`, after a release is made
#     public by any route, including the Publish button on GitHub's
#     release page, which never runs the Makefile.
# The second exists because nothing GitHub offers stops an account with
# write access from publishing a draft without the first (issue 311,
# DIVERGENCE 5.278). So the check runs once more after the fact, and a
# release published unsigned turns that run red. One script, so that the
# check before and the check after cannot drift apart.
#
# The signatures are ECDSA P-384 over SHA-384 and the public key must be
# P-384: relsign refuses a P-256 key by name. So a release signed before
# the P-384 flag day, with the P-256 key, does not verify here; check one
# with `openssl dgst -sha256` and contrib/keys/halostat-release-p256.pub
# (docs/releasing.md). internal/awskms says why there is no transition.
#
# And every signature has an ML-DSA-87 half, <name>.mldsa87.sig, checked
# against contrib/keys/halostat-release-mldsa87.pub and required: a release
# missing either half is not published (DIVERGENCE 5.807). So a release
# signed before 5.807, with no ML-DSA half, does not verify here either.
#
# Needs `gh` (signed in, or GH_TOKEN) and Go; reads no AWS credentials.
set -u
tag=${1:?usage: verify-signatures.sh TAG [REPO]}
repo=${2:-halostat/halostat}
pub=${RELEASE_PUB:-contrib/keys/halostat-release.pub}
pqpub=${RELEASE_PQ_PUB:-contrib/keys/halostat-release-mldsa87.pub}

dir=$(mktemp -d) || exit 1
trap 'rm -rf "$dir"' EXIT INT TERM

gh release download "$tag" --repo "$repo" -D "$dir" ||
	{ echo "verify-signatures: could not download $tag of $repo" >&2; exit 1; }

env CGO_ENABLED=0 go run ./tools/relsign verify -published -dist "$dir" -pub "$pub" -pq-pub "$pqpub"
