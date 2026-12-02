#!/bin/sh
# The capture behind salt-3008.3.json: top.sls, a.sls and b.sls compiled by
# `salt-call --local pillar.items` under each merge strategy the test
# compares, and `aggregate`, which it records but does not compare.
#
# `unmask=True` because 3008 masks pillar values in pillar.items, and a
# masked value is not something to compare a merge against. The earlier
# 3006.28 capture did not need it; 3008.3 in that run gave the same keys
# with the values masked (DIVERGENCE 5.468).
#
# usage: capture.sh SALT-CALL > salt-VERSION.json  (from this directory)
# Captured 2026-12-02 in a local image holding Salt 3008.3 from PyPI on
# CPython 3.10.22, Debian 13, linux/amd64 (not the onedir):
#   docker run --rm -v "$PWD:/cap:ro" --entrypoint sh \
#       local/salt-render-test:3008.3 /cap/capture.sh salt-call
set -e
S=${1:-salt-call}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
mkdir -p "$work/pillar" "$work/cfg"
cp "$here/top.sls" "$here/a.sls" "$here/b.sls" "$work/pillar/"
version=$($S --version | awk '{print $2}')

one() { # name strategy merge_lists
	cat > "$work/cfg/minion" <<EOF # lexicon:allow -- salt-call reads its config from a file named minion
file_client: local
id: cap
pillar_roots: {base: [$work/pillar]}
pillar_source_merging_strategy: $2
pillar_merge_lists: $3
EOF
	printf '"%s": ' "$1"
	$S --local -c "$work/cfg" --out=json pillar.items unmask=True |
		python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["local"], sort_keys=True))'
}

printf '{"captured": "salt-call --local pillar.items unmask=True, Salt %s from PyPI on CPython %s, linux/amd64 container, 2026-12-02, capture.sh",\n "results": {\n' \
	"$version" "$($S --versions-report | awk '/Python:/{print $2; exit}')"
one smart smart False; printf ',\n'
one recurse recurse False; printf ',\n'
one overwrite overwrite False; printf ',\n'
one aggregate aggregate False; printf ',\n'
one 'smart, pillar_merge_lists' smart True; printf '\n'
printf '}}\n'
rm -rf "$work"
