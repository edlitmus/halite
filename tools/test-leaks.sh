#!/bin/sh
# Run the unit suite with TMPDIR pointing at an empty directory, then fail
# listing whatever the tests left behind in it (issue 1046: six packages
# leaked a built binary per run, about 700 MB in four days).
#
# t.TempDir cleans up after itself, so anything that survives is a test that
# made its own directory (os.MkdirTemp, os.CreateTemp) and forgot it, or a
# process that outlived the test. A passing run proves nothing about a
# package whose leaking tests are skipped on this machine (the TestLive*
# tests need HALOSTAT_SYSTEM_LIVE=1 and are not exercised here), so a clean
# result means "the tests that ran left nothing", not "no test can leak".
#
# Usage: tools/test-leaks.sh [go test packages...]   (default ./...)
set -u

# A short path: unix socket paths over ~100 characters fail with
# "bind: invalid argument", which would be a failure of this script and
# not of the code under test.
scratch=$(mktemp -d "${TMPDIR:-/tmp}/leaks.XXXXXX") || exit 2
trap 'rm -rf "$scratch"' EXIT INT TERM

[ $# -gt 0 ] || set -- ./...

# -p is left at its default; the packages are independent processes that
# each see the same TMPDIR, which is what makes one listing enough.
TMPDIR=$scratch CGO_ENABLED=0 go test -count=1 "$@" || {
	echo "test-leaks: the tests themselves failed; leftovers not judged" >&2
	exit 1
}

# go test's own work files live under TMPDIR too, but are removed before it
# exits; anything here now was left by a test.
leftovers=$(ls -A "$scratch")
if [ -n "$leftovers" ]; then
	echo "test-leaks: tests left these behind in TMPDIR:" >&2
	(cd "$scratch" && du -sk -- * .[!.]* 2>/dev/null) >&2
	exit 1
fi
echo "test-leaks: nothing left behind"
