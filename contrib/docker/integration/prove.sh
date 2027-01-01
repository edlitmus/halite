#!/bin/sh
# Run SPEC 31's integration scenario verbosely and fail unless every step
# of it ran and passed.
#
# Usage: prove.sh <command that runs TestTheFleetRunsEndToEndAsSeparateProcesses with -v>
#
# `go test -v ...` on a checkout, or the compiled test binary with
# `-test.v` inside an image; the verdict is read off the output, which is
# the same for both. One script for ci.yml's Linux leg and for every cell
# of integration.yml, so the two cannot come to mean different things by
# "ran" (DIVERGENCE 5.1010 for the check, 5.1011 for the matrix).
#
# Why the count and not just the status: a step that skips is a `t.Skip`,
# and a skip is a pass to `go test`. The agentless step skips on a
# machine with no sshd, and the test skips altogether under -short, so a
# green status alone could mean that nothing ran. Seven is the test and
# its six steps; a step added to the scenario changes it here, and
# forgetting to fails every leg rather than shortening what they prove.
set -u

expected_passes=7

if [ "$#" -eq 0 ]; then
	echo "usage: prove.sh <command that runs the integration scenario verbosely>" >&2
	exit 2
fi

if [ -r /etc/os-release ]; then
	. /etc/os-release
	echo "distribution: ${PRETTY_NAME:-unknown}"
fi
echo "architecture: $(uname -m)"
echo "account:      $(id)"
echo "sshd:         $(command -v sshd || ls /usr/sbin/sshd 2>/dev/null || echo none)"
echo "ssh:          $( (ssh -V 2>&1) || echo none)"

out=$(mktemp)
trap 'rm -f "$out"' EXIT
status=0
"$@" >"$out" 2>&1 || status=$?
cat "$out"

failed=0
if [ "$status" -ne 0 ]; then
	echo "the integration scenario failed (exit $status); the failing step is above" >&2
	failed=1
fi
if grep -q -- '--- SKIP' "$out"; then
	echo "a step of the integration scenario skipped; the reason is above, and a skipped step is not a step that ran" >&2
	failed=1
fi
passes=$(grep -c -- '--- PASS' "$out")
if [ "$passes" -ne "$expected_passes" ]; then
	echo "the integration scenario reported $passes passes and $expected_passes were expected (the test and its six steps)" >&2
	failed=1
fi
exit "$failed"
