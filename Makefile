# halostat build recipe.
#
# The integrity controls of SPEC section 4.3 are not optional flags a
# release engineer remembers: they are here, and internal/buildpolicy
# fails the test suite if any of them goes missing.
#
#   CGO_ENABLED=0        no cgo, so no shared object is linked
#   -trimpath            reproducible paths
#   -buildvcs=true       the artifact records the source commit
#   GOFLAGS=-mod=vendor  builds read the vendored allowlist
#   GOPROXY=off          the build network is disabled

BINARIES = halostat-node halostat-hub halostat-api

# `!=` rather than `$(shell ...)`: BSD make has no $(shell), and this
# project is developed on FreeBSD. GNU make has supported `!=` since 4.0,
# so one spelling serves both.
# ... and GNU make *before* 4.0 does not fail on it. macOS ships GNU
# make 3.81 as /usr/bin/make, which reads `GIT_VERSION != git describe`
# as an assignment to a variable named "GIT_VERSION !" and carries on:
# every variable below set with `!=` is empty, so a Mac build was stamped
# with no version, no commit and no SOURCE_DATE_EPOCH, and `make install`
# resolved CONFDIR, STATEDIR and SERVICEDIR to empty strings -- silently
# (DIVERGENCE 5.154). make-supports-bang, a prerequisite of every target
# that stamps a build or installs one, turns that into a refusal.
MAKE_BANG_PROBE != echo supported
# --abbrev=12, fixed. Without it git chooses the length of an
# abbreviated hash from how many objects the repository holds, so the
# same commit was stamped 77d4c14 on a fresh CI clone and 77d4c14d in a
# larger local one -- and in one clone, 77d4c14d straight after a fetch
# and 77d4c14 an hour later. The stamp is in the binary, so the digest
# depended on the clone and not only on the commit (DIVERGENCE 5.155).
# Twelve is a minimum git still lengthens if it is ambiguous, and at
# twelve hex digits that does not happen in a repository this size.
#
# The tag's leading `v` is dropped here, once, so that everything built
# from it says the same version: a tag is `v0.1.0` and the version is
# `0.1.0`. `git describe` keeps the `v`, and it reached the binaries'
# stamp, the `halostatversioninfo` grain -- which split it as `["v0", 1, 0]`,
# a string where a tree compares numbers -- and every archive name, as
# `halostat-v0.1.0-linux-amd64.tar.gz`, while the release notes and the
# README fetch `halostat-0.1.0-...`. Only a `v` followed by a digit is
# dropped, so a describe of an untagged commit, a bare hash, is left
# alone. DIVERGENCE 5.199.
GIT_VERSION != (git describe --tags --always --dirty --abbrev=12 2>/dev/null || echo 0.0.0-dev) | sed -E 's/^v([0-9])/\1/'
GIT_COMMIT  != git rev-parse HEAD 2>/dev/null || echo unknown
GIT_EPOCH   != git log -1 --format=%ct 2>/dev/null || echo 0

VERSION ?= $(GIT_VERSION)
COMMIT  ?= $(GIT_COMMIT)

# SOURCE_DATE_EPOCH is honoured so two builders on two machines produce
# identical digests.
SOURCE_DATE_EPOCH ?= $(GIT_EPOCH)

# The directory the Makefile runs in, under both makes. GNU make calls it
# CURDIR and BSD make calls it .CURDIR, and the Docker targets below mount
# "$(CURDIR)" as the source tree. Under BSD make CURDIR was simply
# undefined, so `make fleetcheck` on beastie ran `docker run -v "":/src`
# -- no error from make, just a container with no tree in it, which is the
# quiet failure a GNU-ism always is here. `?=` leaves GNU make's own value
# alone and gives BSD make its equivalent.
CURDIR ?= ${.CURDIR}

MODULE  = github.com/halostat/halostat
LDFLAGS = -s -w \
	-X $(MODULE)/internal/version.Version=$(VERSION) \
	-X $(MODULE)/internal/version.Commit=$(COMMIT)

BUILDFLAGS = -trimpath -buildvcs=true -ldflags="$(LDFLAGS)"

# The vendored build environment. `dev` targets leave it off so that a
# working tree without vendor/ still builds during development; `release`
# turns it on and is what CI runs.
RELEASE_ENV = CGO_ENABLED=0 GOFLAGS=-mod=vendor GOPROXY=off SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH)
DEV_ENV     = CGO_ENABLED=0

# The FIPS artifact set of SPEC 27.4. GOFIPS140 routes all cryptography
# through the Go Cryptographic Module and freezes it at the certified
# version, which is what an assessment is assessing; the version is not
# a preference and is not raised without one.
#
# The certified module is a source of truth in its own right: `go build`
# refuses a version the toolchain does not carry, so a typo here is a
# build failure rather than a non-FIPS binary named -fips.
#
# v1.26.0 replaced v1.0.0 (CMVP #5247) on 2026-12-08, once go1.27.5 carried
# the snapshot CMVP #5581 certifies: it is the first certified module with
# ML-DSA, which SPEC 25.3's move to ML-DSA-87 needs in the FIPS build too
# (DIVERGENCE 5.800).
FIPS_MODULE ?= v1.26.0
FIPS_ENV     = $(RELEASE_ENV) GOFIPS140=$(FIPS_MODULE)

# The module version is not what was certified: a snapshot of it is, and
# one version can have more than one. Each security policy names its
# snapshot's zip and that zip's SHA-256, and says a correctly built binary
# shows `build GOFIPS140=<snapshot>` in `go version -m`. These two are
# copied from the policy (CMVP #5581, section 11.1), and FIPS_CHECK makes
# both of its checks on every -fips artifact, native and cross-compiled.
#
# They exist because the version alone was let through: go1.27.4's
# GOFIPS140=v1.26.0 is not the snapshot CMVP #5581 certifies, and its
# binaries report "module v1.26.0, self-tests passed" all the same
# (tools/fipssnapshot says how). go1.27.5 is the first toolchain that
# carries v1.26.0-cd900eea. Moving FIPS_MODULE means moving these
# with it, from the new module's security policy, and the toolchain must
# carry that snapshot or the check fails, which is the point.
# tools/fipssnapshot's tests hold the three and SPEC 27.4 together.
FIPS_SNAPSHOT        ?= v1.26.0-cd900eea
FIPS_SNAPSHOT_SHA256 ?= 9d85129ac28dfceee1634777673d2f712557d16da31534e608dd36a507be2912
FIPS_CHECK = env $(RELEASE_ENV) go run ./tools/fipssnapshot -goroot "`go env GOROOT`" \
	-snapshot $(FIPS_SNAPSHOT) -sha256 $(FIPS_SNAPSHOT_SHA256)

# Every platform SPEC 27.1 puts in a support tier, tier 3 included --
# whose whole promise is "compiles and is published". That promise went
# unchecked until it was checked: four of the nine tier 3 targets did
# not compile at all, every one of them in internal/bridge's resource
# limits, and the specification had been claiming otherwise for as long
# as it had said it. internal/buildpolicy now fails if this list and
# that table drift apart again.
#
# macOS is darwin/arm64 alone: Intel Macs are not supported (decided
# 2026-10-01, DIVERGENCE 5.193). Every Mac this project has run on is
# Apple silicon, and a darwin/amd64 binary would be published for a
# platform nothing here builds on, tests on, or has run.
TIER12_TARGETS = linux/amd64 linux/arm64 freebsd/amd64 freebsd/arm64 \
	darwin/arm64 windows/amd64 windows/arm64
TIER3_TARGETS = openbsd/amd64 openbsd/arm64 netbsd/amd64 netbsd/arm64 \
	illumos/amd64 solaris/amd64 \
	linux/riscv64 linux/ppc64le linux/s390x
TARGETS = $(TIER12_TARGETS) $(TIER3_TARGETS)

.PHONY: all make-supports-bang build test test-leaks chaos perf perf-bench simfleet race vet cover check release release-gate cross clean tidy vendor policy fmt \
	install install-service install-man handbook \
	fips fips-cross fips-verify fips-test \
	saltdiff saltdiff-image zfscheck zfscheck-image racecheck racecheck-image \
	fleetcheck fleetcheck-image fleetcheck-rocky9 fleetcheck-alma8 fleetcheck-leap16 dist \
	release-sign release-verify release-verify-archives release-pubkey release-pubkey-pq release-publish \
	lab-up lab-down lab-test lab-hosts lab-facts lab-wait lab-ssh lab-distros lab-plan lab-cidr lab-repair \
	winlab-up winlab-build winlab-wait winlab-run winlab-break winlab-down winlab-check \
	hooks hooks-off

all: build

build: make-supports-bang
	@mkdir -p bin
	@for b in $(BINARIES); do \
		echo "building bin/$$b"; \
		env $(DEV_ENV) go build $(BUILDFLAGS) -o bin/$$b ./cmd/$$b || exit 1; \
	done

# release builds the way CI does: vendored, offline, cgo off.
# A module that changes a machine as root and has never been run against
# the tool it drives does not go into a release.
#
# Behind a build tag so that ordinary development is not blocked by it: a
# module written today is undemonstrated today, and that is the normal
# state of new work. This fires once, where the decision is made.
#
# The gate has exactly one failure mode -- a release does not happen --
# and a release that does not happen breaks nothing.
# internal/builtin/releasegate_test.go carries the argument, and
# internal/builtin/evidence.go carries the table.
release-gate:
	@env $(DEV_ENV) go test -count=1 -tags releasegate \
		-run TestReleaseGateNoUnverifiedRootMutatingModule ./internal/builtin/
	@env $(DEV_ENV) go test -count=1 -tags releasegate \
		-run TestReleaseGateChangelogNamesTheTag ./internal/docsaudit/

# make-supports-bang refuses a make that cannot evaluate `!=`. See the
# comment above GIT_VERSION: without it every stamped and installed
# value is empty and nothing says so.
make-supports-bang:
	@test "$(MAKE_BANG_PROBE)" = supported || { \
		echo "this make does not evaluate '!=' assignments, so the version, commit," >&2; \
		echo "SOURCE_DATE_EPOCH and install paths would all be empty." >&2; \
		echo "It is probably GNU make older than 4.0 (macOS /usr/bin/make is 3.81)." >&2; \
		echo "Use bmake, or GNU make 4.0 or later (Homebrew: 'brew install make', then 'gmake')." >&2; \
		exit 1; }

release: make-supports-bang
	@mkdir -p bin
	@for b in $(BINARIES); do \
		echo "building bin/$$b (release)"; \
		env $(RELEASE_ENV) go build $(BUILDFLAGS) -o bin/$$b ./cmd/$$b || exit 1; \
	done

# -count=1 disables the test cache deliberately. Several of the audits
# here read the whole tree rather than their own package -- the
# declared-and-unread sweep, the documentation audit, the specification
# audit, the command matrix -- and the cache does not notice a file that
# did not exist when the result was recorded. It cached a pass over
# thirteen settings that had just started being read.
# TEST_TIMEOUT is RACE_TIMEOUT's twin for the suite without the detector
# (DIVERGENCE 5.986). cmd/halostat-node runs its 275 tests one after
# another, about 570 s on beastie and 474-562 s on CI's plain legs on
# 2026-12-25, so go test's default ten minutes left macOS a 10% margin,
# and the macOS leg timed out there on 2026-12-24. Every plain full-suite
# run passes it, and internal/buildpolicy fails when one does not.
TEST_TIMEOUT = 20m

test:
	@env $(DEV_ENV) go test -count=1 -timeout $(TEST_TIMEOUT) ./...

# Runs the unit suite with TMPDIR pointing at an empty directory and fails
# listing what the tests left in it (issue 1046). Not part of `check`: it
# repeats `test`, and it only covers tests that run unprivileged here.
test-leaks:
	@sh tools/test-leaks.sh

# SPEC 31's chaos layer, run on its own so the scenarios can be read.
#
# They are part of `make test` like everything else; this target exists
# because the output is the point. Each scenario logs the behaviour it
# holds the build to and what it leaves unestablished, and `-v` is how
# an operator asking "what happens if the hub restarts mid-job" gets the
# answer from the thing that checks it rather than from a document
# beside it.
#
# internal/chaos itself is the registry and its guards: that every
# scenario SPEC names is defined, that each has a test, and that each
# says what it does not establish.
chaos:
	@env $(DEV_ENV) go test -count=1 -v \
		-run 'Chaos|Scenario|Exercis|GetThenPut|EveryWriters|HungExtension' \
		./internal/chaos/... ./internal/hub/... ./internal/eventbus/... \
		./internal/bridge/... ./internal/job/...

# The correctness core is held to a higher bar than the rest of the tree,
# because the YAML parser, the template engine, the state compiler, and the
# targeting matcher are where a defect becomes a wrong change on a host.
# SPEC section 31.
cover:
	@env $(DEV_ENV) go test -timeout $(TEST_TIMEOUT) -coverprofile=cover.out ./... >/dev/null
	@go tool cover -func=cover.out | tail -1
	@echo "--- correctness core ---"
	@env $(DEV_ENV) go test -cover \
		./internal/yaml/ ./internal/template/ ./internal/state/ ./internal/target/ 2>/dev/null || true

# The race detector is the one place cgo is wanted: DEV_ENV pins
# CGO_ENABLED=0 for every other target, and -race with it off fails
# outright rather than quietly running without the detector.
#
# This is the target to use. It works wherever the Go toolchain supports
# the detector and a C compiler is present, which is every platform this
# project is developed on: FreeBSD and macOS have clang in base, and
# Linux has gcc. `racecheck` further down is *only* for a host that has
# no compiler, which in practice means Windows; it is slower and it is
# not a better answer anywhere else.
#
# Worth running more than once. Two of the three defects the detector
# has found here are intermittent -- one appears in roughly one sweep in
# three, the other loses about one run in eight -- so a single green run
# says less than it looks like it does. CI runs this on every change for
# that reason.
#
# RACE_TIMEOUT replaces go test's default of ten minutes per package
# binary (DIVERGENCE 5.764). cmd/halostat-node outgrew it on macOS under
# the detector: 519 s on 2026-11-27, past 600 s from 2026-11-28, at about
# 12% CPU -- the time is hubs and nodes being waited for, not the
# detector working, so nothing was hung and nothing was found. The limit
# is still a hang detector, only one sized to the slowest package. The
# CI race legs and the racecheck image pass the same value, and
# internal/buildpolicy fails when any of them does not.
RACE_TIMEOUT = 20m

race:
	@env CGO_ENABLED=1 go test -count=1 -race -timeout $(RACE_TIMEOUT) ./...

# Run the test suite as Linux binaries.
#
# Everything outside the FreeBSD-specific modules is platform-neutral Go,
# but "it cross-compiles" is not the same as "it runs", and the Linux
# grain code reads /proc and /sys rather than sysctl — an entirely
# separate implementation that was never executed. On a FreeBSD host with
# the Linux compat layer and linprocfs mounted, the cross-compiled test
# binaries run here, so it can be.
#
# Two failures are expected and are the emulator rather than the code:
#
#   builtin/TestFileAccess    the compat layer resolves a symlink's
#                             absolute target against the FreeBSD root, so
#                             a stat through the link fails while a stat of
#                             the same path string succeeds.
#   docsaudit                 shells out to the Go toolchain, which a
#                             cross-executed binary cannot reach.
#
# The cmd packages are included: their tests re-execute the test binary
# as the command, so they need no toolchain and run here unchanged.
#
# What this does NOT exercise: the apt, dnf, and apk package providers and
# the systemd service provider. The compat layer has no Linux package
# manager and no init, so provider selection correctly reaches for the
# FreeBSD binaries that are there. Those wait on a real Linux host.
#
# builtin, docsaudit and gitfs fail here and are expected to: each is the
# emulator rather than the code, and DIVERGENCE 4.1 says which test and
# why. A fourth package failing is a finding.
test-linux:
	@set -e; \
	tmp=$$(mktemp -d); trap "rm -rf $$tmp" EXIT; \
	pass=0; fail=0; failed=""; \
	for p in $$(go list ./internal/... ./cmd/...); do \
		n=$${p##*/}; d=$${p#github.com/halostat/halostat/}; \
		env $(DEV_ENV) GOOS=linux GOARCH=amd64 go test -c -o "$$tmp/$$n.test" "$$p" 2>/dev/null || continue; \
		[ -f "$$tmp/$$n.test" ] || continue; \
		if ( cd "$$d" && "$$tmp/$$n.test" -test.count=1 >"$$tmp/$$n.out" 2>&1 ); then \
			pass=$$((pass+1)); \
		else \
			fail=$$((fail+1)); failed="$$failed $$n"; \
			echo "FAIL $$n"; grep -E '^\s+--- FAIL|^--- FAIL' "$$tmp/$$n.out" | head -5; \
		fi; \
	done; \
	echo "linux: $$pass package(s) passed, $$fail failed:$$failed"; \
	echo "(builtin, docsaudit and gitfs are expected to fail here; see DIVERGENCE 4.1)"

# Fuzzing, SPEC section 31. Go runs one target per invocation, so each is
# named. FUZZTIME is per target; the default is a short smoke run, and a
# real campaign is `make fuzz FUZZTIME=30m`.
FUZZTIME ?= 60s

fuzz:
	@env $(DEV_ENV) go test ./internal/yaml/ -run=XXX -fuzz='^FuzzParse$$' -fuzztime=$(FUZZTIME)
	@env $(DEV_ENV) go test ./internal/yaml/ -run=XXX -fuzz='^FuzzParseStream$$' -fuzztime=$(FUZZTIME)
	@env $(DEV_ENV) go test ./internal/yaml/ -run=XXX -fuzz='^FuzzEncodeScalar$$' -fuzztime=$(FUZZTIME)
	@env $(DEV_ENV) go test ./internal/template/ -run=XXX -fuzz='^FuzzRender$$' -fuzztime=$(FUZZTIME)
	@env $(DEV_ENV) go test ./internal/template/ -run=XXX -fuzz='^FuzzRenderStrictUndefined$$' -fuzztime=$(FUZZTIME)
	@env $(DEV_ENV) go test ./internal/target/ -run=XXX -fuzz='^FuzzCompileAuto$$' -fuzztime=$(FUZZTIME)
	@env $(DEV_ENV) go test ./internal/target/ -run=XXX -fuzz='^FuzzCompileKind$$' -fuzztime=$(FUZZTIME)

# SPEC section 30's two benchmark rows, measured and checked against the
# numbers the specification states.
#
# Not part of `make check`, and behind a build tag, deliberately. A wall
# clock on a shared CI runner measures the runner, and a gate that fails
# for that reason is one people learn to ignore -- which is worse than
# not having it. This is the target to run on a release candidate, or
# after a change to the YAML parser, the template engine or the state
# compiler, which is where a regression would come from.
#
# The other eleven rows of SPEC 30 need the simulated node harness, a
# soak, or an integration matrix. internal/perf carries all thirteen and
# says what each one waits on; this run prints them.
perf:
	@env $(DEV_ENV) go test -count=1 -tags perf -v \
		-run TestTheMeasuredTargetsAreMet ./internal/perf/

# perf-bench is the raw measurement, for comparing two revisions.
perf-bench:
	@env $(DEV_ENV) go test -count=1 -run XXX -bench . -benchmem ./internal/perf/

# simfleet builds the simulated node harness of SPEC 30 into bin/simfleet.
#
# It is a target of its own and not one of BINARIES, deliberately: it is a
# measuring tool, not part of the product, so `make build`, `make release`
# and the archives do not carry it. Building it here does not run it. A
# run at scale wants a hub host that matches SPEC 30's "one 16-core hub"
# and a separate machine for the fleet, because a fleet on the hub's own
# machine takes CPU from the thing being measured; the usage is in the
# header of tools/simfleet/main.go, and plan.md 3.1a says what has and has
# not been run.
simfleet: make-supports-bang
	@mkdir -p bin
	@echo "building bin/simfleet"
	@env $(DEV_ENV) go build $(BUILDFLAGS) -o bin/simfleet ./tools/simfleet

vet:
	@env $(DEV_ENV) go vet ./...

fmt:
	@gofmt -l -w cmd internal tools

# fmt-check reports rather than rewrites, which is what a gate needs.
#
# `check` used to begin with `fmt`, so it could never fail on formatting:
# it reformatted the tree and carried on, and in CI that is a stage that
# reports nothing it did not first make true.
fmt-check:
	@out=`gofmt -l cmd internal tools`; \
	if [ -n "$$out" ]; then \
		echo "these files are not gofmt'd:"; \
		echo "$$out" | sed 's/^/  /'; \
		echo "run \`make fmt\`"; \
		exit 1; \
	fi

# policy runs the specification's own build rules: the lexicon of section
# 2.3, the dependency allowlist of section 4.2, and the import checks of
# section 25.3.
policy:
	@env $(DEV_ENV) go test ./internal/buildpolicy/

# The vulnerability scan of SPEC section 31's security layer.
#
# It is not part of `check`, and the reason is the point: it fetches the
# tool and the vulnerability database, and `check` has to work on a
# machine with no network, which is the same machine a release is built
# on with GOPROXY=off.
#
# With no third-party dependencies, this is a scan of the Go standard
# library and nothing else — `go list -m all` returns one module, and
# buildpolicy fails the build if that stops being true. That makes it a
# check on the toolchain rather than on a supply chain, which is a
# smaller claim than the name suggests and the one worth making.
#
# Pinned, rather than @latest, so that the scan CI runs and the one run
# here are the same tool (issue 321, M-03): fleet and release decisions
# rest on "no vulnerabilities found", and @latest made that a different
# claim on every day it was made. ci.yml's `vuln` job runs this version,
# and buildpolicy holds the two to each other.
#
# GOTOOLCHAIN is the module's own toolchain. `go run pkg@version` builds
# the tool with the toolchain its go.mod asks for, and a govulncheck built
# with an older Go cannot load this toolchain's standard library: v1.9.0
# built with go1.26 refused go1.27's vendored tables outright.
GOVULNCHECK_VERSION = v1.9.0
GO_TOOLCHAIN != awk '/^toolchain /{print $$2}' go.mod

vuln:
	@env $(DEV_ENV) GOTOOLCHAIN=$(GO_TOOLCHAIN) go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

# Build every binary twice and compare the digests.
#
# SPEC section 31 asks that two independent builders produce identical
# artifacts. This is not that, and the difference is worth stating: it is
# one builder, one toolchain, one machine. What it does establish is that
# the build does not embed the clock, the working directory, or anything
# else that varies between two runs of it — which is the half that
# usually breaks first, and the half that has to hold before two
# builders can agree about anything.
#
# The second build is made from a copy of the tree at a different path,
# so -trimpath is exercised rather than assumed.
repro: make-supports-bang
	@set -e; \
	tmp=$$(mktemp -d); trap "rm -rf $$tmp" EXIT; \
	mkdir -p $$tmp/a $$tmp/b/src; \
	tar -cf - --exclude=bin --exclude=cover.out --exclude=dist . | (cd $$tmp/b/src && tar -xf -); \
	for b in $(BINARIES); do \
		env $(RELEASE_ENV) go build $(BUILDFLAGS) -o $$tmp/a/$$b ./cmd/$$b; \
		( cd $$tmp/b/src && env $(RELEASE_ENV) go build $(BUILDFLAGS) -o $$tmp/b/$$b ./cmd/$$b ); \
		if cmp -s $$tmp/a/$$b $$tmp/b/$$b; then \
			echo "$$b: identical"; \
		else \
			echo "$$b: DIFFERS between two builds of the same source"; \
			exit 1; \
		fi; \
	done

# build-all compiles every shipped target, which `build` does not: it
# builds for this host alone, so a platform-specific type or a missing
# constant on another one is invisible until somebody there runs make.
#
# macOS was grouped with the BSDs for the width of syscall.Rlimit — right
# about nearly everything and wrong about that — and the tree did not
# compile there at all. Nothing caught it, because nothing compiled for
# macOS until an operator did.
# Compiles every shipped target, tests included.
#
# `go build` does not compile test files, so a test that builds on one
# platform and not another passes this target for as long as nobody runs
# the suite on the other one. That happened: a helper for the Windows
# service tests was called from http_test.go, which is not
# platform-specific at all, and internal/builtin's 197 tests stopped
# compiling everywhere but Windows. `go test ./...` reported it as one
# package failing to build, and every test inside it silently stopped
# running -- which looks the same as a package that passes.
#
# `go vet` type-checks the test files, so it is what catches that, and
# it is why this target runs both. The helper itself was moved in the
# commit that added timezone, environ and mount; this is what stops the
# next one.
build-all:
	@for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		printf "  %-16s " "$$t"; \
		env $(DEV_ENV) GOOS=$$os GOARCH=$$arch go build ./... || exit 1; \
		env $(DEV_ENV) GOOS=$$os GOARCH=$$arch go vet ./... || exit 1; \
		echo ok; \
	done

# The reference extensions of SPEC 24.4. Not in BINARIES: they are not
# one of the three programs, they are not installed with them, and an
# operator builds one per platform they will run it on before signing a
# bundle. docs/extensions.md walks through it.
EXTENSIONS = halostat-ext-aws-secrets halostat-ext-signer-local halostat-ext-signer-kms

extensions: make-supports-bang
	@mkdir -p bin
	@for e in $(EXTENSIONS); do \
		echo "building bin/$$e"; \
		env $(DEV_ENV) go build $(BUILDFLAGS) -o bin/$$e ./cmd/$$e || exit 1; \
	done

# What to run before calling a change done.
#
# fips-test is in here rather than left to CI: the FIPS artifacts are a
# shipped deliverable, and a restriction that only holds in the build
# nobody runs locally is a restriction that breaks on the tag.
check: fmt-check vet build-all test race policy fips-test

tidy:
	go mod tidy

vendor:
	go mod vendor

# fips builds the parallel artifact set for this machine.
fips: make-supports-bang
	@mkdir -p bin
	@for b in $(BINARIES); do \
		echo "building bin/$$b-fips (module $(FIPS_MODULE))"; \
		env $(FIPS_ENV) go build $(BUILDFLAGS) -o bin/$$b-fips ./cmd/$$b || exit 1; \
	done
	@$(MAKE) fips-verify

# fips-verify refuses to ship an artifact that is not what its name says.
#
# A -fips binary that was built without GOFIPS140 is the failure this
# whole target exists to prevent: it looks right, it runs, and it is not
# using the certified module. The binary is asked rather than the build
# log, because the binary is what gets shipped.
#
# Asking the binary names the module's version, which is not enough: the
# last step holds each binary to the certified snapshot (FIPS_SNAPSHOT
# above). fips-cross makes the same check on the release set, which this
# target cannot run.
fips-verify:
	@for b in $(BINARIES); do \
		out=`./bin/$$b-fips version 2>&1` || exit 1; \
		echo "$$out" | grep -q "fips $(FIPS_MODULE)" || { \
			echo "bin/$$b-fips does not report module $(FIPS_MODULE):" >&2; \
			echo "$$out" >&2; exit 1; }; \
		echo "$$out" | grep -q "self-tests passed" || { \
			echo "bin/$$b-fips does not report passing self-tests" >&2; exit 1; }; \
	done
	@echo "fips artifacts report module $(FIPS_MODULE) and passing self-tests"
	@files=""; for b in $(BINARIES); do files="$$files bin/$$b-fips"; done; \
		$(FIPS_CHECK) $$files

# fips-test runs the whole suite as a FIPS artifact.
#
# SPEC section 32 makes "the FIPS build passes its self-tests" a phase 5
# exit criterion, and the self-tests are the floor rather than the
# check: what matters is that the tree still behaves when every
# primitive routes through the certified module. Running it found three
# tests that assumed SHA-1 and Ed25519 were always available, which is
# the same assumption a caller would have made.
#
# It runs in FIPS mode as `on`, which is what a GOFIPS140 build defaults
# to and what the service units state (measured 2026-12-10: Enabled true,
# Enforced false, test binaries included). Not `only`, deliberately:
# halostat does not support it, because the API's WebSocket accept key and
# the `uuid` filter are SHA-1 by their RFCs and `only` panics on SHA-1.
# The whole suite run under `only` on 2026-12-10 failed ten packages for
# that and for test keys under 112 bits (DIVERGENCE 5.809); `doctor`
# warns where a process runs it.
fips-test:
	env $(FIPS_ENV) go test -count=1 -timeout $(TEST_TIMEOUT) ./...

# fips-cross is the release set, and it is Linux only (SPEC 27.4, decided
# 2026-09-25). The comment here used to say "only the tier 1 platforms",
# while the list below has always been Linux, and FreeBSD and Windows are
# tier 1 too; SPEC said nothing either way. The module is what is
# certified, and shipping a -fips binary for a platform nobody assessed
# would be a claim rather than a fact. TestFIPSTargetsAreLinuxOnly holds
# this list and SPEC 27.4 together.
FIPS_TARGETS = linux/amd64 linux/arm64

fips-cross: make-supports-bang
	@mkdir -p dist
	@for t in $(FIPS_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		for b in $(BINARIES); do \
			echo "building dist/$$b-fips-$$os-$$arch"; \
			env $(FIPS_ENV) GOOS=$$os GOARCH=$$arch \
				go build $(BUILDFLAGS) -o dist/$$b-fips-$$os-$$arch ./cmd/$$b || exit 1; \
		done; \
	done
	@files=""; for t in $(FIPS_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		for b in $(BINARIES); do files="$$files dist/$$b-fips-$$os-$$arch"; done; \
	done; \
	$(FIPS_CHECK) $$files

cross: make-supports-bang
	@mkdir -p dist
	@for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=""; \
		[ "$$os" = "windows" ] && ext=".exe"; \
		for b in $(BINARIES); do \
			echo "building dist/$$b-$$os-$$arch$$ext"; \
			env $(RELEASE_ENV) GOOS=$$os GOARCH=$$arch \
				go build $(BUILDFLAGS) -o dist/$$b-$$os-$$arch$$ext ./cmd/$$b || exit 1; \
		done; \
	done

# The release manifest: every artifact `cross` produced, with its digest.
#
# # Why this exists, and why the gate reads it rather than `bin/`
#
# SPEC 4.3 requires two builders on two machines to produce identical
# digests, and `release.yml` checked that by sha256-ing the three host
# binaries `make release` leaves in `bin/`. That is three of the forty-eight
# artifacts a tag actually produces, all for one platform -- so a
# cross-compile that was not reproducible for windows/arm64, or for any
# of the fifteen other targets, could not have been caught by the job
# whose whole purpose is catching it.
#
# The manifest is also the thing every later artifact kind attaches to:
# a tarball, a package or an image is reproducible or not against a line
# in here, and SPEC 27.2's SBOM and signature are per artifact, which
# means per line.
#
# # Determinism is the point, so the manifest is deterministic too
#
# `LC_ALL=C sort` fixes the order regardless of the builder's locale, and
# the digests are taken from inside `dist/` so the manifest carries bare
# names rather than whichever path the build happened to run from. The
# output is `sha256sum -c` format on every platform: FreeBSD's `sha256
# -r` separates with one space and GNU's `sha256sum` with two, and awk
# normalises both to two rather than this depending on which host cut the
# release.
# handbook builds the HTML edition of docs/handbook into build/handbook:
# every code block that quotes an example is compared to the file it quotes
# and every link resolved first (tools/handbook check), and the build is
# stamped with the version and commit, so the handbook in an archive says
# which release it documents. dist depends on it, so no release is made
# without the documentation of the code it was built from.
handbook: make-supports-bang
	@env $(DEV_ENV) go run ./tools/handbook check
	@rm -rf build/handbook
	@env $(DEV_ENV) go run ./tools/handbook build -out build/handbook -version "$(VERSION)" -commit "$(COMMIT)"

# dist is cross, then the per-platform release archives of SPEC 27.2
# (tools/disttar: binaries, example configuration and manual pages, every
# time, owner, mode and order pinned), then SHA256SUMS over all of it --
# 54 binaries (48, plus the 6 of the Linux -fips set, SPEC 27.4), 18
# archives (the -fips ones are archives of their own, so that no one
# installs a FIPS binary by taking the wrong file), and one SBOM per archive (tools/sbom:
# CycloneDX, from what each shipped binary says linked into it). Stale
# archives and SBOMs go first: SHA256SUMS sums everything in dist/, and
# one left from another version would be a line in this one's manifest.
# Stale signatures go too: they are made after the manifest, over it
# (release-sign below), and one left from another signing would otherwise
# be summed into this manifest as if it were an artifact.
#
# The manifest is written to a dot file and renamed: a pipeline's stages
# start together, so with `> SHA256SUMS` as its last stage the file could be
# created before `*` in its first stage was expanded, and the manifest then
# listed itself with the hash of an empty file (about 1 run in 100 here;
# DIVERGENCE 5.281). `*` does not match a dot file, and the rename is atomic.
#
# What is left in dist/ after that is refused unless this build made it.
# Nothing removed stale binaries: cross writes the names TARGETS and
# BINARIES give and leaves every other file alone, so a binary from a run
# with another target list, or anything else dropped in dist/, was summed
# into the manifest and signed with it (issue 321; DIVERGENCE 5.466). The
# expected names are worked out with the same loops cross and fips-cross
# use; anything else stops the build and is named, rather than deleted,
# because it may be somebody's.
dist: cross fips-cross handbook
	@rm -f dist/halostat-*.tar.gz dist/halostat-*.zip dist/halostat-*.cdx.json dist/*.sig
	@cd dist && expected=`for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=""; \
		[ "$$os" = "windows" ] && ext=".exe"; \
		for b in $(BINARIES); do echo "$$b-$$os-$$arch$$ext"; done; \
	done; \
	for t in $(FIPS_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		for b in $(BINARIES); do echo "$$b-fips-$$os-$$arch"; done; \
	done` && \
	stray="" && \
	for f in *; do \
		[ -e "$$f" ] || continue; \
		[ "$$f" = SHA256SUMS ] && continue; \
		echo "$$expected" | grep -qxF -- "$$f" || stray="$$stray $$f"; \
	done && \
	if [ -n "$$stray" ]; then \
		echo "dist/ holds files this build did not make, and SHA256SUMS would sum them:$$stray" >&2; \
		echo "move or remove them (make clean removes dist/) and run make dist again" >&2; \
		exit 1; \
	fi
	@env $(RELEASE_ENV) go run ./tools/disttar -dist dist \
		-version "$(VERSION)" -epoch "$(SOURCE_DATE_EPOCH)" \
		-targets "$(TARGETS)" -binaries "$(BINARIES)" -fips-targets "$(FIPS_TARGETS)"
	@env $(RELEASE_ENV) go run ./tools/sbom -dist dist \
		-version "$(VERSION)" -epoch "$(SOURCE_DATE_EPOCH)" \
		-targets "$(TARGETS)" -binaries "$(BINARIES)" -fips-targets "$(FIPS_TARGETS)"
	@cd dist && rm -f SHA256SUMS .SHA256SUMS.tmp && \
	if command -v sha256sum >/dev/null 2>&1; then \
		sha256sum *; \
	else \
		sha256 -r *; \
	fi | awk '{ printf "%s  %s\n", $$1, $$2 }' | LC_ALL=C sort > .SHA256SUMS.tmp && \
	mv .SHA256SUMS.tmp SHA256SUMS
	@echo "dist/SHA256SUMS: `wc -l < dist/SHA256SUMS | tr -d ' '` artifacts"

# SPEC 4.3's detached signature per artifact, with a key held in AWS KMS.
#
# Run by an operator, after a tag's release.yml has held dist/SHA256SUMS
# equal across two builders and attested it -- not by the workflow. The
# attestation already says "this workflow built it"; the one thing a
# signature can add is that a person with the key looked first, and a
# key the workflow could use would make the two say the same thing.
# tools/relsign carries the reasoning and the refusals: it signs nothing
# until every file matches its line and the KMS key is the one in
# RELEASE_PUB, because a release signed with any other key is one nobody
# can verify.
#
# RELEASE_KEY is a KMS key id, alias or ARN; the region is AWS_REGION or
# the ARN's. Credentials come from the environment -- on a workstation,
# `aws configure export-credentials --format env` after `aws sso login`.
# release-pubkey prints the key's public half, which is how RELEASE_PUB
# is made once, when the key is; release-verify needs no credentials
# and is what to run on a downloaded set.
#
# The key is ECC_NIST_P384 with usage SIGN_VERIFY, and every signature
# is ECDSA_SHA_384 over a file's SHA-384 (internal/awskms says why P-384
# only, with no transition). A P-256 key, and a P-256 RELEASE_PUB, are
# refused by name: make the P-384 key in KMS, then
#   make release-pubkey RELEASE_KEY=<key> > contrib/keys/halostat-release.pub
# and commit that file. Until it is committed, release-sign and
# release-verify refuse, and so does release-publish.
#
# And every file is signed a second time, ML-DSA-87, by RELEASE_PQ_KEY
# (an ML_DSA_87 key) into <name>.mldsa87.sig, held to RELEASE_PQ_PUB as
# the first is to RELEASE_PUB (DIVERGENCE 5.807). release-verify and
# release-publish require both halves of every signature.
# release-pubkey-pq prints that key's public half.
RELEASE_KEY ?= alias/halostat-release
RELEASE_PUB ?= contrib/keys/halostat-release.pub
RELEASE_PQ_KEY ?= alias/halostat-release-mldsa87
RELEASE_PQ_PUB ?= contrib/keys/halostat-release-mldsa87.pub

release-sign:
	@env $(DEV_ENV) go run ./tools/relsign sign -dist dist -key "$(RELEASE_KEY)" -pub "$(RELEASE_PUB)" \
		-pq-key "$(RELEASE_PQ_KEY)" -pq-pub "$(RELEASE_PQ_PUB)"

release-verify:
	@env $(DEV_ENV) go run ./tools/relsign verify -dist dist -pub "$(RELEASE_PUB)" -pq-pub "$(RELEASE_PQ_PUB)"

# release-verify-archives checks every archive of a published release:
# checksum, attestation pinned to release.yml at the tag, and layout.
# It downloads the release; TAG names it: make release-verify-archives
# TAG=v0.1.1. Issue 307.
release-verify-archives:
	@test -n "$(TAG)" || { echo "usage: make release-verify-archives TAG=v0.1.1" >&2; exit 1; }
	@sh tools/verify-archives.sh "$(TAG)"

release-pubkey:
	@env $(DEV_ENV) go run ./tools/relsign pubkey -key "$(RELEASE_KEY)"

release-pubkey-pq:
	@env $(DEV_ENV) go run ./tools/relsign pubkey -pq -key "$(RELEASE_PQ_KEY)"

# release-publish makes a draft release public, and only once the release
# as GitHub holds it verifies: downloaded fresh, every archive and SBOM
# present, matching SHA256SUMS, and signed, the manifest signed, nothing
# else in it, a bare binary the manifest lists included (`relsign verify
# -published`).
# release.yml creates the release as a draft for this, so that a release
# is never public before it is signed. TAG names it: make release-publish
# TAG=v0.2.0. DIVERGENCE 5.278.
#
# The download and the check are tools/verify-signatures.sh, which
# verify-release.yml runs again once a release is public. GitHub's own
# Publish button skips this target, and nothing in GitHub stops an account
# with write access from pressing it, so the check after the fact is what
# notices (issue 311). One script, so the two checks are the same check.
RELEASE_REPO ?= halostat/halostat

release-publish:
	@test -n "$(TAG)" || { echo "release-publish: TAG is required, e.g. make release-publish TAG=v0.2.0" >&2; exit 2; }
	@draft=`gh release view "$(TAG)" --repo "$(RELEASE_REPO)" --json isDraft -q .isDraft` || exit 1; \
	if [ "$$draft" != "true" ]; then \
		echo "release-publish: $(TAG) is not a draft; it is already public" >&2; exit 1; \
	fi; \
	RELEASE_PUB="$(RELEASE_PUB)" sh tools/verify-signatures.sh "$(TAG)" "$(RELEASE_REPO)" || { \
		echo "release-publish: $(TAG) stays a draft" >&2; exit 1; }; \
	gh release edit "$(TAG)" --repo "$(RELEASE_REPO)" --draft=false && \
	echo "release-publish: $(TAG) is public"

# Installation. The paths follow the platform the way the binaries do,
# and internal/config's TestTheMakefileInstallsWhereTheBinariesLook holds
# the two to each other — a Makefile that installed somewhere the binary
# does not look would produce a service that starts and reads nothing.
#
# Computed in shell rather than with a conditional: BSD make spells those
# `.if` and GNU make spells them `ifeq`, and no file can carry both.
INSTALL_OS != uname -s

# INSTALL_KIND is which of five service layouts this platform gets:
# rc.d scripts on a BSD; on Linux, systemd units, an OpenRC script or a
# sysvinit script, by what the host runs (systemd, as before, on any
# platform nobody has named); and none at all on macOS.
#
# macOS used to fall into the `*)` arm with Linux, so `make install` on a
# Mac said "installing for Darwin" and then installed systemd units,
# told the operator to run `systemctl daemon-reload`, and suggested
# `useradd` -- none of which exists there. contrib/ has no launchd job,
# and one is not added here because a plist can only be shown to work by
# loading it into launchd as root, which nobody has done. An untested
# plist would be the claim this project refuses to make; installing none
# and saying so is the honest version.
#
# # Why the branch is picked by make rather than by a shell `case`
#
# The recipes below expand $(INSTALL_SERVICE_$(INSTALL_KIND)) and its
# siblings, so the platform's branch is chosen before the shell sees
# anything. That is what lets `make -n install` show what a platform
# would actually run -- with a `case` in the recipe, the dry run prints
# every arm on every platform, and a test reading it could not tell a
# Mac that installs systemd units from one that does not.
# internal/buildpolicy's TestInstallOnDarwinInstallsNoSystemdUnits reads
# exactly that dry run, for each kind, with INSTALL_OS set on the command
# line, which is also how to see another platform's branch from this one.
#
# # Linux is three kinds, and the host is asked which
#
# Linux used to be `systemd` unconditionally, so `make install` on Alpine
# or on a Debian converted to sysvinit put units in /etc/systemd/system,
# told the operator to run systemctl, and installed nothing that host's
# init could start (issue 812). The init system cannot be read out of
# `uname`, so INSTALL_INIT probes the filesystem of the host make runs on,
# at install time, in this order:
#
#   1. /run/systemd/system is a directory: systemd is running. This is
#      sd_booted(3)'s own test, and the `init` grain asks the same.
#   2. /sbin/openrc-run is executable: OpenRC.
#   3. /sbin/init exists and does not resolve to systemd, and
#      /usr/sbin/update-rc.d is executable: sysvinit, the Debian way.
#   4. Anything else is systemd, as before.
#
# The order is what keeps existing hosts where they were. A systemd host
# with OpenRC's package installed beside it is still systemd, because
# systemd is the one running. An image being built in a chroot or a
# container has no /run/systemd/system, and Debian's base image has
# update-rc.d, so the third test also asks what /sbin/init is: a systemd
# image's is a link to systemd, and a container's is usually absent; both
# fall through to systemd as they always did. A sysvinit Debian's is
# sysvinit-core's own binary.
#
# INSTALL_PROBE_ROOT is prefixed to every path probed, and is empty on a
# real install. It exists for internal/buildpolicy's tests, which build a
# fake root holding only the files one kind of host has and read which
# kind the Makefile picks from it. INSTALL_INIT=openrc (or sysvinit, or
# systemd) on the command line overrides the probe, which is the
# operator's way out when it is wrong, and the way to stage another
# host's install from this one.
INSTALL_PROBE_ROOT ?=
INSTALL_INIT != r="$(INSTALL_PROBE_ROOT)"; \
	if [ -d "$$r/run/systemd/system" ]; then echo systemd; \
	elif [ -x "$$r/sbin/openrc-run" ]; then echo openrc; \
	elif [ -e "$$r/sbin/init" ] && [ -x "$$r/usr/sbin/update-rc.d" ] && \
		! readlink -f "$$r/sbin/init" 2>/dev/null | grep -q systemd; then echo sysvinit; \
	else echo systemd; fi
INSTALL_KIND != case "$(INSTALL_OS)" in FreeBSD|OpenBSD|NetBSD|DragonFly) echo rcd ;; Darwin) echo darwin ;; *) echo "$(INSTALL_INIT)" ;; esac

# BINDIR is /usr/local/bin on every platform, because that is the path
# written into the rc.d scripts and the systemd units. Moving it means
# editing those too.
BINDIR    ?= /usr/local/bin
CONFDIR   != case `uname -s` in FreeBSD|OpenBSD|NetBSD|DragonFly) echo /usr/local/etc/halostat ;; *) echo /etc/halostat ;; esac
STATEDIR  != case `uname -s` in FreeBSD|OpenBSD|NetBSD|DragonFly) echo /var/db/halostat ;; *) echo /var/lib/halostat ;; esac
# SERVICEDIR follows the kind rather than `uname`, because Linux has three
# kinds and two of them keep their scripts in /etc/init.d.
SERVICEDIR != case "$(INSTALL_KIND)" in rcd) echo /usr/local/etc/rc.d ;; openrc|sysvinit) echo /etc/init.d ;; *) echo /etc/systemd/system ;; esac

# MANDIR follows BINDIR to /usr/local for the same reason it does: one
# prefix on every platform, so nothing has to know which one it is on.
# Section 8 because every command in these pages administers a machine
# and most of them need root, which is the distinction section 1 does
# not make.
MANDIR    ?= /usr/local/share/man/man8
CACHEDIR  ?= /var/cache/halostat
LOGDIR    ?= /var/log/halostat
# The node's own state and cache, apart from the hub's and root's: the
# node runs as root and trusts what it keeps there, and the hub's account
# owns STATEDIR and CACHEDIR (DIVERGENCE 5.853). Made empty; a node that
# finds its entries in STATEDIR moves them in when it first starts.
NODESTATEDIR != case `uname -s` in FreeBSD|OpenBSD|NetBSD|DragonFly) echo /var/db/halostat-node ;; *) echo /var/lib/halostat-node ;; esac
NODECACHEDIR ?= /var/cache/halostat-node

# The account the hub and the API run as. A node runs as root, and root
# can write what this account owns, so one owner serves both.
HALOSTAT_USER ?= halostat

# The per-kind pieces of install and install-service. Each is one shell
# command list, expanded into a recipe line; `$$` survives to the shell
# as `$`.
#
# What the account hint names on macOS: there is no useradd, and no
# /usr/sbin/nologin either, so the Linux line was wrong twice. A UID
# below 500 keeps the account off the login window; `dscl . -list
# /Users UniqueID` shows which are taken (a Mac uses many in 200-499 for
# its own `_` accounts). The sysadminctl line follows its own usage
# text on macOS 26; nobody has run it, which would need root.
INSTALL_ACCOUNT_HINT_rcd = echo "      pw useradd $(HALOSTAT_USER) -d /nonexistent -s /usr/sbin/nologin" >&2
INSTALL_ACCOUNT_HINT_systemd = echo "      useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin $(HALOSTAT_USER)" >&2
# Alpine's useradd is in the shadow package, which a base install does
# not have; busybox's adduser is always there.
INSTALL_ACCOUNT_HINT_openrc = echo "      adduser -S -D -H -h /nonexistent -s /sbin/nologin $(HALOSTAT_USER)" >&2
INSTALL_ACCOUNT_HINT_sysvinit = $(INSTALL_ACCOUNT_HINT_systemd)
INSTALL_ACCOUNT_HINT_darwin = echo "      sysadminctl -addUser $(HALOSTAT_USER) -UID <an unused UID below 500> -shell /usr/bin/false -home /var/empty" >&2; \
	echo "      (dscl . -list /Users UniqueID lists the UIDs already taken)" >&2

# The service directory is checked for writability only where something
# is going to be written to it. On a Mac SERVICEDIR still resolves to
# /etc/systemd/system, whose parent does not exist, so checking it there
# would refuse an install over a directory it never uses.
INSTALL_SERVICEDIR_rcd = "$(SERVICEDIR)"
INSTALL_SERVICEDIR_systemd = "$(SERVICEDIR)"
INSTALL_SERVICEDIR_openrc = "$(SERVICEDIR)"
INSTALL_SERVICEDIR_sysvinit = "$(SERVICEDIR)"
INSTALL_SERVICEDIR_darwin =

# NEAREST_EXISTING sets $$a to $$d, or to the nearest directory above it
# that exists: the one install -d would have to write in to make $$d.
#
# The checks used to ask whether the directory or its parent was
# writable, and stop there. On a FreeBSD host with no packages there is
# nothing at all under /usr/local -- no bin, no etc, no etc/rc.d -- so
# neither existed, and `make install` run as root refused with "cannot
# write /usr/local/etc/halostat — run make install as root". The same
# check passing was no better: /usr/local writable meant /usr/local/bin
# was assumed to exist, and `install -m 0755 bin/halostat-node
# /usr/local/bin/halostat-node` then failed with "No such file or
# directory". Both were seen in a fresh 14.5-RELEASE jail (DIVERGENCE
# 5.625). The directories are now made before anything is put in them.
NEAREST_EXISTING = a="$$d"; \
	while [ ! -e "$$a" ] && [ "$$a" != "/" ] && [ "$$a" != "." ]; do a=`dirname "$$a"`; done

INSTALL_SERVICE_CHECK_rcd = d="$(SERVICEDIR)"; $(NEAREST_EXISTING); \
	test -w "$$a" || { \
		echo "cannot write $(SERVICEDIR) — run as root, or set SERVICEDIR" >&2; exit 1; }
INSTALL_SERVICE_CHECK_systemd = $(INSTALL_SERVICE_CHECK_rcd)
INSTALL_SERVICE_CHECK_openrc = $(INSTALL_SERVICE_CHECK_rcd)
INSTALL_SERVICE_CHECK_sysvinit = $(INSTALL_SERVICE_CHECK_rcd)
INSTALL_SERVICE_CHECK_darwin = true

INSTALL_SERVICE_rcd = install -d -m 0755 "$(SERVICEDIR)" || exit 1; \
	for f in contrib/rc.d/*; do \
		echo "  $(SERVICEDIR)/`basename $$f`"; \
		install -m 0555 $$f $(SERVICEDIR)/`basename $$f` || exit 1; \
	done
INSTALL_SERVICE_systemd = install -d -m 0755 "$(SERVICEDIR)" || exit 1; \
	for f in contrib/systemd/*.service contrib/systemd/*.timer; do \
		echo "  $(SERVICEDIR)/`basename $$f`"; \
		install -m 0644 $$f $(SERVICEDIR)/`basename $$f` || exit 1; \
	done; \
	echo "  run systemctl daemon-reload before enabling anything"
# OpenRC and sysvinit get the node's script only: contrib/ has none for
# the hub, the API or a periodic highstate on either (issue 812 asked for
# the node, and a periodic highstate is a cron line). Saying so is the
# honest version of installing nothing for them.
INSTALL_SERVICE_openrc = install -d -m 0755 "$(SERVICEDIR)" || exit 1; \
	echo "  $(SERVICEDIR)/halostat-node"; \
	install -m 0755 contrib/openrc/halostat-node "$(SERVICEDIR)/halostat-node" || exit 1; \
	echo "  enable it with: rc-update add halostat-node default"; \
	echo "  no OpenRC script ships for halostat-hub or halostat-api; a periodic highstate is a cron line (handbook chapter 16)"
INSTALL_SERVICE_sysvinit = install -d -m 0755 "$(SERVICEDIR)" || exit 1; \
	echo "  $(SERVICEDIR)/halostat-node"; \
	install -m 0755 contrib/sysvinit/halostat-node "$(SERVICEDIR)/halostat-node" || exit 1; \
	echo "  enable it with: update-rc.d halostat-node defaults"; \
	echo "  no sysvinit script ships for halostat-hub or halostat-api; a periodic highstate is a cron line (handbook chapter 16)"
INSTALL_SERVICE_darwin = echo "  no service files: macOS runs services under launchd, and halostat ships no launchd job yet."; \
	echo "  run the programs in the foreground, or under a job of your own, for example"; \
	echo "      $(BINDIR)/halostat-node connect --config $(CONFDIR)/node.yaml"; \
	echo "      $(BINDIR)/halostat-hub serve --config $(CONFDIR)/hub.yaml"

INSTALL_SERVICE_SUMMARY_rcd = echo "  service files  $(SERVICEDIR)"
INSTALL_SERVICE_SUMMARY_systemd = $(INSTALL_SERVICE_SUMMARY_rcd)
INSTALL_SERVICE_SUMMARY_openrc = echo "  service files  $(SERVICEDIR)/halostat-node (OpenRC)"
INSTALL_SERVICE_SUMMARY_sysvinit = echo "  service files  $(SERVICEDIR)/halostat-node (sysvinit)"
INSTALL_SERVICE_SUMMARY_darwin = echo "  service files  none (no launchd job is shipped)"

# install puts the binaries, the service files, and the directories in
# place. It writes no configuration: a `make install` that overwrote
# hub.yaml would be one nobody could run twice.
#
# Directories are created owned by HALOSTAT_USER here rather than left to
# first use, because a directory created by running a command as root is
# one the service account cannot use afterwards — and the symptoms name
# neither the directory nor the account. See DIVERGENCE 5.20.
#
# Except the configuration root and pki_dir, which are root's (DIVERGENCE
# 5.852). The node runs as root and trusts what is in them: node.yaml, the
# executables in grains.d, and its own keys in pki/node. A directory the
# service account owns is one whose entries it can replace, so with both
# owned by HALOSTAT_USER the hub's account could make the node on the same
# host run anything as root. The hub gets pki/hub, the one place it writes.
# install -d leaves an existing directory's owner alone unless -o is
# given (FreeBSD 15.1), so the root owner is passed explicitly: running
# this again is what corrects a host installed before.
# Deliberately does not depend on `build`, so that the build never runs
# as root: that leaves root-owned binaries in bin/ and a root-owned Go
# build cache, both of which obstruct the next ordinary build. Depending
# on how sudo is set up it can also trip git's dubious-ownership check on
# a work tree owned by someone else, which surfaces as `error obtaining
# VCS status: exit status 128` and names neither git nor sudo. Build as
# yourself, install as root.
install: make-supports-bang
	@for b in $(BINARIES); do \
		test -x bin/$$b || { \
			echo "bin/$$b is missing. Run 'make build' as yourself first:" >&2; \
			echo "  install does not build, so that the build never runs as root." >&2; \
			exit 1; }; \
	done
	@ref=""; for b in $(BINARIES); do ref=bin/$$b; break; done; \
	if [ -n "`find . -name '*.go' -newer $$ref -print 2>/dev/null | head -1`" ]; then \
		echo "  ! bin/ is older than the source; 'make build' first if that is not deliberate" >&2; \
	fi
	@for d in "$(BINDIR)" "$(CONFDIR)" $(INSTALL_SERVICEDIR_$(INSTALL_KIND)); do \
		$(NEAREST_EXISTING); \
		test -w "$$a" || { \
			echo "cannot write $$d — run make install as root, or point BINDIR," >&2; \
			echo "CONFDIR, STATEDIR, CACHEDIR, NODESTATEDIR, NODECACHEDIR, LOGDIR and SERVICEDIR somewhere writable" >&2; \
			exit 1; }; \
	done
	@echo "installing for $(INSTALL_OS)"
	@install -d -m 0755 "$(BINDIR)"
	@for b in $(BINARIES); do \
		echo "  $(BINDIR)/$$b"; \
		install -m 0755 bin/$$b $(BINDIR)/$$b || exit 1; \
	done
	@if id $(HALOSTAT_USER) >/dev/null 2>&1; then \
		owner="-o $(HALOSTAT_USER)"; \
	else \
		owner=""; \
		echo "  ! the $(HALOSTAT_USER) account does not exist; directories are left owned by root" >&2; \
		echo "  ! the hub and the API cannot use them until it does. Create it, then run this again:" >&2; \
		$(INSTALL_ACCOUNT_HINT_$(INSTALL_KIND)); \
	fi; \
	if [ "`id -u`" = 0 ]; then rootowner="-o 0 -g 0"; else rootowner=""; fi; \
	for d in "$(CONFDIR) 0755 root" "$(CONFDIR)/pki 0755 root" "$(CONFDIR)/pki/hub 0700 service" \
		"$(STATEDIR) 0700 service" "$(CACHEDIR) 0700 service" "$(LOGDIR) 0750 service" \
		"$(NODESTATEDIR) 0700 root" "$(NODECACHEDIR) 0700 root"; do \
		set -- $$d; \
		echo "  $$1"; \
		if [ "$$3" = root ]; then o="$$rootowner"; else o="$$owner"; fi; \
		install -d $$o -m $$2 $$1 || exit 1; \
		if [ "$$3" = root ] && [ -n "$$o" ] && [ -z "`find $$1 -maxdepth 0 -user 0 2>/dev/null`" ]; then \
			echo "  ! $$1 is not owned by root and install did not say so" >&2; \
			echo "  ! the node, which runs as root, trusts what is in it" >&2; \
			exit 1; \
		fi; \
		if [ "$$3" = service ] && [ -n "$$o" ] && [ -z "`find $$1 -maxdepth 0 -user $(HALOSTAT_USER) 2>/dev/null`" ]; then \
			echo "  ! $$1 is not owned by $(HALOSTAT_USER) and install did not say so" >&2; \
			echo "  ! the hub and the API cannot use it; run this as root" >&2; \
			exit 1; \
		fi; \
	done
	@$(MAKE) install-service
	@$(MAKE) install-man
	@echo
	@echo "installed. Nothing was started and no configuration was written."
	@echo "  configuration  $(CONFDIR)/{hub,node,api}.yaml — contrib/examples has one of each"
	@$(INSTALL_SERVICE_SUMMARY_$(INSTALL_KIND))
	@echo "  manual pages   $(MANDIR)"

# install-man puts the manual pages in place.
#
# Overwritten like the service files: picking up a correction is the
# reason to run it. Not fatal if the directory cannot be written --
# a machine with no man hierarchy, or an install into a prefix that has
# none, should still get working binaries. It says so rather than
# failing, because "make install failed" over a manual page is a worse
# outcome than a node without one.
#
# A MANDIR that does not exist yet is not an unwritable one. Staging into
# a fresh directory (MANDIR=/tmp/stage/man8, the usual way to check what an
# install would put where) has neither MANDIR nor its parent to test, and
# the writable test alone read that as "cannot write", said so on stderr,
# and exited 0 with nothing installed (issue 309). The last clause makes
# the directory when nothing is there; an existing directory that is not
# writable still warns, because mkdir -p succeeds on one that exists and so
# is only tried when nothing does.
#
# internal/docsaudit holds these pages to the binaries' own dispatch
# switches, so a command cannot ship without one.
install-man: make-supports-bang
	@p=`dirname "$(MANDIR)"`; \
	if test -w "$(MANDIR)" 2>/dev/null || test -w "$$p" || \
		{ ! test -e "$(MANDIR)" && mkdir -p "$(MANDIR)" 2>/dev/null; }; then \
		install -d -m 0755 "$(MANDIR)" || exit 1; \
		for b in $(BINARIES); do \
			echo "  $(MANDIR)/$$b.8"; \
			install -m 0644 contrib/man/$$b.8 "$(MANDIR)/$$b.8" || exit 1; \
		done; \
		for sec in 5 7; do \
			for f in contrib/man/*.$$sec; do \
				test -f "$$f" || continue; \
				install -d -m 0755 "$(MANDIR)/../man$$sec" || exit 1; \
				echo "  $(MANDIR)/../man$$sec/`basename $$f`"; \
				install -m 0644 "$$f" "$(MANDIR)/../man$$sec/" || exit 1; \
			done; \
		done; \
	else \
		echo "  ! cannot write $(MANDIR); the manual pages were not installed" >&2; \
		echo "  ! set MANDIR, or install contrib/man/*.8 by hand" >&2; \
	fi

# install-service puts the platform's own service files in place. They
# are overwritten: picking up a fix to them is the reason to run this.
# The commands are the INSTALL_SERVICE_* variables above, one per
# INSTALL_KIND; on macOS it installs nothing and says how to run the
# programs instead.
install-service: make-supports-bang
	@$(INSTALL_SERVICE_CHECK_$(INSTALL_KIND))
	@$(INSTALL_SERVICE_$(INSTALL_KIND))

# install-fips is the parallel artifact set of SPEC 27.4, for a host that
# is deploying it. The drop-ins are not installed automatically: on
# systemd they change what the unit runs, which is a decision.
install-fips: make-supports-bang
	@for b in $(BINARIES); do \
		test -x bin/$$b-fips || { \
			echo "bin/$$b-fips is missing. Run 'make fips' as yourself first." >&2; \
			exit 1; }; \
	done
	@d="$(BINDIR)"; $(NEAREST_EXISTING); test -w "$$a" || { \
		echo "cannot write $(BINDIR) — run as root, or set BINDIR" >&2; exit 1; }
	@install -d -m 0755 "$(BINDIR)"
	@for b in $(BINARIES); do \
		echo "  $(BINDIR)/$$b-fips"; \
		install -m 0755 bin/$$b-fips $(BINDIR)/$$b-fips || exit 1; \
	done
	@echo "installed. contrib/systemd/fips/ holds the drop-ins; on a BSD set"
	@echo "  halostat_hub_fips=YES (and _node, _api, _highstate) in rc.conf"

clean:
	rm -rf bin dist build cover.out

# ---- git hooks ----
#
# Git does not version .git/hooks, so the hooks live in .githooks and this
# points git at them. Run it once per clone.
#
# There is one: pre-push runs `ledger cites --require`, which prints every
# ledger reference the branch adds beside the heading it names and refuses the
# push until the list is acknowledged (DIVERGENCE 5.677.1). It is a no-op on a
# branch that adds none.
#
# `--unset` rather than pointing back at .git/hooks, because that is the
# default and writing it down would freeze it.
hooks:
	git config core.hooksPath .githooks
	@echo "core.hooksPath -> .githooks; pre-push now runs 'ledger cites --require'"
	@echo "a push can still skip it with --no-verify, which leaves no trace"

hooks-off:
	git config --unset core.hooksPath
	@echo "core.hooksPath unset; git is back to .git/hooks" 

# ---- SPEC section 31's differential gate ----
#
# The same state tree compiled by halostat and by Salt, compared. SPEC 31
# names it the primary correctness gate, on the reasoning that no amount
# of unit testing establishes that an existing tree means the same thing
# under a reimplementation -- only the reference implementation can say
# that.
#
# It has always skipped where Salt is absent, which is every machine this
# project is developed on, so the primary correctness gate has been green
# by not running. `make test` still skips it, because a developer without
# Docker should not be blocked; `make saltdiff` is how it actually runs,
# and the container is what makes that a command rather than an
# afternoon.
#
# The image carries Salt's own onedir bundle, pinned, so that the version
# a deviation row names is the version that was run. Only Salt 3008 is
# run (DIVERGENCE 5.774); SALT_VERSION picks another 3008 release once
# its digest is pinned. The bundle is checked
# against a sha256 the Dockerfile pins per version, so a version it has
# no digest for is refused until one is added there (DIVERGENCE 5.403).
SALT_VERSION ?= 3008.3
SALTDIFF_IMAGE ?= halostat-saltdiff:$(SALT_VERSION)

saltdiff-image:
	docker build \
		--build-arg SALT_VERSION=$(SALT_VERSION) \
		-t $(SALTDIFF_IMAGE) contrib/docker/saltdiff

# The two named volumes are the Go build and module caches. Without them
# every run refetches the pinned toolchain, which is most of the wall
# clock and all of the network.
saltdiff: saltdiff-image
	docker run --rm \
		-v "$(CURDIR)":/src \
		-v halostat-gocache:/gocache \
		-v halostat-gomodcache:/gomodcache \
		$(SALTDIFF_IMAGE)

# `make zfscheck` runs the zpool module against a real pool.
#
# ZFS is a kernel module and there is no userspace stand-in, so a
# container cannot host this: it shares the host's kernel, and the
# kernel a developer machine runs — WSL2's, a macOS VM's — has no
# zfs.ko. So this boots a virtual machine that has its own.
#
# It found two defects the first time it ran, both of them in reading
# `zpool list`, and neither reachable from a fixture written by hand:
# scripted mode indents every row under the pool by exactly one tab
# whatever its depth, and prints the logs, cache and spare section
# headers unindented and space-padded, ignoring -H altogether.
#
# The named volume keeps the cloud image and the built disk between
# runs. The first run downloads about 600MB; later ones take under a
# minute. --device /dev/kvm is what makes that true: without it qemu
# emulates the processor and the run takes about twenty times as long,
# which the script says out loud rather than merely being slow.
ZFSCHECK_IMAGE ?= halostat-zfscheck:24.04

zfscheck-image:
	docker build -t $(ZFSCHECK_IMAGE) contrib/vm/zfs

zfscheck: zfscheck-image
	docker run --rm --privileged \
		$$(test -e /dev/kvm && echo --device /dev/kvm) \
		-v "$(CURDIR)":/src \
		-v halostat-zfsvm:/vm \
		$(ZFSCHECK_IMAGE)

# `make fleetcheck` drives the Debian row against the real tools.
#
# dpkg, debconf, pkgrepo and timezone change a machine as root and
# reach their subsystems by running another program. Their tests
# supplied that program's output, written from a manual page, so what
# they established is that the parser reads what the author believed --
# which is the defect 5.31 cost a firewall and 5.33 now records per
# module.
#
# This image is a real Debian with the real tools, and the run is
# destructive on purpose: it holds a package, writes the debconf
# database, adds and removes an apt repository, and relinks
# /etc/localtime. That is acceptable because the machine is thrown away
# and is exactly what a fixture cannot establish.
#
# It reaches no network. Everything it needs -- a .deb, a local apt
# repository, the zone files -- is baked in at build time, and run.sh
# asserts that before it starts. A gate that depends on somebody else's
# mirror goes red for reasons unrelated to the change, and a gate people
# learn to ignore is worse than no gate.
#
# Not part of `make check` and not a pull request gate, for the same
# reason zfscheck is not: it needs Docker, it takes minutes, and its
# failures are worth a person reading rather than a merge button going
# grey. CI runs it nightly.
FLEETCHECK_IMAGE ?= halostat-fleet:bookworm

fleetcheck-image:
	docker build -t $(FLEETCHECK_IMAGE) contrib/docker/fleet

# The test command is contrib/docker/fleet/run.sh's, not this recipe's.
# It used to be here, and the script ended by exec'ing whatever the
# recipe passed: the run happened and nothing checked that the Debian
# tests in it had not all skipped, which is the one failure a leg like
# this has. The script now runs the suite and holds it to a list of tests
# that must have passed, the way the rpm legs have since 5.178, and it
# refuses an argument so that this recipe cannot drift back into being a
# second way to start it.
fleetcheck: fleetcheck-image
	docker run --rm --network none \
		-v "$(CURDIR)":/src -w /src \
		-v halostat-gocache:/gocache -v halostat-gomodcache:/gomodcache \
		$(FLEETCHECK_IMAGE)

# `make fleetcheck-rocky9`, `fleetcheck-alma8` and `fleetcheck-leap16`
# drive the RHEL and SUSE rows the way `fleetcheck` drives Debian's.
#
# rpm, chattr, authselect, dnf_module and the dnf and zypper `pkg`
# providers were written on throwaway lab hosts and driven there by hand
# (DIVERGENCE 5.172-5.176). These make that repeatable: the real
# distribution's userland in a container, the real tools, destructive on
# purpose, thrown away afterwards. contrib/docker/fleet-rpm/run.sh picks
# the tests by distribution and fails the run when one that should have
# run skipped, which is the only way a leg like this is worth anything.
#
# Two deliberate differences from `fleetcheck`, both written down rather
# than hidden:
#
#   - **The network.** `fleetcheck` runs `--network none`; these cannot.
#     dnf and zypper install and remove real packages from the real
#     mirrors, so a mirror outage can turn a run red. That is the cost of
#     driving the package manager instead of a copy of it.
#   - **CAP_LINUX_IMMUTABLE.** Docker drops it by default, and `chattr +i`
#     and `+a` are exactly what that capability governs. It is added
#     alone rather than with --privileged, which would hand the container
#     the runner's devices for the sake of one capability.
#
# Like `fleetcheck`, not part of `make check`: each needs Docker and a
# network, and takes minutes. fleet.yml runs all three.
FLEETCHECK_RPM_DIR = contrib/docker/fleet-rpm

fleetcheck-rocky9:
	docker build --build-arg BASE=rockylinux/rockylinux:9@sha256:8101994123cf3d0a8fee517bee7f39e555c7d92bd2d9eb3303cc988a0eeed00f \
		-f $(FLEETCHECK_RPM_DIR)/Dockerfile.el -t halostat-fleet-rpm:rocky9 $(FLEETCHECK_RPM_DIR)
	docker run --rm --cap-add LINUX_IMMUTABLE \
		-v "$(CURDIR)":/src -v halostat-gocache:/gocache \
		halostat-fleet-rpm:rocky9

fleetcheck-alma8:
	docker build --build-arg BASE=almalinux:8@sha256:2d0f2eb2a83cc09dbc2eb92fade4dbe8f709628149e81aa00aec70630406603b \
		-f $(FLEETCHECK_RPM_DIR)/Dockerfile.el -t halostat-fleet-rpm:alma8 $(FLEETCHECK_RPM_DIR)
	docker run --rm --cap-add LINUX_IMMUTABLE \
		-v "$(CURDIR)":/src -v halostat-gocache:/gocache \
		halostat-fleet-rpm:alma8

fleetcheck-leap16:
	docker build \
		-f $(FLEETCHECK_RPM_DIR)/Dockerfile.suse -t halostat-fleet-rpm:leap16 $(FLEETCHECK_RPM_DIR)
	docker run --rm --cap-add LINUX_IMMUTABLE \
		-v "$(CURDIR)":/src -v halostat-gocache:/gocache \
		halostat-fleet-rpm:leap16

# `make racecheck` is the `race` leg for a host that has no C compiler.
#
# **If your host has one, run `make race` instead.** FreeBSD and macOS
# have clang in base and Linux has gcc, so this target is not for them:
# it is slower, it needs Docker, and it answers exactly the same
# question. `make check` already includes `race`, and it has been run on
# FreeBSD and on Ubuntu Linux.
#
# It exists because of Windows. `race` sets CGO_ENABLED=1 on purpose --
# the detector is unavailable with cgo off, and a target that quietly
# ran without it would report nothing it had not first made true -- and
# Windows ships no compiler, so `make check` could not complete there at
# all. That is the whole of the gap this fills, on the platform that has
# found four cross-platform defects so far.
#
# `racecheck` is not part of `check`. `check` has to work on a machine
# with no network and no Docker, which is the same machine a release is
# built on with GOPROXY=off; a host with a compiler should run `make
# race` directly and get the same answer faster.
#
# The two named volumes are the same Go build and module caches
# `saltdiff` uses. Without them every run refetches the pinned
# toolchain.
RACECHECK_IMAGE ?= halostat-race:1.25

racecheck-image:
	docker build -t $(RACECHECK_IMAGE) contrib/docker/race

racecheck: racecheck-image
	docker run --rm \
		-v "$(CURDIR)":/src \
		-v halostat-gocache:/gocache \
		-v halostat-gomodcache:/gomodcache \
		-w /src \
		$(RACECHECK_IMAGE)


# ---- The Vultr lab, SPEC 27.1's platforms that nothing here runs ----
#
# Seven Linux distributions this estate has no machine for -- the RHEL
# family, Alpine, openSUSE, and the Debian and Ubuntu releases the single
# ubuntu-24.04 runner does not cover. contrib/tofu/distros.tf says what
# each row is for; contrib/tofu/README.md says what a run costs and what
# it cannot do.
#
# They are **ephemeral**. `lab-up` raises them, `lab-test` drives them,
# `lab-down` destroys them, and nothing is meant to survive between
# sessions. `lab-down` is the important one: an instance nobody destroys
# bills at its plan's monthly cap forever.
TOFU      ?= tofu
TOFU_DIR   = contrib/tofu
LAB        = $(TOFU_DIR)/lab.sh

# Where the API token may live, when it is not already in the
# environment.
#
# **Outside the repository, deliberately.** A `.env` at the root would be
# the obvious place and is the wrong one: it is the filename `git add -A`
# sweeps up, and a token in a git worktree is a token one careless commit
# from being published. `*.tfvars` is ignored tree-wide and would at
# least be safe from that, but it would make the key a tofu *variable* --
# visible in a saved plan file and in `tofu console` -- and would not
# help `vultr-cli`, which reads the environment.
#
# A file under $HOME serves both, cannot be committed from here, and
# keeps versions.tf's claim true: the token lives in exactly one place,
# and nothing in this repository can carry it.
#
# Format is one `KEY=value` per line, as `sh` would read it:
#
#	VULTR_API_KEY=...
#
# The environment always wins, so an exported key needs no file at all.
LAB_ENV ?= $(HOME)/.config/halostat/lab.env

# Load it if the environment has no key, then insist on one either way.
# Used inside a single chained recipe, since each recipe line is its own
# shell and an export in one does not reach the next.
LAB_LOAD_KEY = if [ -z "$$VULTR_API_KEY" ] && [ -r "$(LAB_ENV)" ]; then \
		. "$(LAB_ENV)"; export VULTR_API_KEY; \
	fi; \
	test -n "$$VULTR_API_KEY" || { \
		echo "VULTR_API_KEY is not set, and $(LAB_ENV) does not supply it." >&2; \
		echo "  Export it, or put VULTR_API_KEY=... in that file (chmod 600)." >&2; \
		exit 1; \
	}

# The address SSH is opened to. Vultr's firewall needs a CIDR, and the
# one that should be in it is wherever this command is being run from --
# not a value committed to a file, which is why variables.tf has no
# default for it. Override for a fixed address:
#
#	make lab-up LAB_SSH_CIDR=203.0.113.7/32
#
# Left empty here and worked out inside the recipes rather than with
# `!=`. `!=` is evaluated when the Makefile is *parsed*, so this would
# call out to a public address service on every `make build`; and
# `$(shell ...)` is not an option at all, because BSD make has none and
# this project is developed on FreeBSD -- it would expand to nothing and
# open the firewall to "/32".
LAB_SSH_CIDR ?=

# The rows to raise. Empty means every row of the matrix:
#
#	make lab-up LAB_DISTROS='["rocky9","alpine"]'
LAB_DISTROS ?= []

# Whether the instances may reach each other's hub port (4510), for a run
# with a hub on one row and nodes on others. Off, the only thing open is
# SSH from LAB_SSH_CIDR; on, the hub port is open between this run's own
# instances as well, and still to nothing else (contrib/tofu/main.tf):
#
#	make lab-up LAB_OPEN_HUB_PORT=true LAB_DISTROS='["freebsd15","ubuntu2604"]'
#
# Give it to lab-repair as well, as LAB_DISTROS: a repair applies the
# configuration again, and one without it closes the port.
LAB_OPEN_HUB_PORT ?= false

# Further ports between the instances only, opened the way the hub port is
# (contrib/tofu/variables.tf says what each run used them for): 22 for an
# agentless run whose hub ssh's to another row, a mail or directory port for
# a client on one row and its server on another:
#
#	make lab-up LAB_OPEN_HUB_PORT=true LAB_INTERNAL_PORTS='[22,2525]'
#
# Give it to lab-repair as well, for the same reason as the hub port.
LAB_INTERNAL_PORTS ?= []

# Rows that boot the operator's own user-data instead of the lab bootstrap,
# for a run of cloud-init itself (a row name to a file; Linux rows only):
#
#	make lab-up LAB_USER_DATA='{ubuntu2204="/path/to/user-data.sh"}'
#
# Pass it on every apply while the row exists, lab-repair included: an apply
# without it would replace that row with a lab bootstrap host.
LAB_USER_DATA ?= {}

lab-distros:
	@echo "rows of the matrix in $(TOFU_DIR)/distros.tf:"
	@grep -oE '^    [a-z0-9]+ = \{' $(TOFU_DIR)/distros.tf | sed 's/ *= *{//;s/^ */  /'

# A plan, which is also the only offline-ish check that the OS names in
# distros.tf still resolve: the data sources query the real catalogue.
lab-plan:
	@set -e; \
	$(LAB_LOAD_KEY); \
	cidr=`$(MAKE) -s lab-cidr LAB_SSH_CIDR="$(LAB_SSH_CIDR)"`; \
	echo "opening SSH to $$cidr"; \
	$(TOFU) -chdir=$(TOFU_DIR) init -input=false; \
	$(TOFU) -chdir=$(TOFU_DIR) plan -input=false \
		-var "allowed_ssh_cidrs=[\"$$cidr\"]" \
		-var 'distros=$(LAB_DISTROS)' \
		-var 'open_hub_port=$(LAB_OPEN_HUB_PORT)' \
		-var 'internal_ports=$(LAB_INTERNAL_PORTS)' \
		-var 'user_data_files=$(LAB_USER_DATA)'

lab-up:
	@set -e; \
	$(LAB_LOAD_KEY); \
	cidr=`$(MAKE) -s lab-cidr LAB_SSH_CIDR="$(LAB_SSH_CIDR)"`; \
	echo "opening SSH to $$cidr"; \
	$(TOFU) -chdir=$(TOFU_DIR) init -input=false; \
	$(TOFU) -chdir=$(TOFU_DIR) apply -input=false -auto-approve \
		-var "allowed_ssh_cidrs=[\"$$cidr\"]" \
		-var 'distros=$(LAB_DISTROS)' \
		-var 'open_hub_port=$(LAB_OPEN_HUB_PORT)' \
		-var 'internal_ports=$(LAB_INTERNAL_PORTS)' \
		-var 'user_data_files=$(LAB_USER_DATA)'
	@echo
	@echo "instances are booting; 'make lab-wait' blocks until they have provisioned."
	@echo "REMEMBER: 'make lab-down' when you are finished, or they bill until you do."

# The operator's current public address, or whatever LAB_SSH_CIDR said.
# Its own target so that lab-up and lab-plan cannot drift apart, and so
# the failure when the address cannot be worked out is one message in one
# place rather than a firewall rule quietly built from an empty string.
lab-cidr:
	@if [ -n "$(LAB_SSH_CIDR)" ]; then \
		echo "$(LAB_SSH_CIDR)"; \
	else \
		ip=`curl -fsS https://api.ipify.org 2>/dev/null || true`; \
		if [ -z "$$ip" ]; then \
			echo "your public address could not be determined; pass LAB_SSH_CIDR=a.b.c.d/32" >&2; \
			exit 1; \
		fi; \
		echo "$$ip/32"; \
	fi

# Destroy has to pass the variables too, because variable validation runs
# on a destroy as well and `allowed_ssh_cidrs` refuses an empty list.
#
# The address below is from TEST-NET-3, the documentation range, and is
# deliberately not the operator's. Nothing is created by a destroy, so
# the value never builds a rule -- and a destroy must not depend on
# working out a public address, because the run that most needs to
# succeed is the one cleaning up after something already went wrong.
#
# It also forgets the host keys lab.sh recorded (`.known_hosts`, 5.491).
# They are the lab's trust on first use, and a key outliving its instance
# is worth nothing but a refusal: Vultr hands addresses out again, and a
# reused one with a new key is met with ssh's "REMOTE HOST IDENTIFICATION
# HAS CHANGED" (that is ssh's documented failure; this lab was not seen to
# hit it). Only after a destroy that succeeded (`set -e`): a half-destroyed
# lab keeps the keys of what is still running.
lab-down:
	@set -e; \
	$(LAB_LOAD_KEY); \
	LAB_TOFU="$(TOFU)" LAB_TOFU_DIR="$(TOFU_DIR)" sh contrib/tofu/lab.sh detach-volumes; \
	$(TOFU) -chdir=$(TOFU_DIR) destroy -input=false -auto-approve \
		-var "allowed_ssh_cidrs=[\"203.0.113.1/32\"]" \
		-var 'distros=$(LAB_DISTROS)'; \
	rm -f $(TOFU_DIR)/.known_hosts

# Converge a lab that a failed apply left half-finished.
#
# The failure this exists for: Vultr's API returns 404 from
# `GET /instances/<id>/backup-schedule` for an instance it has just
# created, and the provider calls that unconditionally in Read, right
# after Create. The apply stops, the instance is marked tainted, and the
# outputs that read every instance's address are never written -- so the
# machines are running and billing and `lab.sh` cannot address them.
#
# The instance is usually healthy; ours was answering SSH and running its
# bootstrap minutes later. So this untaints rather than letting the next
# apply destroy and rebuild it, then applies to converge and write the
# outputs. Health is not taken on trust either way: `wait` and `test`
# both refuse a host with no ready file.
#
# If an instance really is broken, `make lab-down` and start again.
lab-repair:
	@set -e; \
	$(LAB_LOAD_KEY); \
	$(LAB) untaint; \
	cidr=`$(MAKE) -s lab-cidr LAB_SSH_CIDR="$(LAB_SSH_CIDR)"`; \
	echo "converging with SSH open to $$cidr"; \
	$(TOFU) -chdir=$(TOFU_DIR) apply -input=false -auto-approve \
		-var "allowed_ssh_cidrs=[\"$$cidr\"]" \
		-var 'distros=$(LAB_DISTROS)' \
		-var 'open_hub_port=$(LAB_OPEN_HUB_PORT)' \
		-var 'internal_ports=$(LAB_INTERNAL_PORTS)' \
		-var 'user_data_files=$(LAB_USER_DATA)'

lab-hosts:
	@$(LAB) hosts $(DISTRO)

lab-wait:
	@$(LAB) wait $(DISTRO)

lab-facts:
	@$(LAB) facts $(DISTRO)

# Build, unit suite and live suite on every instance. Keeps going after a
# host fails and names the ones that did.
lab-test:
	@$(LAB) test $(DISTRO)

# make lab-ssh DISTRO=rocky9
lab-ssh:
	@test -n "$(DISTRO)" || { echo "usage: make lab-ssh DISTRO=<name>; 'make lab-distros' lists them" >&2; exit 1; }
	@$(LAB) ssh $(DISTRO)

# The Windows rows of SPEC 31's integration matrix: a Linux hub host, one
# node each on Windows Server 2019, 2022 and 2025, and a Linux control
# node, on AWS, driven through the lab's own mailbox rather than SSM or
# SSH (contrib/tofu/windows-lab/README.md says why). Run by hand once per
# release, in this order, and always as far as winlab-down: the lab bills
# until then. Credentials come from AWS_PROFILE.
#
#	make winlab-up winlab-build winlab-wait winlab-run winlab-break
#	make winlab-down winlab-check
WINLAB = sh contrib/tofu/windows-lab/lab.sh

winlab-up:
	@$(WINLAB) up

winlab-build: make-supports-bang
	@$(WINLAB) build

winlab-wait:
	@$(WINLAB) wait

winlab-run:
	@$(WINLAB) run

# The scenario with the reaction refused by the hub's policy. It has to
# fail, and this target fails if it does not.
winlab-break:
	@if $(WINLAB) run reactor; then \
		echo "the run with the reaction refused passed, so the scenario cannot see a refused reaction" >&2; exit 1; \
	else echo "the broken run failed, as it must; its reason is above"; fi

winlab-down:
	@$(WINLAB) down

winlab-check:
	@$(WINLAB) check
