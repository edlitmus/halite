package doctor

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/repotree"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := repotree.Root()
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// all is every check this package offers, built with inputs that make
// each one runnable. The guards below read it rather than a hand-kept
// list, so a check that is added and not wired here is a check the
// guards do not see — which is the failure they exist to prevent.
func all(t *testing.T) []Check {
	t.Helper()
	kernel := false
	return []Check{
		ConfigValidity("/etc/halostat/node.yaml", nil, nil, Running{Known: true, Same: true, Basis: "the record"}),
		ClockSkew(time.Second, nil, time.Minute),
		CertificateExpiry(map[string]Expected{
			"node": {
				Cert:       &x509.Certificate{NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)},
				WarnWithin: 14 * 24 * time.Hour,
			},
		}, time.Now()),
		Connectivity("hub.example:4506", func(context.Context) (string, time.Duration, error) {
			return "halostat-hub ok", time.Millisecond, nil
		}),
		FileServerReachable("local roots", []string{"/srv/halostat"}, nil),
		PillarCompiles(nil, 3),
		Quiesce(QuiesceState{}),
		DiskFree(map[string]FreeSpace{"/var/lib/halostat": {Free: 100 << 30}}, 1<<30, 128<<20),
		QueueDepths(map[string]QueueDepth{"reactor": {Depth: 1, Limit: 10000}}),
		ExtensionSignatures(true, []ExtensionTrust{{Name: "ext", Signed: true}}),
		ModuleVerification([]ModuleTrust{{Module: "pkg", Demonstrated: true, Root: true}}),
		EvidenceChain(EvidenceState{
			Enabled:  true,
			Dir:      "/var/lib/halostat/evidence",
			Segments: 1,
			Last:     &EvidenceRecord{Seq: 12, Kind: "job.accepted", TS: "2026-09-23T07:00:00.000000Z"},
		}),
		FIPSConsistency(FIPSState{Kernel: &kernel, Platform: "linux"}),
		RenderIsolation(RenderIsolationState{}),
		StateSignatures(StateSignatureState{Mode: "true", Keys: 1, Now: time.Now()}),
		ServedTreeSignatures(1, nil, false),
		StateDirectories(StateDirState{Dirs: []string{"/var/lib/halostat-node"}}),
	}
}

// Every check SPEC 26.4 names exists, and nothing exists that it does
// not name.
//
// The sentence is the specification's own list, and matching it is the
// point: a check named there and not built is a diagnostic an operator
// is entitled to and does not have. That was the whole of this package
// until it existed — SPEC 27.4 gives the FIPS mismatch warning to
// `doctor`, and `doctor` was one mention of the word in a comment.
func TestEveryCheckTheSpecNamesExists(t *testing.T) {
	inSpec := specChecks(t)
	if len(inSpec) < 5 {
		t.Fatalf("read %d checks out of SPEC 26.4; the sentence's shape has changed: %v",
			len(inSpec), inSpec)
	}
	built := map[string]bool{}
	for _, name := range Names(all(t)) {
		built[strings.ToLower(name)] = true
	}
	for _, name := range inSpec {
		if !built[strings.ToLower(name)] {
			t.Errorf("SPEC 26.4 names %q and this package has no such check", name)
		}
	}
	seen := map[string]bool{}
	for _, name := range inSpec {
		seen[strings.ToLower(name)] = true
	}
	for name := range built {
		if !seen[name] {
			t.Errorf("%q is a check here and SPEC 26.4 does not name it; either the "+
				"wording drifted or the specification needs it adding", name)
		}
	}
	t.Logf("SPEC 26.4 names %d checks: %v", len(inSpec), inSpec)
}

// Every check that can report anything but a pass carries a remediation
// line.
//
// SPEC 26.4 asks for "a pass or fail per check with a remediation
// line", and the remedy is the whole difference between this and
// reading the grains: a check that says a certificate expires in three
// days and stops has moved the problem rather than answered it.
//
// Driven through every status each check can produce rather than
// through the happy path, because the happy path is the one case that
// needs no remedy.
func TestEveryFindingCarriesARemedy(t *testing.T) {
	for _, res := range everyOutcome(t) {
		if res.Status == Pass {
			continue
		}
		if strings.TrimSpace(res.Remedy) == "" {
			t.Errorf("%s reported %s with no remediation line: %q",
				res.Name, res.Status, res.Detail)
		}
		if strings.TrimSpace(res.Detail) == "" {
			t.Errorf("%s reported %s with no detail; \"warn\" on its own is not an answer",
				res.Name, res.Status)
		}
	}
}

// And a pass says what it found, rather than only that it passed.
func TestAPassSaysWhatItFound(t *testing.T) {
	for _, c := range all(t) {
		res := c.Run(context.Background())
		if res.Status != Pass {
			continue
		}
		if strings.TrimSpace(res.Detail) == "" {
			t.Errorf("%s passed with no detail; \"expires in 71 days\" is the answer and "+
				"\"pass\" is not", c.Name)
		}
	}
}

// everyOutcome drives each check through the states it can reach.
func everyOutcome(t *testing.T) []Result {
	t.Helper()
	now := time.Now()
	yes, no := true, false
	var checks []Check

	checks = append(checks,
		Quiesce(QuiesceState{By: []string{"its configuration"}}),
		Quiesce(QuiesceState{By: []string{"its configuration", "its pillar's quiesce"}, Allowlist: []string{"test.ping"}}),
		Quiesce(QuiesceState{By: []string{"its pillar"}, RecordErr: errors.New("the record cannot be read")}),
		ConfigValidity("/etc/halostat/node.yaml", errors.New("line 3: bad indent"), nil, Running{}),
		ConfigValidity("/etc/halostat/node.yaml", nil, []string{"tracing"}, Running{}),
		ConfigValidity("/etc/halostat/node.yaml", nil, nil, Running{Known: true, Basis: "the record"}),
		ConfigValidity("/etc/halostat/node.yaml", nil, nil, Running{Basis: "nothing to compare"}),

		CertificateExpiry(nil, now),
		CertificateExpiry(map[string]Expected{
			"node": {
				Cert:       &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(-time.Minute)},
				WarnWithin: 14 * 24 * time.Hour,
			},
		}, now),
		CertificateExpiry(map[string]Expected{
			"node": {
				Cert:       &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(3 * 24 * time.Hour)},
				WarnWithin: 14 * 24 * time.Hour,
			},
		}, now),
		CertificateExpiry(map[string]Expected{
			"node": {
				Cert:       &x509.Certificate{NotBefore: now.Add(time.Hour), NotAfter: now.Add(48 * time.Hour)},
				WarnWithin: time.Hour,
			},
		}, now),

		Connectivity("", nil),
		Connectivity("hub.example:4506", func(context.Context) (string, time.Duration, error) {
			return "", 0, errors.New("connection refused")
		}),

		ClockSkew(0, errors.New("no answer"), time.Minute),
		ClockSkew(5*time.Minute, nil, time.Minute),
		ClockSkew(-5*time.Minute, nil, time.Minute),

		FileServerReachable("the hub", nil, errors.New("403")),
		FileServerReachable("local roots", nil, nil),

		PillarCompiles(errors.New("top.sls: no such file\nsecond line"), 0),

		DiskFree(nil, 1<<30, 1<<20),
		DiskFree(map[string]FreeSpace{"/var/lib/halostat": {Free: 1 << 20}}, 1<<30, 128<<20),
		DiskFree(map[string]FreeSpace{"/var/lib/halostat": {Free: 512 << 20}}, 1<<30, 128<<20),
		DiskFree(map[string]FreeSpace{"/var/lib/halostat": {Err: errors.New("permission denied")}}, 1<<30, 1<<20),

		QueueDepths(nil),
		QueueDepths(map[string]QueueDepth{"reactor": {Depth: 10000, Limit: 10000}}),
		QueueDepths(map[string]QueueDepth{"reactor": {Depth: 6000, Limit: 10000}}),

		ExtensionSignatures(true, nil),
		ExtensionSignatures(true, []ExtensionTrust{{Name: "e", Err: errors.New("bad signature")}}),
		ExtensionSignatures(true, []ExtensionTrust{{Name: "e", Signed: false}}),
		ExtensionSignatures(false, []ExtensionTrust{{Name: "e", Signed: false}}),

		// Every FIPS combination, including both platforms.
		FIPSConsistency(FIPSState{Kernel: nil, Platform: "freebsd"}),
		FIPSConsistency(FIPSState{Kernel: nil, Artifact: true, Module: "v1.0.0", Platform: "freebsd"}),
		FIPSConsistency(FIPSState{Kernel: &yes, Artifact: true, Enabled: true, Module: "v1.0.0", Platform: "linux"}),
		FIPSConsistency(FIPSState{Kernel: &yes, Artifact: true, Enabled: false, Module: "v1.0.0", Platform: "linux"}),
		FIPSConsistency(FIPSState{Kernel: &yes, Platform: "linux"}),
		FIPSConsistency(FIPSState{Kernel: &no, Artifact: true, Enabled: true, Module: "v1.0.0", Platform: "linux"}),
		FIPSConsistency(FIPSState{Kernel: &no, Platform: "linux"}),
		FIPSConsistency(FIPSState{Kernel: &yes, Artifact: true, Enabled: true, Enforced: true, Module: "v1.0.0", Platform: "linux"}),
		FIPSConsistency(FIPSState{Kernel: nil, Artifact: true, Enabled: true, Enforced: true, Module: "v1.0.0", Platform: "freebsd"}),

		ModuleVerification(nil),
		ModuleVerification([]ModuleTrust{{Module: "apparmor", Root: true}, {Module: "pkg", Demonstrated: true, Root: true}}),
		ModuleVerification([]ModuleTrust{{Module: "environ"}, {Module: "pkg", Demonstrated: true, Root: true}}),
		ModuleVerification([]ModuleTrust{{Module: "pkg", Demonstrated: true, Root: true}}),

		// Every branch of the evidence check, including the quiet one:
		// `evidence` on, nothing recording, and a node that looks fine.
		EvidenceChain(EvidenceState{Enabled: false, Dir: "/var/lib/halostat/evidence"}),
		EvidenceChain(EvidenceState{Enabled: true, Dir: "/d", OpenErr: errors.New("permission denied")}),
		EvidenceChain(EvidenceState{Enabled: true, Dir: "/d", ReadErr: errors.New("is a directory")}),
		EvidenceChain(EvidenceState{Enabled: true, Dir: "/d"}),
		EvidenceChain(EvidenceState{Enabled: true, Dir: "/d", Segments: 2,
			Last: &EvidenceRecord{Seq: 9, Kind: "job.result", TS: "2026-09-23T07:00:00.000000Z", Lost: 2}}),

		// Every branch of the state signature checks, both roles.
		StateSignatures(StateSignatureState{Mode: "false"}),
		StateSignatures(StateSignatureState{Mode: "true", RecordErr: errors.New("permission denied")}),
		StateSignatures(StateSignatureState{Mode: "true"}),
		StateSignatures(StateSignatureState{Mode: "warn"}),
		StateSignatures(StateSignatureState{Mode: "warn", Keys: 1, Now: now}),
		StateSignatures(StateSignatureState{Mode: "true", Keys: 1, MaxAge: time.Hour, Now: now,
			Revisions: []StateRevision{{Env: "base", Issued: now.Add(-2 * time.Hour), Signer: "ci"}}}),
		ServedTreeSignatures(0, nil, false),
		ServedTreeSignatures(1, []string{"environment base: _halite holds notes.txt"}, false),
		ServedTreeSignatures(1, nil, true),

		// Every branch of the state directory check.
		StateDirectories(StateDirState{Dirs: []string{"/var/lib/halostat-node", "/var/cache/halostat-node"}}),
		StateDirectories(StateDirState{Dirs: []string{"/var/lib/halostat-node"},
			Problems: []string{"/var/lib/halostat-node is owned by uid 1001, not root or this node's account"}}),
		StateDirectories(StateDirState{Dirs: []string{"/var/lib/halostat-node"}, Pending: "/var/lib/halostat"}),
	)

	var out []Result
	for _, c := range checks {
		out = append(out, c.Run(context.Background()))
	}
	return out
}

// specChecks reads SPEC 26.4's sentence.
func specChecks(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "SPEC.md"))
	if err != nil {
		t.Fatal(err)
	}
	spec := string(b)
	start := strings.Index(spec, "### 26.4 Diagnostics")
	if start < 0 {
		t.Fatal("SPEC.md has no section 26.4; this audit is reading a document it was not written for")
	}
	section := spec[start:]
	if end := strings.Index(section, "\n## "); end > 0 {
		section = section[:end]
	}
	// "... doctor` check A, B, and C, and print a pass or fail ..."
	body := strings.Join(strings.Fields(section), " ")
	open := regexp.MustCompile(`doctor` + "`" + ` check `).FindStringIndex(body)
	if open == nil {
		t.Fatal("SPEC 26.4 no longer lists the checks in the shape this audit reads")
	}
	rest := body[open[1]:]
	end := strings.Index(rest, ", and print a pass or fail")
	if end < 0 {
		t.Fatal("SPEC 26.4's check list no longer ends where this audit expects")
	}
	var out []string
	for _, name := range strings.Split(rest[:end], ",") {
		name = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(name), "and "))
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// A check that is not for this role is not run at all.
//
// "queue depths: skipped, this is a node" on every node run is noise
// rather than information, and a report whose every other line is a
// skip is one an operator stops reading.
func TestAReportOnlyRunsTheChecksForItsRole(t *testing.T) {
	node := Run(context.Background(), RoleNode, all(t))
	hub := Run(context.Background(), RoleHub, all(t))

	has := func(r Report, name string) bool {
		for _, res := range r.Results {
			if res.Name == name {
				return true
			}
		}
		return false
	}
	if has(node, "queue depths") {
		t.Error("a node ran the hub's queue check")
	}
	if has(hub, "connectivity") {
		t.Error("a hub ran the node's connectivity check")
	}
	if has(hub, "extension signatures") {
		t.Error("a hub ran the node's extension check")
	}
	for _, name := range []string{"configuration validity", "FIPS mode consistency", "disk space"} {
		if !has(node, name) || !has(hub, name) {
			t.Errorf("%q should run for both roles", name)
		}
	}
	if len(node.Results) == 0 || len(hub.Results) == 0 {
		t.Fatal("a role ran no checks at all")
	}
}

// A warning does not fail the command and a failure does.
//
// `doctor` belongs in a cron job and in a state's `onlyif`. A
// certificate three weeks from expiry must not fail either — it is a
// thing to do this month, not a reason to stop.
func TestOnlyAFailureIsANonZeroExit(t *testing.T) {
	for _, tc := range []struct {
		what   string
		status Status
		want   int
	}{
		{"a clean run", Pass, 0},
		{"a warning", Warn, 0},
		{"a skip", Skip, 0},
		{"a failure", Fail, 1},
	} {
		r := Report{Results: []Result{
			{Name: "a", Status: Pass, Detail: "fine"},
			{Name: "b", Status: tc.status, Detail: "x", Remedy: "y"},
		}}
		if got := r.ExitCode(); got != tc.want {
			t.Errorf("%s exits %d, want %d", tc.what, got, tc.want)
		}
	}
}

// The rendered report puts the remedy under the check it belongs to,
// and never under a pass.
func TestTheRenderedReportShowsRemediesOnlyWhereTheyApply(t *testing.T) {
	text := Report{Results: []Result{
		{Name: "configuration validity", Status: Pass, Detail: "loads", Remedy: "should not appear"},
		{Name: "disk space", Status: Warn, Detail: "512 MiB free", Remedy: "check retention"},
	}}.Text()

	if strings.Contains(text, "should not appear") {
		t.Error("a passing check printed a remediation line")
	}
	if !strings.Contains(text, "check retention") {
		t.Error("a warning printed no remediation line")
	}
	if !strings.Contains(text, "1 pass, 1 warn") {
		t.Errorf("the summary line is missing or wrong:\n%s", text)
	}
}

// Sizes and durations are rendered the way somebody says them out loud.
func TestSizesAndDurationsReadTheWayAPersonSaysThem(t *testing.T) {
	for _, tc := range []struct {
		in   time.Duration
		want string
	}{
		{500 * time.Millisecond, "500ms"},
		{5 * time.Second, "5s"},
		{5 * time.Minute, "5m"},
		{5 * time.Hour, "5h"},
		{72 * time.Hour, "3 days"},
	} {
		if got := roughly(tc.in); got != tc.want {
			t.Errorf("roughly(%s) = %q, want %q", tc.in, got, tc.want)
		}
	}
	for _, tc := range []struct {
		in   uint64
		want string
	}{
		{512, "512 B"},
		{2048, "2.0 KiB"},
		{5 << 20, "5.0 MiB"},
		{3 << 30, "3.0 GiB"},
	} {
		if got := bytesOf(tc.in); got != tc.want {
			t.Errorf("bytesOf(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// A state or pillar compilation error is a header and then the errors:
//
//	state compilation failed with 1 error(s):
//	  top.sls:11:24: salt[grains.get] is undefined
//
// Taking the first line alone reported the count and dropped the error,
// on the one check whose whole job is to say what is wrong. Against a
// real estate this printed "...failed with 1 error(s):" and nothing
// else, every time.
func TestPillarFailureNamesTheErrorAndNotJustTheCount(t *testing.T) {
	err := errors.New("state compilation failed with 1 error(s):" +
		"\n  /srv/pillar/top.sls:11:24: salt[grains.get] is undefined")
	res := PillarCompiles(err, 0).Run(context.Background())

	if res.Status != Fail {
		t.Fatalf("status = %v", res.Status)
	}
	if !strings.Contains(res.Detail, "salt[grains.get] is undefined") {
		t.Errorf("the detail does not name the error: %q", res.Detail)
	}
	if !strings.Contains(res.Detail, "top.sls:11:24") {
		t.Errorf("the detail does not say where: %q", res.Detail)
	}
	// Still one line: the table has a column, not a paragraph.
	if strings.Contains(res.Detail, "\n") {
		t.Errorf("the detail is more than one line: %q", res.Detail)
	}
}

func TestFirstLineKeepsOrdinaryErrorsAlone(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"top.sls: no such file", "top.sls: no such file"},
		{"top.sls: no such file\nsecond line", "top.sls: no such file"},
		// A header, so the line under it is the answer.
		{"failed with 2 error(s):\n  a.sls:1: first\n  b.sls:2: second",
			"failed with 2 error(s): a.sls:1: first"},
		// A header with nothing under it stays a header rather than
		// growing a trailing space.
		{"failed with 0 error(s):\n\n", "failed with 0 error(s):"},
		{"", ""},
	} {
		if got := firstLine(tc.in); got != tc.want {
			t.Errorf("firstLine(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// A certificate file that is there and cannot be parsed fails, says why,
// and gives no dates.
//
// Every caller passed an empty certificate in its place, with the reason
// in the label, and the check reported its zero NotAfter as "expired
// -9223372036854ms ago": a duration that had overflowed. DIVERGENCE 5.594.
func TestAnUnreadableCertificateIsReportedAsUnreadable(t *testing.T) {
	now := time.Now()
	res := CertificateExpiry(map[string]Expected{
		"this node's certificate": {
			Unreadable: errors.New("no PEM block found where a certificate was expected"),
			WarnWithin: 14 * 24 * time.Hour,
		},
		"the hub's CA": {
			Cert:       &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour)},
			WarnWithin: 14 * 24 * time.Hour,
		},
	}, now).Run(context.Background())
	if res.Status != Fail {
		t.Errorf("status %s, want fail", res.Status)
	}
	want := "this node's certificate could not be read: no PEM block found"
	if !strings.Contains(res.Detail, want) {
		t.Errorf("detail %q does not say %q", res.Detail, want)
	}
	for _, nonsense := range []string{"expired", "ms ago", "-9223372036854"} {
		if strings.Contains(res.Detail, nonsense) {
			t.Errorf("detail %q says %q of a certificate nobody could read", res.Detail, nonsense)
		}
	}
}

// **fips140=only is a warning, whatever the kernel says**, and the line
// keeps what the kernel comparison found: a host that is otherwise
// consistent still warns, a host that is not says both things. The
// remedy names the supported setting and what fails without it, because
// "unsupported" with no reason is a warning an operator learns to ignore
// (DIVERGENCE 5.809).
func TestFIPSOnlyIsAWarningThatNamesWhatFails(t *testing.T) {
	yes, no := true, false
	for name, c := range map[string]struct {
		state  FIPSState
		kernel string
	}{
		"consistent otherwise": {FIPSState{Kernel: &yes, Artifact: true, Enabled: true, Enforced: true,
			Module: "v1.26.0", Platform: "linux"}, "the kernel is in FIPS mode and this is a FIPS build"},
		"kernel not in FIPS mode": {FIPSState{Kernel: &no, Artifact: true, Enabled: true, Enforced: true,
			Module: "v1.26.0", Platform: "linux"}, "the kernel is not in FIPS mode"},
		"no kernel FIPS mode": {FIPSState{Kernel: nil, Artifact: true, Enabled: true, Enforced: true,
			Module: "v1.26.0", Platform: "freebsd"}, "freebsd has no kernel FIPS mode"},
	} {
		t.Run(name, func(t *testing.T) {
			got := FIPSConsistency(c.state).Run(context.Background())
			if got.Status != Warn {
				t.Errorf("status %v, want warn", got.Status)
			}
			if !strings.Contains(got.Detail, c.kernel) {
				t.Errorf("the kernel finding is gone: %q", got.Detail)
			}
			if !strings.Contains(got.Detail, "GODEBUG=fips140=only, which halostat does not support") {
				t.Errorf("the detail does not say what is wrong: %q", got.Detail)
			}
			for _, want := range []string{"GODEBUG=fips140=on", "WebSocket", "`uuid`"} {
				if !strings.Contains(got.Remedy, want) {
					t.Errorf("the remedy does not name %s: %q", want, got.Remedy)
				}
			}
		})
	}
	// The same states under `on` are what they were before.
	on := FIPSConsistency(FIPSState{Kernel: &yes, Artifact: true, Enabled: true, Module: "v1.26.0", Platform: "linux"}).Run(context.Background())
	if on.Status != Pass || strings.Contains(on.Detail, "fips140") {
		t.Errorf("under on: %v %q", on.Status, on.Detail)
	}
}
