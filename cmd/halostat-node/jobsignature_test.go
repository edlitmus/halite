package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/builtin"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/jobsign"
	"github.com/halostat/halostat/internal/nodeevidence"
	"github.com/halostat/halostat/internal/transport"
	"github.com/halostat/halostat/internal/value"
)

// signedNode builds a node that requires signatures and trusts one key,
// and hands back the key to sign with.
func signedNode(t *testing.T, require string) (*node, *jobsign.PrivateKey) {
	t.Helper()
	key, err := jobsign.GenerateKey("ecdsa-p384")
	if err != nil {
		t.Fatal(err)
	}
	line, err := jobsign.FormatSignerKey("ops", &key.EC.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	n := nodeForEvidence(t, "require_job_signature: "+require+"\njob_signer_keys:\n  - '"+line+"'\n")
	required, err := parseSignatureRequirement(n.cfg.Get("require_job_signature"))
	if err != nil {
		t.Fatalf("the requirement does not parse: %v", err)
	}
	n.signatureRequired = required
	n.signerKeyList = n.signerKeys()
	n.grains = value.NewMap(0)
	n.refusals = make(chan *job.Return, 4)
	n.executor = newExecutor(n, 4, func(*job.Return) {})
	return n, key
}

// signedMessage builds the message a hub would deliver for a job the
// operator signed, through the same functions the hub and the operator
// use, so that a disagreement between them fails here.
func signedMessage(t *testing.T, key *jobsign.PrivateKey, jid, fun, target, kind string, kwargs map[string]any) transport.Message {
	t.Helper()
	nonce, err := job.Nonce()
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(job.DefaultTTL)
	wire, err := jobsign.WireValues(kwargs)
	if err != nil {
		t.Fatal(err)
	}
	j := &job.Job{
		JID:        job.ID(jid),
		Fun:        fun,
		Kwarg:      wire,
		Nonce:      nonce,
		Expires:    expires,
		Target:     target,
		TargetKind: kind,
	}
	signature, err := jobsign.Sign(key, job.SigningPayload(j))
	if err != nil {
		t.Fatal(err)
	}
	return transport.Message{
		T:          transport.MsgJob,
		JID:        jid,
		Fun:        fun,
		Kwarg:      wire,
		Nonce:      nonce,
		Expires:    expires.Format(time.RFC3339Nano),
		Target:     target,
		TargetKind: kind,
		Signature:  signature,
		Submitter:  "cert:CN=ops.example",
	}
}

func lastRefusal(t *testing.T, n *node) string {
	t.Helper()
	select {
	case ret := <-n.refusals:
		return string(ret.Return)
	default:
		t.Fatal("no refusal was posted")
		return ""
	}
}

func TestASignedJobIsAcceptedAndItsSignerRecorded(t *testing.T) {
	n, key := signedNode(t, "true")
	n.acceptJob(signedMessage(t, key, "20260923T080000000001", "test.ping", "web1.example", "glob", nil))

	if n.executor.Depth() != 1 {
		t.Fatalf("a properly signed job was not queued: %s", lastRefusal(t, n))
	}
	recs := wantRecords(t, n, 1)
	if recs[0].Kind != nodeevidence.KindJobAccepted {
		t.Fatalf("the record is %q", recs[0].Kind)
	}
	// `verified_signer`, not `claimed_`: this node checked it.
	if recs[0].Detail["verified_signer"] != "ops" {
		t.Errorf("the record does not name the key that authorised the job: %v", recs[0].Detail)
	}
}

func TestAnUnsignedJobIsRefusedWhenOneIsRequired(t *testing.T) {
	n, _ := signedNode(t, "true")
	n.acceptJob(jobMessage(t, "20260923T080000000002"))

	if n.executor.Depth() != 0 {
		t.Fatal("an unsigned job was queued on a node that requires signatures")
	}
	if refusal := lastRefusal(t, n); !strings.Contains(refusal, "carries no signature") {
		t.Errorf("the refusal does not say what was missing: %s", refusal)
	}
	recs := wantRecords(t, n, 1)
	if recs[0].Kind != nodeevidence.KindJobRefused {
		t.Errorf("the refusal was not recorded: %v", kindsOf(recs))
	}
}

// The hub relays the signature and cannot change what it covers.
//
// Each of these is a hub altering one field of a signed job in flight,
// which is the attack the mechanism exists for.
func TestAHubCannotChangeASignedJob(t *testing.T) {
	changes := map[string]func(m *transport.Message){
		"the function":   func(m *transport.Message) { m.Fun = "cmd.run" },
		"an argument":    func(m *transport.Message) { m.Arg = []string{"rm -rf /"} },
		"the target":     func(m *transport.Message) { m.Target = "*" },
		"the expiry":     func(m *transport.Message) { m.Expires = time.Now().Add(72 * time.Hour).Format(time.RFC3339Nano) },
		"an environment": func(m *transport.Message) { m.Env = "production" },
		"the signature":  func(m *transport.Message) { m.Signature = "" },
	}
	for what, change := range changes {
		t.Run(what, func(t *testing.T) {
			n, key := signedNode(t, "true")
			msg := signedMessage(t, key, "20260923T080000000003", "test.ping", "web1.example", "glob", nil)
			change(&msg)
			n.acceptJob(msg)
			if n.executor.Depth() != 0 {
				t.Errorf("a hub changed %s of a signed job and the node ran it", what)
			}
		})
	}
}

// A signature for another machine does not authorise this one.
//
// Without this check the signature says what may be run and not where,
// so a hub that has been taken over could take a legitimate signed job
// for one host and deliver it to the whole estate.
func TestASignatureForAnotherNodeIsRefused(t *testing.T) {
	n, key := signedNode(t, "true")
	n.acceptJob(signedMessage(t, key, "20260923T080000000004", "test.ping", "db*", "glob", nil))

	if n.executor.Depth() != 0 {
		t.Fatal("this node ran a job signed for a target it does not match")
	}
	refusal := lastRefusal(t, n)
	if !strings.Contains(refusal, "does not match") {
		t.Errorf("the refusal does not say the target did not match: %s", refusal)
	}
	if !strings.Contains(refusal, n.nodeID) {
		t.Errorf("the refusal does not name this node: %s", refusal)
	}
}

// A target this node cannot evaluate about itself is refused rather than
// waved through, because "I could not check" must not mean "accepted" in
// the one control whose purpose is to distrust the hub.
func TestANodegroupTargetCannotBeCheckedAndIsRefused(t *testing.T) {
	n, key := signedNode(t, "true")
	n.acceptJob(signedMessage(t, key, "20260923T080000000005", "test.ping", "webservers", "nodegroup", nil))

	if n.executor.Depth() != 0 {
		t.Fatal("a nodegroup-targeted signed job was accepted, which this node cannot check")
	}
	if refusal := lastRefusal(t, n); !strings.Contains(refusal, "cannot check") {
		t.Errorf("the refusal does not explain what could not be checked: %s", refusal)
	}
}

// The grain matcher works here too, so an estate can sign for a class of
// machine rather than for a name.
func TestASignedGrainTargetIsCheckedAgainstThisNodesGrains(t *testing.T) {
	n, key := signedNode(t, "true")
	n.grains.Set("os", "FreeBSD")

	n.acceptJob(signedMessage(t, key, "20260923T080000000006", "test.ping", "os:FreeBSD", "grain", nil))
	if n.executor.Depth() != 1 {
		t.Fatalf("a job signed for this node's own grain was refused: %s", lastRefusal(t, n))
	}

	// Checked by the refusal rather than by the queue depth alone. The
	// depth after two jobs is 1 whether the first was taken and the
	// second refused or the other way round, so a depth assertion on its
	// own would pass with the two results swapped.
	n.acceptJob(signedMessage(t, key, "20260923T080000000007", "test.ping", "os:Windows", "grain", nil))
	if n.executor.Depth() != 1 {
		t.Fatalf("a job signed for a grain this node does not have was accepted: depth %d",
			n.executor.Depth())
	}
	refusal := lastRefusal(t, n)
	if !strings.Contains(refusal, "os:Windows") {
		t.Errorf("the refusal is not about the second job: %s", refusal)
	}
}

// `--test` becomes a keyword argument on the wire, and the signature has
// to cover the same arguments the node receives.
//
// The two sides build the kwargs through one function for exactly this
// case; if they ever diverge, every signed dry run is refused as unsigned
// and the message says nothing about `test`.
func TestASignedTestJobVerifies(t *testing.T) {
	n, key := signedNode(t, "true")
	msg := signedMessage(t, key, "20260923T080000000008", "state.apply", "web1.example", "glob",
		map[string]any{"test": true})

	n.acceptJob(msg)
	if n.executor.Depth() != 1 {
		t.Fatalf("a signed dry run was refused: %s", lastRefusal(t, n))
	}
}

// A structured argument survives the journey from what the operator
// typed to what the node decodes.
func TestASignedStructuredArgumentVerifies(t *testing.T) {
	n, key := signedNode(t, "true")
	msg := signedMessage(t, key, "20260923T080000000009", "state.apply", "web1.example", "glob",
		map[string]any{"pillar": map[string]any{"b": 2, "a": 1}, "queue": true})

	n.acceptJob(msg)
	if n.executor.Depth() != 1 {
		t.Fatalf("a signed job with a mapping argument was refused: %s", lastRefusal(t, n))
	}
}

// The per-class requirement of SPEC 25.6: read-only functions pass
// unsigned and the dangerous ones do not.
func TestTheRecommendedRequirementLetsReadOnlyFunctionsThrough(t *testing.T) {
	n, _ := signedNode(t, "[arbitrary_code, state]")

	n.acceptJob(jobMessage(t, "20260923T080000000010"))
	if n.executor.Depth() != 1 {
		t.Fatalf("an unsigned test.ping was refused under the recommended requirement: %s",
			lastRefusal(t, n))
	}

	unsignedShell := jobMessage(t, "20260923T080000000011")
	unsignedShell.Fun = "cmd.run"
	n.acceptJob(unsignedShell)
	if n.executor.Depth() != 1 {
		t.Error("an unsigned cmd.run was accepted under a requirement that names arbitrary_code")
	}

	unsignedApply := jobMessage(t, "20260923T080000000012")
	unsignedApply.Fun = "state.apply"
	n.acceptJob(unsignedApply)
	if n.executor.Depth() != 1 {
		t.Error("an unsigned state.apply was accepted under a requirement that names state")
	}

	// And rendering is not applying: SPEC 25.6's recommendation is about
	// state application, and a node that cannot be asked what it would
	// do is a node nobody can debug.
	unsignedShow := jobMessage(t, "20260923T080000000013")
	unsignedShow.Fun = "state.show_highstate"
	n.acceptJob(unsignedShow)
	if n.executor.Depth() != 2 {
		t.Errorf("an unsigned state.show_highstate was refused: %s", lastRefusal(t, n))
	}
}

func TestRequiringSignaturesWithNoKeysRefusesAndSaysSo(t *testing.T) {
	n := nodeForEvidence(t, "require_job_signature: true\n")
	required, err := parseSignatureRequirement(n.cfg.Get("require_job_signature"))
	if err != nil {
		t.Fatal(err)
	}
	n.signatureRequired = required
	n.signerKeyList = n.signerKeys()
	n.refusals = make(chan *job.Return, 4)
	n.executor = newExecutor(n, 4, func(*job.Return) {})

	n.acceptJob(jobMessage(t, "20260923T080000000014"))
	if n.executor.Depth() != 0 {
		t.Fatal("a node with no signer keys accepted a job it must not verify")
	}
	if refusal := lastRefusal(t, n); !strings.Contains(refusal, "job_signer_keys") {
		t.Errorf("the refusal does not name the setting that is empty: %s", refusal)
	}
}

func TestTheRequirementSettingIsParsedOrRefused(t *testing.T) {
	cases := []struct {
		raw     any
		all     bool
		classes []string
		bad     string
	}{
		{raw: true, all: true},
		{raw: false},
		{raw: "true", all: true},
		{raw: []any{"arbitrary_code", "state"}, classes: []string{"arbitrary_code", "state"}},
		{raw: []any{"ARBITRARY_CODE"}, classes: []string{"arbitrary_code"}},
		{raw: []any{"everything"}, bad: "function class"},
		{raw: 7, bad: "true, false, or a list"},
		{raw: []any{3}, bad: "not a function class"},
	}
	for _, c := range cases {
		got, err := parseSignatureRequirement(c.raw, true)
		if c.bad != "" {
			if err == nil {
				t.Errorf("%v was accepted", c.raw)
			} else if !strings.Contains(err.Error(), c.bad) {
				t.Errorf("%v: the message is %q, expected it to mention %q", c.raw, err, c.bad)
			}
			continue
		}
		if err != nil {
			t.Errorf("%v: %v", c.raw, err)
			continue
		}
		if got.all != c.all {
			t.Errorf("%v: all = %v", c.raw, got.all)
		}
		for _, class := range c.classes {
			if !got.classes[class] {
				t.Errorf("%v: %s is not required", c.raw, class)
			}
		}
		if len(got.classes) != len(c.classes) {
			t.Errorf("%v: requires %v", c.raw, got)
		}
	}
}

// A function this build does not ship needs a signature whenever
// anything does. It will fail with "no such function" a moment later, and
// an unknown name must not be the way past the control.
func TestAnUnknownFunctionIsNotTreatedAsReadOnly(t *testing.T) {
	n, _ := signedNode(t, "[arbitrary_code]")
	msg := jobMessage(t, "20260923T080000000015")
	msg.Fun = "nosuch.function"
	n.acceptJob(msg)

	if n.executor.Depth() != 0 {
		t.Fatal("a function this build does not ship was accepted unsigned")
	}
}

// A signed job targeted by name, glob or grain must not compile pillar.
//
// Pillar on a node with a hub is a request to the hub, and on a node
// without one a full render; doing it for every signed job would put one
// of those in front of nearly all of them, since almost no target reads
// pillar. The check counts calls rather than timing them. A target that
// does read pillar is refused on a node whose hub compiles it, before it
// asks the hub for anything.
func TestCheckingASignedTargetCompilesPillarOnlyWhenItIsRead(t *testing.T) {
	calls := 0
	n, key := signedNode(t, "true")
	n.grains.Set("os", "FreeBSD")
	n.hubPillar = func(string, bool) (*value.Map, error) {
		calls++
		p := value.NewMap(1)
		p.Set("role", "web")
		return p, nil
	}

	cases := []string{"glob:web1.example", "grain:os:FreeBSD", "list:web1.example",
		"pillar:role:web", "compound:I@role:web", "compound:G@os:FreeBSD"}
	for i, c := range cases {
		kind, expr, _ := strings.Cut(c, ":")
		calls = 0
		n.acceptJob(signedMessage(t, key, fmt.Sprintf("20260923T0800000000%d", 20+i),
			"test.ping", expr, kind, nil))
		if calls != 0 {
			t.Errorf("a %s target %q compiled pillar %d time(s), expected none", kind, expr, calls)
		}
	}
}

// A signed target that reads pillar is refused on a node whose pillar the
// hub compiles, whatever that pillar says (finding 25 of the 2026-12-10
// audit).
//
// The signature exists so that a node need not trust the hub, and pillar
// is the hub's to write: a hub that has been taken over sets `role: db`
// in the pillar of every node it wants, and a job signed for `I@role:db`
// verifies and matches on each of them. So the pillar here says exactly
// what the target asks for, and the job must still be refused -- with a
// reason that names the pillar, not "does not match". `G@os:FreeBSD or
// I@role:db` is refused too, though its grain term alone decides it here:
// whether a node runs a signed job must not turn on evaluation order.
func TestASignedPillarTargetIsRefusedWhenTheHubCompilesThisNodesPillar(t *testing.T) {
	n, key := signedNode(t, "true")
	n.grains.Set("os", "FreeBSD")
	n.hubPillar = func(string, bool) (*value.Map, error) {
		p := value.NewMap(1)
		p.Set("role", "db")
		return p, nil
	}
	cases := []string{"pillar:role:db", "pillar_pcre:role:^db", "compound:I@role:db",
		"compound:J@role:^db", "compound:not I@role:web", "compound:G@os:FreeBSD or I@role:db"}
	for i, c := range cases {
		kind, expr, _ := strings.Cut(c, ":")
		before := n.executor.Depth()
		n.acceptJob(signedMessage(t, key, fmt.Sprintf("20260923T0800000001%d", 10+i),
			"test.ping", expr, kind, nil))
		if n.executor.Depth() != before {
			t.Errorf("%s %q: accepted on pillar the hub supplied", kind, expr)
			continue
		}
		if refusal := lastRefusal(t, n); !strings.Contains(refusal, "compiled by the hub") {
			t.Errorf("%s %q: the refusal does not say the pillar is the hub's: %s", kind, expr, refusal)
		}
	}
}

// localPillarNode is a signing node with no hub, whose pillar is rendered
// from the given files.
func localPillarNode(t *testing.T, files map[string]string) (*node, *jobsign.PrivateKey) {
	t.Helper()
	n, key := signedNode(t, "true")
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	n.pillars = fileserver.NewRoots(map[string][]string{"base": {dir}})
	n.grains.Set("os", "FreeBSD")
	return n, key
}

// A node that renders its own pillar can still be targeted by it: that
// pillar is the node's own tree, not the hub's word.
func TestASignedPillarTargetIsCheckedAgainstAPillarThisNodeRenders(t *testing.T) {
	n, key := localPillarNode(t, map[string]string{
		"top.sls":  "base:\n  '*':\n    - role\n",
		"role.sls": "role: db\n",
	})
	cases := []struct {
		target, kind string
		accept       bool
	}{
		{"role:db", "pillar", true},
		{"I@role:db", "compound", true},
		{"I@role:web", "compound", false},
		{"not I@role:db", "compound", false},
	}
	for i, c := range cases {
		before := n.executor.Depth()
		n.acceptJob(signedMessage(t, key, fmt.Sprintf("20260923T0800000002%d", 10+i),
			"test.ping", c.target, c.kind, nil))
		accepted := n.executor.Depth() == before+1
		if accepted != c.accept {
			t.Errorf("%s %q: accepted is %v, want %v", c.kind, c.target, accepted, c.accept)
		}
		if !accepted {
			if refusal := lastRefusal(t, n); !strings.Contains(refusal, "does not match") {
				t.Errorf("%s %q: refused for something other than a mismatch: %s", c.kind, c.target, refusal)
			}
		}
	}
}

// A signed pillar target on a node whose pillar will not compile is
// refused, whichever way the expression would have gone.
//
// The matcher reads a pillar it cannot have as an empty one, and an empty
// pillar is not a refusal under `not`: `not I@role:db` is true of a node
// with no `role` at all. So a node that is a database host, holding a job
// signed for everything except the database hosts, used to run it -- in
// the one check whose purpose is to refuse what the hub cannot prove.
// The hub's own resolver refuses the same case (DIVERGENCE 5.204); this
// is the node's copy of the decision, which had kept the old answer.
func TestASignedPillarTargetIsRefusedWhenThisNodesPillarWillNotCompile(t *testing.T) {
	n, key := localPillarNode(t, map[string]string{
		"top.sls":  "base:\n  '*':\n    - role\n",
		"role.sls": "{% if %}\nrole: db\n",
	})
	cases := []struct {
		target, kind string
	}{
		// The case that ran: true of an empty pillar.
		{"not I@role:db", "compound"},
		{"G@os:FreeBSD and not I@role:db", "compound"},
		{"not J@role:^db", "compound"},
		// False of an empty pillar, so these were refused already, but
		// with "does not match", which sends an operator to the target
		// rather than to the pillar that is actually wrong.
		{"role:db", "pillar"},
		{"role:^db", "pillar_pcre"},
	}
	for i, c := range cases {
		before := n.executor.Depth()
		n.acceptJob(signedMessage(t, key, fmt.Sprintf("20260923T08000000009%d", i),
			"test.ping", c.target, c.kind, nil))
		if n.executor.Depth() != before {
			t.Errorf("%s %q: accepted on a node whose pillar does not compile", c.kind, c.target)
			continue
		}
		refusal := lastRefusal(t, n)
		if !strings.Contains(refusal, "did not compile") {
			t.Errorf("%s %q: the refusal does not say pillar was unavailable: %s",
				c.kind, c.target, refusal)
		}
		if strings.Contains(refusal, "does not match") {
			t.Errorf("%s %q: refused as a mismatch, which it was not known to be: %s",
				c.kind, c.target, refusal)
		}
	}

	// A term decided before the pillar is read never asks for it, so a
	// broken pillar holds up nothing it cannot affect.
	before := n.executor.Depth()
	n.acceptJob(signedMessage(t, key, "20260923T080000000099", "test.ping",
		"G@os:FreeBSD or I@role:db", "compound", nil))
	if n.executor.Depth() != before+1 {
		t.Errorf("a target decided by its grain term was refused for its pillar: %s", lastRefusal(t, n))
	}
}

// Every execution function that runs code the caller supplies is refused
// unsigned under `require_job_signature: [arbitrary_code]`.
//
// The node decides the class from the execution registry alone. Four
// functions that run caller-supplied code did not declare it there —
// `cmd.script`, `cmd.script_retcode`, `cmd.exec_code` and `cmd.run_bg` —
// so each ran unsigned on a node configured to refuse exactly that. The
// hub did not show it for `cmd.script`, because it merges the state
// module of the same name, which did declare it. DIVERGENCE 5.297.
func TestEveryCodeRunningFunctionNeedsASignatureUnderArbitraryCode(t *testing.T) {
	for i, fun := range []string{
		"cmd.run", "cmd.shell", "cmd.script", "cmd.script_retcode", "cmd.exec_code", "cmd.run_bg",
		// The second tier (issue 619): each makes the node run code the
		// caller chose, later or through a package's install step.
		"pip.install", "npm.install", "gem.install", "cargo.install", "go.install",
		"composer.require", "cpan.install", "virtualenv.create", "maven.run",
		"at.at", "win_task.create",
	} {
		n, _ := signedNode(t, "[arbitrary_code]")
		msg := jobMessage(t, fmt.Sprintf("20261015T0800000000%02d", i))
		msg.Fun = fun
		n.acceptJob(msg)
		if n.executor.Depth() != 0 {
			t.Errorf("an unsigned %s was accepted under a requirement that names arbitrary_code", fun)
			continue
		}
		if refusal := lastRefusal(t, n); !strings.Contains(refusal, "arbitrary_code") {
			t.Errorf("%s was refused, but not for its class: %s", fun, refusal)
		}
	}
}

// A node that requires any signature requires one to write grains, since
// a signed grain target is checked against them (finding 61 of the
// 2026-12-10 audit). Under the recommended requirement a hub taken over
// sent `grains.set role db` unsigned to every node it chose, then a job
// signed for `G@role:db`, and each node ran it.
func TestWritingGrainsNeedsASignatureWheneverAnyClassDoes(t *testing.T) {
	for _, require := range []string{"[arbitrary_code, state]", "[arbitrary_code]", "[state]", "[mutating]"} {
		n, _ := signedNode(t, require)
		unsigned := jobMessage(t, "20260923T080000000031")
		unsigned.Fun = "grains.set"
		n.acceptJob(unsigned)
		if n.executor.Depth() != 0 {
			t.Errorf("%s: an unsigned grains.set was accepted", require)
			continue
		}
		if refusal := lastRefusal(t, n); !strings.Contains(refusal, "grains") {
			t.Errorf("%s: the refusal does not say why: %s", require, refusal)
		}
	}

	// With nothing required, nothing changes.
	n, _ := signedNode(t, "false")
	unsigned := jobMessage(t, "20260923T080000000032")
	unsigned.Fun = "grains.set"
	n.acceptJob(unsigned)
	if n.executor.Depth() != 1 {
		t.Errorf("an unsigned grains.set was refused on a node that requires nothing: %s", lastRefusal(t, n))
	}
}

// Every execution function in the grains module that changes the machine
// is one writesGrains names, so a grains writer added later cannot slip
// past the rule above unnoticed.
func TestEveryMutatingGrainsFunctionNeedsASignature(t *testing.T) {
	sigs := builtin.New().Exec.Signatures()
	for _, name := range sigs.Names() {
		sig, _ := sigs.Lookup(name)
		if strings.HasPrefix(name, "grains.") && sig.Mutates && !writesGrains(name) {
			t.Errorf("%s changes the machine and writesGrains does not name it", name)
		}
	}
	if !writesGrains("grains.set") {
		t.Error("grains.set is not a grains writer")
	}
}
