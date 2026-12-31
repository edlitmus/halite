package hub

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/transport"
	"github.com/halostat/halostat/internal/value"
)

// operatorOracleLab is a hub whose db1 holds a pillar secret and publishes
// a mine entry, with three principals: ed, the lab's administrator, who
// names the pillar readers; mallory, whose role grants `test.ping` and
// the `mine.get` runner on `*` and no pillar; and scoped, who holds
// `mine.get` on `web*` only.
func operatorOracleLab(t *testing.T) (*lab, func()) {
	t.Helper()
	l := newLab(t).withJobs(t).withMine(t).withPillar(t, map[string]string{
		"top.sls": "base:\n  'db1.example':\n    - db\n",
		"db.sls":  "db_password: hunter2\n",
	})
	db1 := l.enrolled(t, "db1.example")
	web1 := l.enrolled(t, "web1.example")
	stopDB := l.connect(t, db1, "db1.example", `{"os":"FreeBSD"}`)
	stopWeb := l.connect(t, web1, "web1.example", `{"os":"FreeBSD"}`)
	publish(t, db1, "dsn", `{"host":"db1"}`, "")

	groups := map[string]string{"secretive": "I@db_password:h*"}
	l.server.Nodegroups = groups
	loaded, _, err := policy.Load([]byte(`
roles:
  administrator:
    - target: '*'
      functions: ['*', 'pillar.items', 'pillar.raw', 'pillar.get', 'config.get']
    - target: '*'
      runners: ['*', 'pillar.show_pillar']
  pinger:
    - target: '*'
      functions: ['test.ping']
    - target: '*'
      runners: ['mine.get']
  scoped:
    - target: 'web*'
      runners: ['mine.get']
bindings:
  - principal: 'cert:CN=ed'
    roles: ['administrator']
  - principal: 'cert:CN=mallory'
    roles: ['pinger']
  - principal: 'cert:CN=scoped'
    roles: ['scoped']
`), "oracle-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)
	// As serve's loadPolicy does, from the same table the server
	// dispatches with.
	loaded.Nodegroups = groups
	l.server.Policy = loaded
	return l, func() { stopWeb(); stopDB() }
}

// **An operator with no pillar grant cannot test a node's pillar by
// targeting on it.** The job's node list answered the guess: on main,
// mallory's `test.ping` against `I@db_password:h*` came back with db1 in
// it and against `I@db_password:x*` came back empty, one prefix at a
// time. Every way of writing the term is refused now, before anything is
// compiled. DIVERGENCE 5.839.
func TestAnOperatorWithoutAPillarGrantCannotTargetOnPillar(t *testing.T) {
	l, stop := operatorOracleLab(t)
	defer stop()
	mallory := l.operator(t, "mallory")

	// The grant is real: an ordinary job goes out.
	if res, err := mallory.Submit(context.Background(), transport.SubmitRequest{
		Target: "*", Fun: "test.ping"}); err != nil || len(res.Nodes) != 2 {
		t.Fatalf("mallory's ordinary job: %+v, %v", res, err)
	}

	for _, probe := range []transport.SubmitRequest{
		{Target: "db_password:h*", TargetKind: "I", Fun: "test.ping"},
		{Target: "db_password:x*", TargetKind: "I", Fun: "test.ping"},
		{Target: "db_password:^h", TargetKind: "J", Fun: "test.ping"},
		{Target: "* and I@db_password:h*", TargetKind: "C", Fun: "test.ping"},
		{Target: "N@secretive", TargetKind: "C", Fun: "test.ping"},
		{Target: "secretive", TargetKind: "N", Fun: "test.ping"},
		{Target: "db_password:h*", TargetKind: "I", Fun: "test.ping", Test: true},
	} {
		res, err := mallory.Submit(context.Background(), probe)
		if err == nil {
			t.Errorf("mallory's job against %s@%q went out to %v", probe.TargetKind, probe.Target, res.Nodes)
			continue
		}
		if !strings.Contains(err.Error(), "matches on pillar") {
			t.Errorf("%s@%q refused for another reason: %v", probe.TargetKind, probe.Target, err)
		}
	}

	// And an operator entitled to read pillar targets on it as before.
	ed := l.operator(t, "ed")
	res, err := ed.Submit(context.Background(), transport.SubmitRequest{
		Target: "db_password:h*", TargetKind: "I", Fun: "test.ping"})
	if err != nil || len(res.Nodes) != 1 || res.Nodes[0] != "db1.example" {
		t.Fatalf("ed's pillar target: %+v, %v", res, err)
	}
}

// The same guess through the `mine.get` runner, whose return is the set
// of publishers the target matched, and through its scope check, whose
// refusal named the node a target outside the caller's scope reached --
// which for a pillar term is the answer, even to a caller who could not
// have read the entry. DIVERGENCE 5.839.
func TestTheMineRunnerCannotTestAPillarGuess(t *testing.T) {
	l, stop := operatorOracleLab(t)
	defer stop()

	call := func(who, tgt, kind string) (*RunnerOutcome, error) {
		return l.server.CallRunner(context.Background(), RunnerCall{
			Principal: "cert:CN=" + who, Fun: "mine.get",
			Kwarg: map[string]any{"tgt": tgt, "tgt_type": kind, "fun": "dsn"},
		})
	}

	// The grant is real.
	if out, err := call("mallory", "*", ""); err != nil || !out.Success ||
		!strings.Contains(string(returnJSON(t, out.Return)), "db1") {
		t.Fatalf("mallory's ordinary mine read: %+v, %v", out, err)
	}

	for _, who := range []string{"mallory", "scoped"} {
		for _, probe := range []struct{ tgt, kind string }{
			{"db_password:h*", "I"},
			{"db_password:x*", "I"},
			{"db_password:^h", "J"},
			{"* and I@db_password:h*", "C"},
			{"N@secretive", "C"},
		} {
			out, err := call(who, probe.tgt, probe.kind)
			var refused *policyRefusal
			if !errors.As(err, &refused) {
				t.Errorf("%s's mine.get against %s@%q: %+v, %v", who, probe.kind, probe.tgt, out, err)
				continue
			}
			if !strings.Contains(err.Error(), "matches on pillar") || strings.Contains(err.Error(), "db1") {
				t.Errorf("%s's mine.get against %s@%q refused with %q", who, probe.kind, probe.tgt, err)
			}
		}
	}

	out, err := call("ed", "db_password:h*", "I")
	if err != nil || !out.Success || !strings.Contains(string(returnJSON(t, out.Return)), "db1") {
		t.Fatalf("ed's mine read on pillar: %+v, %v", out, err)
	}
}

// returnJSON is a runner's return as the wire carries it.
func returnJSON(t *testing.T, ret any) []byte {
	t.Helper()
	b, err := value.EncodeJSON(ret, 0)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
