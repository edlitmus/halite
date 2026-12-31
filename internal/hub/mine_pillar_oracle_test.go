package hub

import (
	"context"
	"testing"

	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/transport"
)

// A node chooses the target of its own mine read, and a pillar term in
// it was evaluated against every publisher's compiled pillar. Whether a
// publisher's entry came back said whether the guess matched, so a node
// with the ordinary grant -- read this mine function across the estate --
// could recover another node's pillar a prefix at a time. A node is not
// allowed to target pillar anywhere else (SPEC 12.4 refuses it in pillar
// top files); here it was. DIVERGENCE 5.824.
func TestANodesMineReadCannotTestAnotherNodesPillar(t *testing.T) {
	l := newLab(t).withJobs(t).withMine(t).withPillar(t, map[string]string{
		"top.sls": "base:\n  'db1.example':\n    - db\n",
		"db.sls":  "db_password: hunter2\n",
	})
	db1 := l.enrolled(t, "db1.example")
	web1 := l.enrolled(t, "web1.example")
	defer l.connect(t, db1, "db1.example", `{"os":"FreeBSD"}`)()
	defer l.connect(t, web1, "web1.example", `{"os":"FreeBSD"}`)()
	publish(t, db1, "dsn", `{"host":"db1"}`, "")

	l.server.Nodegroups = map[string]string{"secretive": "I@db_password:h*"}
	loaded, _, err := policy.Load([]byte(`
roles:
  reader:
    - target: '*'
      functions: ['dsn']
bindings:
  - principal: 'node:web1.example'
    roles: ['reader']
`), "mine-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)
	l.server.Policy = loaded

	// The grant is real: an ordinary read finds db1's entry.
	got, err := web1.FetchMine(context.Background(), transport.MineGetRequest{Target: "*", Function: "dsn"})
	if err != nil || len(got.Data) != 1 {
		t.Fatalf("an ordinary read of the mine: %v, %v", got.Data, err)
	}

	// On main this is the oracle: the right guess finds db1's entry and a
	// wrong one does not. After the fix both are refused, so the
	// difference is gone; the loop below is what holds that.
	//
	// Every way of writing a pillar term: the kind, inside a compound,
	// and inside a nodegroup a compound names.
	for _, probe := range []transport.MineGetRequest{
		{Target: "db_password:h*", TargetKind: "I", Function: "dsn"},
		{Target: "db_password:^h", TargetKind: "J", Function: "dsn"},
		{Target: "* and I@db_password:h*", TargetKind: "C", Function: "dsn"},
		{Target: "N@secretive", TargetKind: "C", Function: "dsn"},
	} {
		got, err := web1.FetchMine(context.Background(), probe)
		if err == nil {
			t.Errorf("web1's mine read targeting %s@%q was answered: %v", probe.TargetKind, probe.Target, got.Data)
		}
	}
}

// The demonstration, kept apart so that it can be read on its own: the
// right guess and a wrong one are answered differently. With the fix
// both are refused, which this asserts too.
func TestAWrongAndARightPillarGuessGetTheSameAnswer(t *testing.T) {
	l := newLab(t).withJobs(t).withMine(t).withPillar(t, map[string]string{
		"top.sls": "base:\n  'db1.example':\n    - db\n",
		"db.sls":  "db_password: hunter2\n",
	})
	db1 := l.enrolled(t, "db1.example")
	web1 := l.enrolled(t, "web1.example")
	defer l.connect(t, db1, "db1.example", `{"os":"FreeBSD"}`)()
	defer l.connect(t, web1, "web1.example", `{"os":"FreeBSD"}`)()
	publish(t, db1, "dsn", `{"host":"db1"}`, "")
	loaded, _, err := policy.Load([]byte(`
roles:
  reader:
    - target: '*'
      functions: ['dsn']
bindings:
  - principal: 'node:web1.example'
    roles: ['reader']
`), "mine-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)
	l.server.Policy = loaded

	answer := func(guess string) string {
		got, err := web1.FetchMine(context.Background(), transport.MineGetRequest{
			Target: "db_password:" + guess + "*", TargetKind: "I", Function: "dsn",
		})
		if err != nil {
			return "refused"
		}
		if len(got.Data) == 0 {
			return "nothing"
		}
		return "db1's entry"
	}
	right, wrong := answer("h"), answer("x")
	if right != wrong {
		t.Errorf("a right guess at db1's pillar got %s and a wrong one got %s", right, wrong)
	}
	if right != "refused" {
		t.Errorf("a node's mine read with a pillar term got %s rather than a refusal", right)
	}
}
