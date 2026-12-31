package hub

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/transport"
)

// A job target on the `id` grain, against a node that reported another
// node's ID: once when it connected, and once through a grain refresh,
// which is the other way a node's grains reach the hub's cache.
func TestAForgedIDGrainDoesNotSelectAnotherNodesJob(t *testing.T) {
	l := newLab(t).withJobs(t)
	web1 := l.enrolled(t, "web1.example")
	db1 := l.enrolled(t, "db1.example")
	defer l.connect(t, web1, "web1.example", `{"id":"db1.example","os":"FreeBSD"}`)()
	defer l.connect(t, db1, "db1.example", `{"id":"db1.example","os":"FreeBSD"}`)()

	op := l.operator(t, "ed")
	submit := func() []string {
		t.Helper()
		res, err := op.Submit(context.Background(), transport.SubmitRequest{
			Target: "id:db1.example", TargetKind: "G", Fun: "test.ping",
		})
		if err != nil {
			t.Fatal(err)
		}
		return res.Nodes
	}
	if got := submit(); len(got) != 1 || got[0] != "db1.example" {
		t.Errorf("G@id:db1.example matched %v after web1 connected claiming id db1.example", got)
	}

	if err := web1.PushGrains(context.Background(), transport.GrainsRequest{
		Grains: json.RawMessage(`{"id":"db1.example","os":"FreeBSD"}`),
	}); err != nil {
		t.Fatal(err)
	}
	if got := submit(); len(got) != 1 || got[0] != "db1.example" {
		t.Errorf("G@id:db1.example matched %v after web1 pushed grains claiming id db1.example", got)
	}
}

// A mine entry whose publisher restricted it to `G@id:app1.example`,
// read by a node that reported app1's ID as its own. `allow_tgt` is the
// publisher's restriction on which nodes may read, so it matches the
// reader the same way a job target matches a node, and had the same
// hole. Both readers are let through by the policy, as in
// TestAllowTgtRestrictsWhoMayRead, so only `allow_tgt` decides.
func TestAForgedIDGrainDoesNotPassAMineAllowTgt(t *testing.T) {
	l := newLab(t).withJobs(t).withMine(t)
	db1 := l.enrolled(t, "db1.example")
	app := l.enrolled(t, "app1.example")
	other := l.enrolled(t, "other.example")
	defer l.connect(t, db1, "db1.example", `{"os":"FreeBSD"}`)()
	defer l.connect(t, app, "app1.example", `{"os":"FreeBSD"}`)()
	defer l.connect(t, other, "other.example", `{"id":"app1.example","os":"FreeBSD"}`)()

	err := db1.PublishMine(context.Background(), transport.MineRequest{
		Functions: map[string]transport.MinePublished{
			"dsn": {Data: json.RawMessage(`{"host":"db1"}`), AllowTgt: "id:app1.example", AllowTgtType: "grain"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	loaded, _, err := policy.Load([]byte(`
roles:
  reader:
    - target: '*'
      functions: ['dsn']
bindings:
  - principal: 'node:app1.example'
    roles: ['reader']
  - principal: 'node:other.example'
    roles: ['reader']
`), "mine-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)
	l.server.Policy = loaded

	// app1 never reported an `id` grain, and is still the node
	// `G@id:app1.example` names.
	got, err := app.FetchMine(context.Background(), transport.MineGetRequest{Target: "*", Function: "dsn"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Data) != 1 {
		t.Errorf("app1, which allow_tgt names, saw %d entries", len(got.Data))
	}
	denied, err := other.FetchMine(context.Background(), transport.MineGetRequest{Target: "*", Function: "dsn"})
	if err != nil {
		t.Fatal(err)
	}
	if len(denied.Data) != 0 {
		t.Errorf("a node claiming id app1.example read an entry restricted to it: %v", denied.Data)
	}
}
