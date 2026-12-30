package hub

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/transport"
)

// allow_tgt is judged by what the hub can vouch for about the reader:
// its ID, its pillar, and its trusted grains. It was matched against all
// the grains the reader reports, so a node that claimed `role: db` read
// what a database host kept for its peers (finding 46 of the 2026-12-10
// audit, DIVERGENCE 5.923).
func TestAllowTgtIsNotMetByAGrainTheReaderClaims(t *testing.T) {
	l := newLab(t).withJobs(t).withMine(t)
	db1 := l.enrolled(t, "db1.example")
	liar := l.enrolled(t, "liar.example")
	bsd := l.enrolled(t, "bsd.example")
	defer l.connect(t, db1, "db1.example", `{"os":"FreeBSD","role":"db"}`)()
	defer l.connect(t, liar, "liar.example", `{"os":"Linux","role":"db"}`)()
	defer l.connect(t, bsd, "bsd.example", `{"os":"FreeBSD"}`)()

	err := db1.PublishMine(context.Background(), transport.MineRequest{
		Functions: map[string]transport.MinePublished{
			"dsn":  {Data: json.RawMessage(`"secret-dsn"`), AllowTgt: "G@role:db", AllowTgtType: "compound"},
			"motd": {Data: json.RawMessage(`"hello"`), AllowTgt: "G@os:FreeBSD", AllowTgtType: "compound"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	loaded, _, err := policy.Load([]byte(`
roles:
  reader:
    - target: '*'
      functions: ['dsn', 'motd']
bindings:
  - principal: 'node:*'
    roles: ['reader']
`), "mine-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)
	l.server.Policy = loaded

	read := func(c *transport.Client, fun string) bool {
		got, err := c.FetchMine(context.Background(), transport.MineGetRequest{Target: "db1.example", Function: fun})
		if err != nil {
			t.Fatal(err)
		}
		_, ok := got.Data["db1.example"]
		return ok
	}
	if read(liar, "dsn") {
		t.Error("a node that claimed role: db read an entry kept for database hosts")
	}
	if !read(bsd, "motd") {
		t.Error("a restriction on a trusted grain no longer admits the node it names")
	}
	if read(liar, "motd") {
		t.Error("a restriction on a trusted grain admitted a node it does not name")
	}
}
