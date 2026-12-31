package target

import (
	"math/rand"
	"testing"

	"github.com/halostat/halostat/internal/value"
)

// IdentityOnly is what lets the dispatcher match a target without reading
// any node's cached grains (DIVERGENCE 5.797), so a wrong yes is a job
// that goes to the wrong hosts: a grain term matched against no grains.
// Every kind that reads anything but the ID must say no, wherever in the
// expression it sits, a nodegroup's expansion included.
func TestIdentityOnlyIsTrueOnlyForTargetsThatReadNoGrains(t *testing.T) {
	groups := Nodegroups{
		"webs":      "web* or L@db1,db2",
		"dbs":       "G@role:db",
		"nested":    "N@webs and not E@^x",
		"withgrain": "N@webs or N@dbs",
	}
	cases := []struct {
		kind Kind
		expr string
		want bool
	}{
		{Glob, "*", true},
		{Glob, "web1.example", true},
		{List, "a,b", true},
		{Regex, "^web[0-9]+", true},
		{Compound, "web* and not E@^db", true},
		{Compound, "L@a,b or c*", true},
		{Compound, "N@webs", true},
		{Compound, "N@nested", true},
		{Nodegroup, "webs", true},

		{Grain, "role:web", false},
		{GrainRegex, "role:w.*", false},
		{Pillar, "role:web", false},
		{PillarRegex, "role:w.*", false},
		{Subnet, "10.0.0.0/8", false},
		{Compound, "* and G@role:web", false},
		// Short-circuiting never reaches the grain term for a node named
		// web1, but it does for every other node.
		{Compound, "web1 or G@role:web", false},
		{Compound, "not I@role:db", false},
		{Compound, "web* and S@10.0.0.0/8", false},
		{Compound, "N@dbs", false},
		{Compound, "* and N@withgrain", false},
		{Nodegroup, "withgrain", false},
	}
	for _, c := range cases {
		m, err := Compile(c.kind, c.expr, groups)
		if err != nil {
			t.Fatalf("%s %q: %v", c.kind, c.expr, err)
		}
		if got := m.IdentityOnly(); got != c.want {
			t.Errorf("%s %q: IdentityOnly = %v, want %v", c.kind, c.expr, got, c.want)
		}
	}
}

// What IdentityOnly promises, checked against Match rather than against
// the list above: a target that says yes answers every node the same
// with its grains as without them.
func TestAnIdentityOnlyTargetAnswersTheSameWithoutGrains(t *testing.T) {
	rnd := rand.New(rand.NewSource(796))
	exprs := []string{"*", "node1*", "L@node3.example.com,node4.example.com",
		"E@node[0-9]\\.", "node2* or not E@7", "not (node1* and E@5)"}
	for i := 0; i < 200; i++ {
		exprs = append(exprs, randomPositiveExpr(rnd, 3))
	}
	sawGrainTerm := false
	for _, expr := range exprs {
		m, err := Compile(Compound, expr, nil)
		if err != nil {
			t.Fatalf("%q: %v", expr, err)
		}
		if !m.IdentityOnly() {
			sawGrainTerm = true
			continue
		}
		for j := 0; j < 50; j++ {
			n := randomNode(rnd, 1+rnd.Intn(len(grainNames)))
			bare := Node{ID: n.ID, Grains: value.NewMap(0), Pillar: value.NewMap(0)}
			if m.Match(n) != m.Match(bare) {
				t.Fatalf("%q says it reads only the ID, and answers %s differently "+
					"with grains %v", expr, n.ID, n.Grains)
			}
		}
	}
	if !sawGrainTerm {
		t.Fatal("no expression read a grain, so the check above never saw a no")
	}
}
