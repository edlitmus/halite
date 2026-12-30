package hub

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/target"
)

// A target that is only a list of IDs reads no node's file at all.
//
// It used to read exactly the nodes it named: before the list narrowed
// the candidates a one-node target read all twenty (DIVERGENCE 5.760),
// and after it, the one. A target that reads nothing but IDs now matches
// without the node cache (5.797), so the count is none; the narrowing
// still decides which nodes the keystore is asked about, which is what
// TestTargetableAmongIsTargetableNodesRestrictedToTheNames holds.
func TestAListTargetReadsNoNodeFiles(t *testing.T) {
	s, cache := memoHub(t, 20)

	got := resolveOn(t, s, target.List, "n03.example,n07.example")

	if want := []string{"n03.example", "n07.example"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("matched %v, want %v", got, want)
	}
	if reads := cache.reads.Load(); reads != 0 {
		t.Fatalf("a list naming 2 of 20 nodes read %d cache files; it needs none", reads)
	}
}

// The same holds when the list is written as a term of a compound
// expression, which is how a reaction's caller target arrives.
func TestAListTermReadsNoNodeFiles(t *testing.T) {
	s, cache := memoHub(t, 20)

	got := resolveOn(t, s, target.Compound, "L@n05.example")

	if want := []string{"n05.example"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("matched %v, want %v", got, want)
	}
	if reads := cache.reads.Load(); reads != 0 {
		t.Fatalf("`L@n05.example` read %d cache files, want none", reads)
	}
}

// And when it is a node's own name with no wildcard in it, which is what
// a reaction's `tgt: {{ data['id'] }}` is: a glob, by default, that can
// only match itself. This is the shape the FreeBSD profile found walking
// the fleet for every reaction.
func TestAnExactNameReadsNoNodeFiles(t *testing.T) {
	s, cache := memoHub(t, 20)

	got := resolveOn(t, s, target.Glob, "n09.example")

	if want := []string{"n09.example"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("matched %v, want %v", got, want)
	}
	if reads := cache.reads.Load(); reads != 0 {
		t.Fatalf("an exact name read %d cache files, want none", reads)
	}
}

// A glob is still evaluated against every node.
func TestAGlobStillReachesEveryNodeItMatches(t *testing.T) {
	s, _ := memoHub(t, 20)

	got := resolveOn(t, s, target.Glob, "n0?.example")

	if len(got) != 10 {
		t.Fatalf("`n0?.example` matched %d nodes, want 10", len(got))
	}
}

// A target that is not only a list must still be evaluated against every
// node: `not L@a` names one node and reaches the other nineteen.
func TestANegatedListStillReachesEveryOtherNode(t *testing.T) {
	s, _ := memoHub(t, 20)

	got := resolveOn(t, s, target.Compound, "not L@n05.example")

	if len(got) != 19 {
		t.Fatalf("`not L@n05.example` matched %d nodes, want 19", len(got))
	}
	for _, id := range got {
		if id == "n05.example" {
			t.Fatal("`not L@n05.example` matched the node it names")
		}
	}
}

// A listed ID the hub does not accept was never in the set the list was
// matched against, and is still not matched; a repeated ID is one node.
func TestAListNamingAnUnknownOrRepeatedNodeMatchesTheKnownOnceOnly(t *testing.T) {
	s, _ := memoHub(t, 5)

	got := resolveOn(t, s, target.List, "n01.example, nobody.example,n01.example,,n02.example")

	if want := []string{"n01.example", "n02.example"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("matched %v, want %v", got, want)
	}
}

// A listed node whose cached data will not decode is matched on its ID:
// the list never asks about its grains. Before DIVERGENCE 5.797 it was
// skipped, and a dispatch naming only it was refused, so a corrupt grains
// file held a node out of jobs that named it.
//
// A target that does read grains still reports it, and a dispatch that
// skipped every node it considered says so rather than matching nothing.
func TestAListNamingAnUndecodableNodeMatchesItAndAGrainTermSaysSo(t *testing.T) {
	s, cache := memoHub(t, 5)
	if err := os.WriteFile(filepath.Join(cache.dir, "n02.example.json"), []byte(`{"node_id":"n02.example","grains":"not json"`), 0o600); err != nil {
		t.Fatal(err)
	}

	if got := resolveOn(t, s, target.List, "n02.example"); !reflect.DeepEqual(got, []string{"n02.example"}) {
		t.Fatalf("a list naming n02 matched %v; want it, matched on its ID", got)
	}

	m, err := target.Compile(target.Compound, "L@n02.example and G@role:*", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.resolve(m, "")

	if err == nil || !strings.Contains(err.Error(), "n02.example") {
		t.Fatalf("resolve = %v; want an error naming n02.example", err)
	}
}

// Which targets are only a list is the target package's to say, and
// each shape here is one a dispatcher could be wrong about.
func TestWhichTargetsAreOnlyAListOfNodes(t *testing.T) {
	groups := target.Nodegroups{
		"pair":    "L@a,b",
		"notpair": "not L@a,b",
		"nested":  "N@pair",
		"mixed":   "L@a and G@role:web",
		"one":     "a",
	}
	cases := []struct {
		kind target.Kind
		expr string
		want []string
		ok   bool
	}{
		{target.List, "a, b ,c", []string{"a", "b", "c"}, true},
		{target.Compound, "L@a,b", []string{"a", "b"}, true},
		{target.Compound, "(L@a,b)", []string{"a", "b"}, true},
		{target.Compound, "((L@a))", []string{"a"}, true},
		{target.Compound, "N@pair", []string{"a", "b"}, true},
		{target.Nodegroup, "pair", []string{"a", "b"}, true},
		{target.Nodegroup, "nested", []string{"a", "b"}, true},
		{target.Compound, "not L@a", nil, false},
		{target.Compound, "not (L@a)", nil, false},
		{target.Compound, "L@a or L@b", nil, false},
		{target.Compound, "L@a and L@a,b", nil, false},
		{target.Compound, "L@a and G@role:web", nil, false},
		{target.Compound, "N@notpair", nil, false},
		{target.Compound, "N@mixed", nil, false},
		{target.Nodegroup, "notpair", nil, false},
		{target.Compound, "G@role:web", nil, false},
		{target.Glob, "web1.example", []string{"web1.example"}, true},
		{target.Compound, "web1.example", []string{"web1.example"}, true},
		{target.Compound, "(web1.example)", []string{"web1.example"}, true},
		{target.Compound, "user@host", []string{"user@host"}, true},
		{target.Nodegroup, "one", []string{"a"}, true},
		{target.Compound, "not web1.example", nil, false},
		{target.Compound, "web1.example or web2.example", nil, false},
		{target.Compound, "web1.example and G@role:web", nil, false},
		{target.Glob, "*", nil, false},
		{target.Glob, "web?.example", nil, false},
		{target.Glob, "web[12].example", nil, false},
		{target.Compound, "web*", nil, false},
		{target.Glob, "a*", nil, false},
		{target.Regex, "a.*", nil, false},
		{target.Grain, "role:web", nil, false},
	}
	for _, tc := range cases {
		m, err := target.Compile(tc.kind, tc.expr, groups)
		if err != nil {
			t.Fatalf("%v %q: %v", tc.kind, tc.expr, err)
		}
		got, ok := m.Named()
		if ok != tc.ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%v %q: Named() = %v, %v; want %v, %v", tc.kind, tc.expr, got, ok, tc.want, tc.ok)
		}
	}
}

// A named target is answered without listing the estate, and the answer
// is the one the listing gave: accepted nodes, and nodes reached through
// a relay, which have no key here and never will (SPEC 5.3).
func TestTargetableAmongIsTargetableNodesRestrictedToTheNames(t *testing.T) {
	s, _ := memoHub(t, 5)
	// The relay must be connected for its routes to be applied.
	s.fleet().attach("relay.example", time.Now())
	s.fleet().Relay("relay.example", []string{"behind.example"})
	names := []string{"n03.example", "behind.example", "nobody.example", "n01.example", "n03.example"}

	got, err := s.targetableAmong(names)
	if err != nil {
		t.Fatal(err)
	}

	all, err := s.targetableNodes()
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, id := range all {
		if slices.Contains(names, id) {
			want = append(want, id)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("targetableAmong = %v; targetableNodes restricted to the names is %v", got, want)
	}
	if !slices.Contains(got, "behind.example") || len(got) != 3 {
		t.Fatalf("targetableAmong = %v; want n01, n03 and the relayed node", got)
	}
}
