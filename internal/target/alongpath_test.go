package target

import (
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/value"
)

// matchByTraverse is how a grain target matched before alongPath: each
// candidate's path resolved from the root on its own.
func matchByTraverse(t *testing.T, expr string, grains *value.Map) bool {
	t.Helper()
	cands, err := splitCandidates(expr)
	if err != nil {
		return false
	}
	for _, c := range cands {
		g, err := compileGlob(expr, c.pattern, &budget{left: maxPatternBytes})
		if err != nil {
			return false
		}
		if v, ok := value.Traverse(grains, c.key, ":"); ok && matchScalarOrList(v, g) {
			return true
		}
	}
	return false
}

func TestWalkingTheGrainPathOnceMatchesTraversingEachCandidate(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	words := []string{"a", "b", "0", "1", "eth0", "aa", ""}
	var build func(depth int) any
	build = func(depth int) any {
		switch {
		case depth == 0 || rng.Intn(4) == 0:
			return words[rng.Intn(len(words))]
		case rng.Intn(3) == 0:
			l := make([]any, rng.Intn(3))
			for i := range l {
				l[i] = build(depth - 1)
			}
			return l
		}
		m := value.NewMap(0)
		for i := rng.Intn(3); i >= 0; i-- {
			m.Set(words[rng.Intn(len(words))], build(depth-1))
		}
		return m
	}
	for n := 0; n < 20000; n++ {
		grains, _ := build(4).(*value.Map)
		if grains == nil {
			grains = value.NewMap(0)
		}
		parts := make([]string, 1+rng.Intn(5))
		for i := range parts {
			parts[i] = words[rng.Intn(len(words))]
			if rng.Intn(5) == 0 {
				parts[i] = "*"
			}
		}
		expr := strings.Join(parts, ":")
		m, err := Compile(Grain, expr, nil)
		if err != nil {
			continue
		}
		node := Node{ID: "n", Grains: grains, Pillar: value.NewMap(0)}
		if got, want := m.Match(node), matchByTraverse(t, expr, grains); got != want {
			t.Fatalf("G@%s against %v: %v, want %v", expr, grains, got, want)
		}
	}
}

// A 1 MiB path with a few hundred colons after it was read once per
// colon for every node (finding 89 of the 2026-12-10 audit, DIVERGENCE
// 5.903).
func TestALongGrainPathIsWalkedOncePerNode(t *testing.T) {
	expr := strings.Repeat("k", MaxExprLen-400) + strings.Repeat(":", 250)
	m, err := Compile(Grain, expr, nil)
	if err != nil {
		t.Fatal(err)
	}
	node := Node{ID: "n", Grains: value.MapOf("os", "FreeBSD"), Pillar: value.NewMap(0)}
	start := time.Now()
	for i := 0; i < 100; i++ {
		m.Match(node)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("a hundred nodes took %v", took)
	}
}
