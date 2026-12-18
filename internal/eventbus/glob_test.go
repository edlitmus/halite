package eventbus

import (
	"math/rand"
	"path"
	"strings"
	"testing"
	"time"
)

// matchSegmentsByRecursion is the matcher matchSegments replaced, kept to
// hold the new one to the same answers.
func matchSegmentsByRecursion(pattern, tag []string) bool {
	for len(pattern) > 0 {
		if pattern[0] == "**" {
			if len(pattern) == 1 {
				return true
			}
			for i := 0; i <= len(tag); i++ {
				if matchSegmentsByRecursion(pattern[1:], tag[i:]) {
					return true
				}
			}
			return false
		}
		if len(tag) == 0 {
			return false
		}
		ok, err := path.Match(pattern[0], tag[0])
		if err != nil || !ok {
			return false
		}
		pattern, tag = pattern[1:], tag[1:]
	}
	return len(tag) == 0
}

func TestGlobMatchingAgreesWithTheRecursionItReplaced(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	segs := []string{"**", "*", "a", "b", "a*", "[ab]", "[", ""}
	words := []string{"a", "b", "ab", "ba", ""}
	for n := 0; n < 50000; n++ {
		p := make([]string, rng.Intn(6))
		for i := range p {
			p[i] = segs[rng.Intn(len(segs))]
		}
		tg := make([]string, rng.Intn(6))
		for i := range tg {
			tg[i] = words[rng.Intn(len(words))]
		}
		if got, want := matchSegments(p, tg), matchSegmentsByRecursion(p, tg); got != want {
			t.Fatalf("%q against %q: %v, want %v", strings.Join(p, "/"), strings.Join(tg, "/"), got, want)
		}
	}
}

// A glob alternating `**` with a segment the tag never has tried every
// split at every `**` (DIVERGENCE 5.902).
func TestAGlobOfManyDoubleStarsIsFast(t *testing.T) {
	pattern := strings.Repeat("**/x/", 60) + "**/y"
	tag := strings.Repeat("x/", 60) + "z"
	start := time.Now()
	if MatchTag(pattern, tag) {
		t.Error("matched a tag that does not end in y")
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("one match took %v", took)
	}
}
