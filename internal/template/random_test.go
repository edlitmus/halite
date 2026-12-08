package template

import "testing"

// **The stream is AES-256-CTR keyed by HMAC-SHA-256(seed, name)**, checked
// against another implementation rather than against itself: the two
// draws below were computed with Python's hmac and the `cryptography`
// package's AES-CTR on 2026-12-08, from the same seed and name, as the
// first two big-endian uint64s of the keystream reduced mod 1000003. A
// test that compared the stream with a second call to the same code would
// pass whatever the construction was (DIVERGENCE 5.799). Every seed here
// is at least 112 bits, which fips140=only requires of an HMAC key; a
// real seed is 64 hex characters.
func TestTheRandomStreamIsWhatAnotherImplementationComputes(t *testing.T) {
	s, err := newRandomStream("a fixed template seed", "kat.sls", false)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{514287, 976503} {
		if got := s.Intn(1000003); got != want {
			t.Errorf("draw %d = %d, want %d", i, got, want)
		}
	}
}

// With no seed, or nondeterministic, the key is fresh: two renders do not
// draw the same thing. Before 5.799 an empty seed was SHA-256 of the
// template name, so every machine drew the same values from it.
func TestNoSeedDrawsSomethingNobodyCanRepeat(t *testing.T) {
	for _, nondet := range []bool{false, true} {
		seed := ""
		if nondet {
			seed = "a seed that nondeterministic overrides"
		}
		a, _ := newRandomStream(seed, "x.sls", nondet)
		b, _ := newRandomStream(seed, "x.sls", nondet)
		if a.uint64() == b.uint64() && a.uint64() == b.uint64() {
			t.Errorf("nondeterministic %v, seed %q: two streams drew the same values", nondet, seed)
		}
	}
}

func TestIntnStaysInRange(t *testing.T) {
	s, _ := newRandomStream("a seed for the range test", "x.sls", false)
	seen := map[int]int{}
	for range 30000 {
		v := s.Intn(3)
		if v < 0 || v >= 3 {
			t.Fatalf("Intn(3) = %d", v)
		}
		seen[v]++
	}
	for v := range 3 {
		if seen[v] < 9500 || seen[v] > 10500 {
			t.Errorf("Intn(3) drew %d %d times in 30000; the draws are not spread evenly: %v", v, seen[v], seen)
		}
	}
	if s.Intn(0) != 0 || s.Intn(-1) != 0 {
		t.Error("Intn of a non-positive bound is not 0")
	}
}
