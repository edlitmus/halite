package hub

import (
	"testing"
	"time"

	"github.com/halostat/halostat/internal/nodeevidence"
)

// A node's conflicting reports are recorded once each and at most
// maxAnchorConflicts times in all, and each still names the head it
// contradicts. A compromised node chose the number and hash it reported
// and wrote a line, and re-read the whole file, every time (finding 108
// of the 2026-12-10 audit, DIVERGENCE 5.942).
func TestConflictingAnchorReportsAreRecordedBoundedly(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenAnchorStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(string) (string, error) { return "receipt", nil }
	now := time.Now()
	record := func(seq uint64, hash string) *nodeevidence.Anchor {
		t.Helper()
		got, err := store.Record("web1.example", seq, hash, now, sign)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for seq := uint64(1); seq <= 3; seq++ {
		record(seq, headA)
	}
	conflicts := func() int {
		n := 0
		for _, line := range anchorLines(t, dir, "web1.example") {
			if line.Result == nodeevidence.AnchorConflict {
				n++
			}
		}
		return n
	}

	for i := 0; i < 5; i++ {
		got := record(2, headB)
		if got.Result != nodeevidence.AnchorConflict || got.PriorSeq != 2 || got.PriorHash != headA {
			t.Fatalf("a conflict at 2 answered %+v", got)
		}
	}
	if n := conflicts(); n != 1 {
		t.Errorf("the same conflict five times wrote %d lines, want 1", n)
	}

	for i := 0; i < maxAnchorConflicts+50; i++ {
		got := record(uint64(1+i%2), headB)
		if got.Result != nodeevidence.AnchorConflict {
			t.Fatalf("report %d was answered %q", i, got.Result)
		}
	}
	if n := conflicts(); n != maxAnchorConflicts {
		t.Errorf("%d differing conflicts wrote %d lines, want the bound, %d", maxAnchorConflicts+51, n, maxAnchorConflicts)
	}
	if got := record(4, headA); got.Result != nodeevidence.AnchorAccepted {
		t.Errorf("a head past the conflicts was answered %q", got.Result)
	}
}
