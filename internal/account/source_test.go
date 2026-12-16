package account

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Steady is what the API asks before it revokes anything for a removal:
// has the file held this answer long enough to be an edit, not a write in
// progress? 5.858.1.
func TestASourceSaysWhenAnAnswerHasHeldStill(t *testing.T) {
	hash, err := Hash("pw", MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "accounts.yaml")
	stamp := time.Now().Add(-time.Hour)
	write := func(body string) {
		t.Helper()
		next := path + ".next"
		if err := os.WriteFile(next, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		stamp = stamp.Add(time.Second)
		if err := os.Chtimes(next, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, path); err != nil {
			t.Fatal(err)
		}
	}
	one := "accounts:\n  ed:\n    hash: '" + hash + "'\n"
	write(one)
	now := time.Unix(1_000_000, 0)
	src, err := OpenSourceWithClock(path, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	const d = 10 * time.Second

	f, _ := src.Current()
	if steady, wait := src.Steady(f, d); steady || wait != d {
		t.Errorf("just read: steady %v, wait %v", steady, wait)
	}
	now = now.Add(4 * time.Second)
	if steady, wait := src.Steady(f, d); steady || wait != 6*time.Second {
		t.Errorf("four seconds on: steady %v, wait %v", steady, wait)
	}
	now = now.Add(6 * time.Second)
	if steady, _ := src.Steady(f, d); !steady {
		t.Error("ten seconds on, unchanged: not steady")
	}

	// A write since f was read makes f unsteady before anybody reads the
	// new file: it is the finished write that a torn read is waiting for.
	write(one + "  bob:\n    hash: '" + hash + "'\n")
	if steady, _ := src.Steady(f, d); steady {
		t.Error("the file was rewritten after the answer, and the answer was steady")
	}
	g, _ := src.Current()
	if steady, _ := src.Steady(g, d); steady {
		t.Error("an answer read just now was steady")
	}
	if steady, _ := src.Steady(f, d); steady {
		t.Error("a superseded answer was steady")
	}
	now = now.Add(d)
	if steady, _ := src.Steady(g, d); !steady {
		t.Error("the new answer, ten seconds on: not steady")
	}

	// Absent is an answer like any other, timed from when it was seen.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if steady, _ := src.Steady(g, d); steady {
		t.Error("the file was removed, and the answer read from it was steady")
	}
	gone, _ := src.Current()
	if steady, _ := src.Steady(gone, d); steady {
		t.Error("an absence seen just now was steady")
	}
	now = now.Add(d)
	if again, _ := src.Current(); again != gone {
		t.Error("asking again about an absent file gave a different answer")
	}
	if steady, _ := src.Steady(gone, d); !steady {
		t.Error("an absence ten seconds old: not steady")
	}
}
