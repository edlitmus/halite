package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A beacon poll or a mine update reads the tree under a pin of its own, as
// a job does. They read under the one pin a process keeps for a one-shot
// command, so the first revision the agent accepted answered every later
// poll, and a newer signed revision -- the way an operator withdraws a bad
// state -- was refused as a changed file (finding 132 of the 2026-12-10
// audit, DIVERGENCE 5.935).
func TestEachPollReadsTheRevisionSignedNow(t *testing.T) {
	n, dir, sign := signedLocalNode(t, "")
	states := filepath.Join(dir, "states")
	sign(states)
	read := func() error {
		_, err := n.pinnedContext(nil).Files.Fetch("base", "salt://web.sls")
		return err
	}
	if err := read(); err != nil {
		t.Fatalf("the first poll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(states, "web.sls"), []byte("say:\n  test.nop: [withdrawn]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // a manifest's issue time is in whole seconds
	sign(states)
	if err := read(); err != nil {
		t.Errorf("a poll after a newer revision was signed: %v", err)
	}
}
