package hub

import (
	"context"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/transport"
)

// A kill stops a batch: no slice is sent after it. The batch loop kept
// its own copy of the job and never read the record the kill wrote, so
// a killed rollout went on to every node not yet reached (finding 42 of
// the 2026-12-10 audit, DIVERGENCE 5.918).
func TestAKilledBatchSendsNoFurtherSlice(t *testing.T) {
	l := newLab(t).withJobs(t)
	// Nodes that never answer, so each slice waits out its one-second
	// timeout and the kill lands between slices.
	stop, tr := l.fleetOf(t, 6, func(string) bool { return false })
	defer stop()
	op := l.operator(t, "ed")
	ctx := context.Background()

	res, err := op.Submit(ctx, transport.SubmitRequest{
		Target: "*", Fun: "test.ping", Batch: "2", BatchTimeoutSecs: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for tr.count() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if tr.count() != 2 {
		t.Fatalf("the first slice reached %d nodes", tr.count())
	}
	if _, err := op.KillJob(ctx, res.JID); err != nil {
		t.Fatal(err)
	}
	atKill := tr.count()
	// Three slice timeouts: time enough for the old loop to send two more
	// slices. One slice may already have been on its way when the kill
	// landed, on a slow machine; none may follow it.
	time.Sleep(3500 * time.Millisecond)
	if n := tr.count(); n > atKill+2 || n == 6 {
		t.Errorf("%d nodes ran a batch that was killed when %d had", n, atKill)
	}
}
