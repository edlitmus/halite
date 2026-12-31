package relay

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/job"
)

// forwardingRelay is relayForTest with the upstream connected and one job
// known to be this relay's, so Return posts rather than ignores.
func forwardingRelay(t *testing.T) (*Relay, job.ID) {
	t.Helper()
	r := relayForTest(t)
	jid := job.ID("20261214T090000000001")
	r.remember(jid, true, r.opts.now().Add(time.Hour))
	r.setConnected(true)
	return r, jid
}

// **Returns past the bound go to the spool instead of waiting.** Each
// return a relay files is posted from a goroutine of its own, and each
// waited up to 30 seconds for a request slot with nothing bounding how many
// waited: on r720, 426,620 of them, and a relay that never told its
// restarted upstream about a node (DIVERGENCE 5.808.10). With the upstream
// holding every post, the first pendingMax wait and the rest are spooled
// at once, and the drain is asked to run.
func TestReturnsPastTheBoundAreSpooledNotLeftWaiting(t *testing.T) {
	r, jid := forwardingRelay(t)
	r.pendingMax = 8
	r.kick = make(chan struct{}, 1)
	release := make(chan struct{})
	r.returnFn = func(ctx context.Context, _ *job.Return) error {
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var waiting sync.WaitGroup
	for i := 0; i < 8; i++ {
		waiting.Add(1)
		go func() {
			defer waiting.Done()
			r.Return(&job.Return{JID: jid, NodeID: fmt.Sprintf("r1-%05d.simfleet", i), Fun: "test.ping"})
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for r.pending.Load() < 8 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if p := r.pending.Load(); p != 8 {
		t.Fatalf("%d returns waiting to post, want 8", p)
	}
	done := make(chan struct{})
	go func() {
		for i := 8; i < 40; i++ {
			r.Return(&job.Return{JID: jid, NodeID: fmt.Sprintf("r1-%05d.simfleet", i), Fun: "test.ping"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		close(release)
		waiting.Wait()
		t.Fatalf("32 returns past a bound of 8 waited for the upstream; %d spooled", r.spool.Count())
	}
	if c := r.spool.Count(); c != 32 {
		t.Errorf("%d returns spooled, want the 32 past the bound", c)
	}
	select {
	case <-r.kick:
	default:
		t.Error("returns were spooled with the upstream connected and the drain was not asked to run")
	}
	close(release)
	waiting.Wait()
	if p := r.pending.Load(); p != 0 {
		t.Errorf("%d returns still counted as pending once every post finished", p)
	}
	if c := r.spool.Count(); c != 32 {
		t.Errorf("%d returns spooled after the posts finished, want 32", c)
	}
}

// **A return the relay cannot post is not one log line each.** Every one
// took the logger's lock, and under 3.75 million returns on r720 that lock
// was what the relay's own watchFleet and drain waited behind, so it never
// told its restarted upstream about a node (DIVERGENCE 5.808.10). The first
// is written at once; the rest of the interval are counted, and the next
// line says how many.
func TestAReturnThatCannotBePostedIsNotLoggedEveryTime(t *testing.T) {
	r, jid := forwardingRelay(t)
	now := r.opts.now()
	r.opts.Now = func() time.Time { return now }
	var mu sync.Mutex
	var lines []map[string]any
	r.opts.Log = func(_ string, msg string, kv ...any) {
		if msg != "a return could not be forwarded upstream; spooling it" {
			return
		}
		rec := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			rec[kv[i].(string)] = kv[i+1]
		}
		mu.Lock()
		lines = append(lines, rec)
		mu.Unlock()
	}
	r.returnFn = func(context.Context, *job.Return) error { return fmt.Errorf("the upstream is overloaded") }
	for i := 0; i < 1000; i++ {
		r.Return(&job.Return{JID: jid, NodeID: fmt.Sprintf("r1-%05d.simfleet", i), Fun: "test.ping"})
	}
	if len(lines) != 1 {
		t.Fatalf("1,000 returns that could not be posted in one interval wrote %d warnings, want 1", len(lines))
	}
	now = now.Add(perReturnLogEvery)
	r.Return(&job.Return{JID: jid, NodeID: "r1-01000.simfleet", Fun: "test.ping"})
	if len(lines) != 2 || lines[1]["not_logged_since_last"] != 999 {
		t.Errorf("after the interval: %d warnings, the second saying %v held back; want 2, 999",
			len(lines), lines[len(lines)-1]["not_logged_since_last"])
	}
	if c := r.spool.Count(); c != 1001 {
		t.Errorf("%d returns spooled, want every one of the 1,001", c)
	}
}
