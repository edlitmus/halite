package relay

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edlitmus/halite/internal/job"
	"github.com/edlitmus/halite/internal/transport"
)

// spoolReturns puts n returns in the relay's spool, for nodes r1-00001 ...
func spoolReturns(t *testing.T, r *Relay, n int) {
	t.Helper()
	now := time.Now()
	for i := 1; i <= n; i++ {
		body, _ := json.Marshal(job.Return{JID: "20261211T000000000001", NodeID: fmt.Sprintf("r1-%05d.simfleet", i), Fun: "test.ping"})
		if err := r.spool.Put(body, now.Add(time.Duration(i))); err != nil {
			t.Fatal(err)
		}
	}
}

// **A drain lists the spool once, not once per return.** Next listed and
// sorted the directory to find one entry, and the log line's Count listed
// it again: with 25,000 spooled that was 25.8 ms a return on a Mac before
// anything was sent, and on AWS 25,000 drained at 26 to 38 a second
// (DIVERGENCE 5.808.2, 5.808.5). Every return still goes, oldest first.
func TestADrainListsTheSpoolOnce(t *testing.T) {
	r := relayForTest(t)
	spoolReturns(t, r, 200)
	var sent []string
	r.returnFn = func(_ context.Context, ret *job.Return) error {
		sent = append(sent, ret.NodeID)
		return nil
	}
	before := r.spool.listings.Load()
	r.drain(context.Background())
	if n := r.spool.listings.Load() - before; n > 2 {
		t.Errorf("draining 200 returns listed the spool %d times, want at most 2", n)
	}
	if len(sent) != 200 || sent[0] != "r1-00001.simfleet" || sent[199] != "r1-00200.simfleet" {
		t.Errorf("sent %d returns, first %v; want all 200, oldest first", len(sent), sent[:min(1, len(sent))])
	}
	if c := r.spool.Count(); c != 0 {
		t.Errorf("%d returns left in the spool", c)
	}
}

// **Two drains do not send the same return.** A session that failed at once
// left its sync and drain running into the next, and two drains read the
// same oldest entry: on loopback 1,993 of 2,000 returns were sent twice
// (DIVERGENCE 5.808.6).
func TestTwoDrainsDoNotSendTheSameReturnTwice(t *testing.T) {
	r := relayForTest(t)
	spoolReturns(t, r, 50)
	var mu sync.Mutex
	sends := map[string]int{}
	r.returnFn = func(_ context.Context, ret *job.Return) error {
		time.Sleep(time.Millisecond)
		mu.Lock()
		sends[ret.NodeID]++
		mu.Unlock()
		return nil
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); r.drain(context.Background()) }()
	}
	wg.Wait()
	for node, n := range sends {
		if n != 1 {
			t.Errorf("%s was sent %d times", node, n)
		}
	}
}

// **A refused return is tried again while the relay stays connected.** A
// drain ran once per session and stopped at a refusal, and nothing tried
// again until the relay reconnected: on loopback, 2,000 returns sat behind
// one refused for eight minutes (DIVERGENCE 5.808.6).
func TestARefusedSpoolIsTriedAgainWhileConnected(t *testing.T) {
	r := relayForTest(t)
	r.opts.DrainEvery = 10 * time.Millisecond
	r.sendFn = func(context.Context, transport.RelayUpdate) error { return nil }
	r.connectedFn = func() map[string]time.Time { return map[string]time.Time{} }
	r.absentFn = func() ([]string, error) { return nil, nil }
	spoolReturns(t, r, 3)
	var refusals atomic.Int64
	r.returnFn = func(_ context.Context, ret *job.Return) error {
		if refusals.Add(1) == 1 {
			return &transport.RefusedError{Path: "/v1/return", Status: 403, Msg: "not yet"}
		}
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.syncThenDrain(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for r.spool.Count() > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d returns still spooled after a refusal, with the session open", r.spool.Count())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A session's sync and drain stop when the session does, rather than
// running into the next one.
func TestASessionsSyncStopsWithIt(t *testing.T) {
	r := relayForTest(t)
	r.opts.Retry = 5 * time.Millisecond
	r.sendFn = func(context.Context, transport.RelayUpdate) error { return fmt.Errorf("refused") }
	r.connectedFn = func() map[string]time.Time { return map[string]time.Time{} }
	r.absentFn = func() ([]string, error) { return nil, nil }
	r.setConnected(true) // as the next session would have it
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.syncThenDrain(ctx); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a session's sync went on after its session ended")
	}
}
