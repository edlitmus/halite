package relay

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/transport"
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
// (DIVERGENCE 5.808.2, 5.808.5). Every return still goes, once. The order
// they go in is TestADrainSendsTheOldestFirstAndSeveralAtOnce's.
func TestADrainListsTheSpoolOnce(t *testing.T) {
	r := relayForTest(t)
	spoolReturns(t, r, 200)
	var mu sync.Mutex
	sent := map[string]int{}
	r.returnFn = func(_ context.Context, ret *job.Return) error {
		mu.Lock()
		sent[ret.NodeID]++
		mu.Unlock()
		return nil
	}
	before := r.spool.listings.Load()
	r.drain(context.Background())
	if n := r.spool.listings.Load() - before; n > 2 {
		t.Errorf("draining 200 returns listed the spool %d times, want at most 2", n)
	}
	for i := 1; i <= 200; i++ {
		if n := sent[fmt.Sprintf("r1-%05d.simfleet", i)]; n != 1 {
			t.Errorf("r1-%05d.simfleet was sent %d times, want once", i, n)
		}
	}
	if c := r.spool.Count(); c != 0 {
		t.Errorf("%d returns left in the spool", c)
	}
}

// **A drain sends the oldest first, and several at once.** It sent one and
// waited for it, and the upstream makes a return durable before it answers,
// so every drained return paid a sync of its own: a million drained at about
// 400 a second on r720 (DIVERGENCE 5.808.17). Now drainInFlight are on their
// way together, the oldest drainInFlight first, and no more than that.
func TestADrainSendsTheOldestFirstAndSeveralAtOnce(t *testing.T) {
	r := relayForTest(t)
	spoolReturns(t, r, 100)
	arrived := make(chan string, 100)
	release := make(chan struct{})
	r.returnFn = func(_ context.Context, ret *job.Return) error {
		arrived <- ret.NodeID
		<-release
		return nil
	}
	done := make(chan struct{})
	go func() { r.drain(context.Background()); close(done) }()

	first := map[string]bool{}
	deadline := time.After(5 * time.Second)
	for len(first) < drainInFlight {
		select {
		case id := <-arrived:
			first[id] = true
		case <-deadline:
			close(release)
			t.Fatalf("%d returns were on their way at once, want %d", len(first), drainInFlight)
		}
	}
	for i := 1; i <= drainInFlight; i++ {
		if id := fmt.Sprintf("r1-%05d.simfleet", i); !first[id] {
			t.Errorf("%s, among the %d oldest, was not among the first sent", id, drainInFlight)
		}
	}
	select {
	case id := <-arrived:
		t.Errorf("%s was sent while %d were still on their way; the drain has no bound", id, drainInFlight)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	<-done
	if c := r.spool.Count(); c != 0 {
		t.Errorf("%d returns left in the spool", c)
	}
}

// **A drain that meets a failure loses nothing and sends nothing twice.**
// With several returns on their way, a failure stops the handing out and
// not the sends already started; each of those is kept or removed by its
// own answer. The next drain sends what is left, once.
func TestADrainThatFailsLosesNothingAndSendsNothingTwice(t *testing.T) {
	r := relayForTest(t)
	spoolReturns(t, r, 300)
	var mu sync.Mutex
	took := map[string]int{}
	var calls atomic.Int64
	r.returnFn = func(_ context.Context, ret *job.Return) error {
		if calls.Add(1) > 100 {
			return fmt.Errorf("the upstream has gone")
		}
		mu.Lock()
		took[ret.NodeID]++
		mu.Unlock()
		return nil
	}
	// A deadline, so that a drain which does not stop at the failure ends
	// and fails the count below rather than listing the spool for ever.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	r.drain(ctx)
	cancel()
	if n := calls.Load(); n > 100+int64(drainInFlight) {
		t.Errorf("the drain made %d sends after the upstream went, want at most %d: "+
			"it did not stop at the failure", n-100, drainInFlight)
	}
	if left, want := r.spool.Count(), 300-len(took); left != want {
		t.Errorf("%d returns are spooled after the upstream took %d of 300, want %d", left, len(took), want)
	}

	r.returnFn = func(_ context.Context, ret *job.Return) error {
		mu.Lock()
		took[ret.NodeID]++
		mu.Unlock()
		return nil
	}
	r.drain(context.Background())
	for i := 1; i <= 300; i++ {
		if n := took[fmt.Sprintf("r1-%05d.simfleet", i)]; n != 1 {
			t.Errorf("the upstream took r1-%05d.simfleet %d times, want once", i, n)
		}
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
