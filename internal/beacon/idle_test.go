package beacon

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// Issue 1280: a node with one beacon spent about 0.2% of a core, almost
// all of it waking for nothing: the queue broadcast every 50 ms and the
// loop ticked every 250 ms, whatever the beacons' intervals.

// An event comes off the queue when its window closes, with nothing but
// pop itself to notice the moment.
func TestTheBeaconQueueDeliversWhenTheWindowClosesWithoutAWaker(t *testing.T) {
	q := newCoalescingQueue(10)
	start := time.Now()
	q.push(queued{tag: "t", key: "k", at: start, window: 300 * time.Millisecond})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	item, ok := q.pop(ctx, time.Now)
	waited := time.Since(start)
	if !ok {
		t.Fatalf("nothing came off the queue in %v", waited)
	}
	if item.tag != "t" || waited < 300*time.Millisecond || waited > 2*time.Second {
		t.Errorf("the event came off after %v, want just after its 300ms window", waited)
	}
}

// Between polls, an engine whose only beacon is due once an hour does not
// wake. The clock is read on each pass of the loop, so a loop that sleeps
// reads it not at all; the quarter-second ticker read it eight times in
// these two seconds.
func TestAnIdleBeaconEngineDoesNotWakeBetweenPolls(t *testing.T) {
	in := instance("slow")
	in.Interval = time.Hour
	polled := make(chan struct{}, 10)
	e, _ := testEngine(t, in, func(*exec.Context, *Instance) ([]Event, error) {
		polled <- struct{}{}
		return nil, nil
	})
	var reads atomic.Int64
	e.Now = func() time.Time { reads.Add(1); return time.Now() }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = e.Run(ctx) }()
	select {
	case <-polled:
	case <-time.After(5 * time.Second):
		t.Fatal("the beacon was never polled")
	}
	// The first pass saw the poll still running and looks again one tick
	// (250ms) later; after that the loop sleeps until the hour is up.
	time.Sleep(600 * time.Millisecond)
	before := reads.Load()
	time.Sleep(2 * time.Second)
	if woke := reads.Load() - before; woke != 0 {
		t.Errorf("the loop read the clock %d times in two seconds with nothing due", woke)
	}
}

// `beacons.add` wakes a loop that is asleep until an hour from now, so a
// beacon added at runtime is polled at once rather than at the next due
// time of the ones already there.
func TestAddingABeaconWakesASleepingEngine(t *testing.T) {
	slow := instance("slow")
	slow.Interval = time.Hour
	reg := NewRegistry()
	reg.Add(Module{Name: "slow", Doc: "a beacon for a test", Fn: func(*exec.Context, *Instance) ([]Event, error) { return nil, nil }})
	added := make(chan struct{}, 10)
	reg.Add(Module{Name: "fresh", Doc: "a beacon for a test", Fn: func(*exec.Context, *Instance) ([]Event, error) {
		added <- struct{}{}
		return nil, nil
	}})
	rec := newRecorder()
	e := &Engine{
		Registry:  reg,
		Instances: []*Instance{slow},
		Context:   func() *exec.Context { return &exec.Context{Ctx: context.Background()} },
		Send:      rec.Send,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = e.Run(ctx) }()
	time.Sleep(300 * time.Millisecond) // asleep until slow is due

	if err := e.Add("fresh", value.NewMap(0)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-added:
	case <-time.After(2 * time.Second):
		t.Fatal("a beacon added to a sleeping engine was not polled within two seconds")
	}
}

// `beacons.enable` wakes the loop too. A beacon that was disabled from
// the start has never been polled, so it is due the moment it is enabled;
// with every beacon disabled the loop had nothing to wake for.
func TestEnablingABeaconWakesASleepingEngine(t *testing.T) {
	in := instance("off")
	in.Disabled = true
	polled := make(chan struct{}, 10)
	e, _ := testEngine(t, in, func(*exec.Context, *Instance) ([]Event, error) {
		polled <- struct{}{}
		return nil, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = e.Run(ctx) }()
	time.Sleep(300 * time.Millisecond)

	if err := e.SetEnabled("off", true); err != nil {
		t.Fatal(err)
	}
	select {
	case <-polled:
	case <-time.After(2 * time.Second):
		t.Fatal("a beacon enabled on a sleeping engine was not polled within two seconds")
	}
}
