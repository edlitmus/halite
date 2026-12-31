package beacon

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/exec"
)

// runningNode stands in for the node around an engine: it counts state
// runs as cmd/halostat-node does, and the engine is stepped by hand so that
// no test waits on a clock.
type runningNode struct {
	*Engine
	in    *Instance
	runs  atomic.Int64
	fired atomic.Int64

	mu    sync.Mutex
	clock time.Time
	value string
	err   error
	reads int
}

// newRunningNode watches one reading, through a module that does or does
// not take a new baseline after a run.
func newRunningNode(t *testing.T, settles bool) *runningNode {
	t.Helper()
	n := &runningNode{clock: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC), value: "original"}
	n.in = instance("watched")
	n.in.OnChangeOnly, n.in.DisableDuringStateRun = true, true
	n.in.RateLimit = 1000
	reg := NewRegistry()
	reg.Add(Module{Name: "watched", Doc: "a beacon for a test", SettlesAfterStateRun: settles, Fn: n.read})
	n.Engine = &Engine{
		Registry:     reg,
		Instances:    []*Instance{n.in},
		Context:      func() *exec.Context { return &exec.Context{Ctx: context.Background()} },
		Send:         func(string, map[string]any) error { return nil },
		StateRunning: func() bool { return n.runs.Load() > 0 },
		Observe: func(event, _ string, count int) {
			if event == "fired" {
				n.fired.Add(int64(count))
			}
		},
		Now: func() time.Time { n.mu.Lock(); defer n.mu.Unlock(); return n.clock },
	}
	n.Engine.queue = newCoalescingQueue(DefaultQueueDepth)
	return n
}

func (n *runningNode) read(*exec.Context, *Instance) ([]Event, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.reads++
	if n.err != nil {
		return nil, n.err
	}
	return []Event{{Suffix: "file", Data: map[string]any{"is": n.value}}}, nil
}

func (n *runningNode) edit(to string) { n.mu.Lock(); n.value = to; n.mu.Unlock() }
func (n *runningNode) failWith(err error) {
	n.mu.Lock()
	n.err = err
	n.mu.Unlock()
}

// poll is one interval passing, and reports how many events it fired.
func (n *runningNode) poll() int64 {
	n.mu.Lock()
	n.clock = n.clock.Add(DefaultInterval)
	n.mu.Unlock()
	return n.firedBy(func() { n.once(n.in) })
}

func (n *runningNode) firedBy(do func()) int64 {
	before := n.fired.Load()
	do()
	return n.fired.Load() - before
}

func (n *runningNode) start() { n.runs.Add(1); n.StateRunStarting() }
func (n *runningNode) end()   { n.runs.Add(-1); n.StateRunEnded() }

func wantFired(t *testing.T, what string, got, want int64) {
	t.Helper()
	if got != want {
		t.Errorf("%s: %d events, want %d", what, got, want)
	}
}

func TestAStateRunsOwnEditIsNotReportedAfterIt(t *testing.T) {
	for name, pollDuring := range map[string]bool{
		"a poll falls inside the run":     true,
		"the run falls between two polls": false,
	} {
		t.Run(name, func(t *testing.T) {
			n := newRunningNode(t, true)
			wantFired(t, "the first poll", n.poll(), 1)

			wantFired(t, "a run starting with nothing changed", n.firedBy(n.start), 0)
			n.edit("by the run")
			if pollDuring {
				wantFired(t, "a poll during the run", n.poll(), 0)
			}
			n.end()

			wantFired(t, "the first poll after the run", n.poll(), 0)
			wantFired(t, "the second poll after the run", n.poll(), 0)
			n.edit("by hand")
			wantFired(t, "an edit after the baseline", n.poll(), 1)
		})
	}
}

// The reading taken as a run starts is what keeps the new baseline from
// hiding an edit made since the last poll.
func TestAnEditMadeBeforeAStateRunIsStillReported(t *testing.T) {
	n := newRunningNode(t, true)
	n.poll()
	n.edit("by hand")
	wantFired(t, "the run starting", n.firedBy(n.start), 1)
	n.edit("by the run")
	n.end()
	wantFired(t, "the first poll after the run", n.poll(), 0)
}

func TestOverlappingAndBackToBackRunsLeaveOneBaseline(t *testing.T) {
	n := newRunningNode(t, true)
	n.poll()

	n.start()
	n.edit("by the first")
	wantFired(t, "a second run starting inside the first", n.firedBy(n.start), 0)
	n.edit("by the second")
	n.end()
	wantFired(t, "a poll while the other run goes on", n.poll(), 0)
	n.edit("by the one still going")
	n.end()

	// Another starts before any poll has taken the baseline.
	wantFired(t, "a run straight after", n.firedBy(n.start), 0)
	n.edit("by the third")
	n.end()
	wantFired(t, "the first poll after them all", n.poll(), 0)
	n.edit("by hand")
	wantFired(t, "an edit after the baseline", n.poll(), 1)
}

// The baseline is due at once. Left to the interval, an edit
// made in the minute after a run would be taken for the run's.
func TestTheEndOfTheLastRunMakesTheBaselineDue(t *testing.T) {
	n := newRunningNode(t, true)
	n.poll()
	n.start()
	n.start()
	n.poll()
	n.end()
	if n.in.due(n.now()) {
		t.Error("the baseline was due while a run was still going")
	}
	n.end()
	if !n.in.due(n.now()) {
		t.Error("the baseline was left to the interval")
	}
}

// The loop sleeps until the next beacon is due, so being made due is not
// enough: the end of the run has to wake it.
func TestTheEndOfTheLastRunWakesASleepingEngine(t *testing.T) {
	n := newRunningNode(t, true)
	n.Engine.queue = nil
	n.Now = nil
	n.in.Interval = time.Hour
	n.Tick = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = n.Run(ctx) }()

	n.waitForReads(t, 1, "the first poll")
	time.Sleep(300 * time.Millisecond) // asleep until the hour is up
	n.start()
	n.waitForReads(t, 2, "the reading before the run")
	n.end()
	n.waitForReads(t, 3, "the baseline after the run")
}

func (n *runningNode) waitForReads(t *testing.T, want int, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		n.mu.Lock()
		reads := n.reads
		n.mu.Unlock()
		if reads >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s was not taken within two seconds: %d readings, want %d", what, reads, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A service a run left stopped, or a disk it filled, is news whoever did
// it, so only a beacon that says so takes a silent baseline.
func TestABeaconThatDoesNotSettleStillReportsWhatARunLeft(t *testing.T) {
	n := newRunningNode(t, false)
	n.poll()
	n.start()
	n.edit("stopped")
	n.end()
	wantFired(t, "the first poll after the run", n.poll(), 1)

	reg := New()
	for _, name := range reg.Names() {
		mod, _ := reg.Lookup(name)
		if want := name == "filechanges"; mod.SettlesAfterStateRun != want {
			t.Errorf("%s: SettlesAfterStateRun is %v, want %v", name, mod.SettlesAfterStateRun, want)
		}
	}
}

// Both settings have to be there. Without disable_during_state_run the
// operator asked to hear of the run's edits.
func TestABaselineNeedsBothSettings(t *testing.T) {
	n := newRunningNode(t, true)
	n.in.DisableDuringStateRun = false
	n.poll()
	n.start()
	n.edit("by the run")
	n.end()
	wantFired(t, "without disable_during_state_run", n.poll(), 1)

	n = newRunningNode(t, true)
	n.in.OnChangeOnly = false
	n.poll()
	n.start()
	n.end()
	wantFired(t, "without onchangeonly", n.poll(), 1)
}

// A read that fails has seen nothing to be a baseline.
func TestAFailedReadingIsNotTakenAsTheBaseline(t *testing.T) {
	n := newRunningNode(t, true)
	n.poll()
	n.start()
	n.edit("by the run")
	n.end()
	n.failWith(errRead)
	wantFired(t, "a poll that fails after the run", n.poll(), 1)
	n.failWith(nil)
	wantFired(t, "the first one that works", n.poll(), 0)
}

// A beacon disabled across a run must not report the run's edit when it
// is turned on again.
func TestABeaconDisabledDuringARunSettlesWhenItIsEnabled(t *testing.T) {
	n := newRunningNode(t, true)
	n.poll()
	if err := n.SetEnabled("watched", false); err != nil {
		t.Fatal(err)
	}
	reads := n.reads
	n.start()
	if n.reads != reads {
		t.Error("a disabled beacon was read because a run started")
	}
	n.edit("by the run")
	n.end()
	if err := n.SetEnabled("watched", true); err != nil {
		t.Fatal(err)
	}
	wantFired(t, "the first poll once enabled", n.poll(), 0)
}

// A poll in flight when a run starts is waited for: finishing later, it
// could read the run's edit and report it.
func TestARunWaitsForThePollInFlight(t *testing.T) {
	n := newRunningNode(t, true)
	n.poll()

	reading, finish := make(chan struct{}), make(chan struct{})
	block := atomic.Bool{}
	block.Store(true)
	n.replaceFn(func(c *exec.Context, in *Instance) ([]Event, error) {
		if block.CompareAndSwap(true, false) {
			close(reading)
			<-finish
		}
		return n.read(c, in)
	})
	polled, started := make(chan struct{}), make(chan struct{})
	go func() { defer close(polled); n.once(n.in) }()
	<-reading
	go func() { defer close(started); n.start() }()
	for n.runs.Load() == 0 {
		// The count goes up before the engine is told, so this is short.
		time.Sleep(time.Millisecond)
	}
	select {
	case <-started:
		t.Fatal("the run went on with a poll in flight")
	default:
	}
	close(finish)
	<-polled
	<-started
	n.edit("by the run")
	n.end()
	wantFired(t, "the first poll after the run", n.poll(), 0)
}

// A file on a mount that has gone away can hold a read for ever, and it
// must not hold the node's state runs with it.
func TestAReadThatHangsDoesNotHoldTheRunAndIsThrownAway(t *testing.T) {
	n := newRunningNode(t, true)
	n.poll()
	n.beforeRun = 20 * time.Millisecond

	finish := make(chan struct{})
	var hang atomic.Bool
	hang.Store(true)
	n.replaceFn(func(c *exec.Context, in *Instance) ([]Event, error) {
		if hang.CompareAndSwap(true, false) {
			<-finish
		}
		return n.read(c, in)
	})
	n.start()
	n.edit("by the run")
	// The next run finds the read still going, and goes on too.
	n.start()
	n.end()
	n.end()
	wantFired(t, "the read that hung, finishing after the run", n.firedBy(func() {
		close(finish)
		n.once(n.in)
	}), 0)
	n.edit("by hand")
	wantFired(t, "an edit after the baseline", n.poll(), 1)
}

// The node tells its engine of a run whether or not the engine's loop
// has started.
func TestARunBeforeTheEngineHasStartedIsHarmless(t *testing.T) {
	n := newRunningNode(t, true)
	n.Engine.queue = nil
	n.start()
	n.end()
	if n.reads != 0 {
		t.Errorf("read %d times with nowhere to send", n.reads)
	}
}

// With the real loop, runs and edits all going at once, for the race
// detector and for a deadlock.
func TestStateRunsWhileTheEngineRuns(t *testing.T) {
	n := newRunningNode(t, true)
	n.Engine.queue = nil
	n.Now = nil
	n.in.Interval = time.Millisecond
	n.Tick = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = n.Run(ctx) }()

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				n.start()
				n.edit("by a run")
				n.List()
				n.end()
			}
		}()
	}
	wg.Wait()
	n.Depth()
	cancel()
	<-stopped
}

func (n *runningNode) replaceFn(fn Func) {
	reg := NewRegistry()
	reg.Add(Module{Name: "watched", Doc: "a beacon for a test", SettlesAfterStateRun: true, Fn: fn})
	n.Registry = reg
}
