package beacon

import (
	"context"
	"sync"
	"time"
)

// What `disable_during_state_run` needs beyond skipping polls. SPEC 16.3.
//
// A beacon that compares readings and is only skipped during a run
// reports the run's edit at the first poll after it, because that reading
// is compared with one from before. So a run is bracketed instead: read
// just before it, which reports what anybody else changed since the last
// poll, and read again after it without a word, which is what the next
// poll is compared with. A run between two polls is bracketed too, which
// is why the node says when one starts rather than being asked at a poll.
//
// An edit somebody else makes during the run is taken for the run's. A
// reading cannot tell them apart.

// readBeforeRun bounds how long a state run waits for that first reading.
// A file on a mount that has gone away can hold a read for ever.
const readBeforeRun = 10 * time.Second

// runMark is an instance's place in that bracket.
type runMark struct {
	// turn is held for the whole of a poll, so that a run can wait for
	// one in flight. A channel, because that wait has to give up.
	turnOnce sync.Once
	turn     chan struct{}

	mu sync.Mutex
	// unsettled is from a run starting until the reading after the last
	// run is taken.
	unsettled bool
	// abandoned counts the readings a run did not wait for. One that
	// finishes to find it has moved may have seen the run's edits.
	abandoned int
}

func (m *runMark) turns() chan struct{} {
	m.turnOnce.Do(func() { m.turn = make(chan struct{}, 1) })
	return m.turn
}

func (m *runMark) look() (abandoned int, unsettled bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.abandoned, m.unsettled
}

// move sets the mark for a reading begun at abandoned, unless a run has
// since gone on without it, and reports whether it did.
func (m *runMark) move(abandoned int, unsettled bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.abandoned != abandoned {
		return false
	}
	m.unsettled = unsettled
	return true
}

func (m *runMark) abandon() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.abandoned++
	m.unsettled = true
}

// StateRunStarting tells the engine that a state run is about to change
// this node. StateRunning must already say so, or a poll could begin
// between the two. It returns once the beacons that settle have been
// read, and gives up after readBeforeRun.
func (e *Engine) StateRunStarting() {
	limit := e.beforeRun
	if limit <= 0 {
		limit = readBeforeRun
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	for _, in := range e.settling() {
		if !e.readBefore(ctx, in) {
			in.run.abandon()
			e.logf("warn", "a state run did not wait for a beacon that is still reading; "+
				"what changed since its last reading will not be reported", "beacon", in.Name)
		}
	}
}

// StateRunEnded tells the engine that a state run has finished. The
// reading after the last one is taken at once, by waking the loop: until
// it is, anybody's edit is taken for the run's.
func (e *Engine) StateRunEnded() {
	if e.stateRunning() {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, in := range e.Instances {
		if _, unsettled := in.run.look(); unsettled {
			in.markPolled(time.Time{})
			e.nudge()
		}
	}
}

// settling is the instances to read before a run. One that is disabled is
// not read, but what a run changes meanwhile is still the run's when it is
// enabled again.
func (e *Engine) settling() []*Instance {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.queue == nil {
		// Nothing has been read yet, so there is nothing to compare.
		return nil
	}
	var out []*Instance
	for _, in := range e.Instances {
		mod, _ := e.Registry.Lookup(in.Name)
		if !mod.SettlesAfterStateRun || !in.OnChangeOnly || !in.DisableDuringStateRun {
			continue
		}
		if in.Disabled || e.paused {
			if len(in.last) > 0 {
				in.run.abandon()
			}
			continue
		}
		out = append(out, in)
	}
	return out
}

// readBefore takes the reading before a run, and reports whether it was
// done in time. With another run going, or just ended, poll takes it as a
// silent one, since what there is to read is partly that run's work.
func (e *Engine) readBefore(ctx context.Context, in *Instance) bool {
	select {
	case in.run.turns() <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	abandoned, _ := in.run.look()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { <-in.run.turns() }()
		e.poll(in)
		in.run.move(abandoned, true)
	}()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	}
}
