package bridge

import "testing"

// A process handed to a waiter that has just given up goes back to the
// pool. It stayed in the waiter's channel, and the pool lost the process
// and its slot (finding 99 of the 2026-12-10 audit, DIVERGENCE 5.939).
// This is the losing order, built rather than raced for: release hands
// the process over, and only then does the waiter abandon.
func TestAProcessHandedToAWaiterThatGaveUpReturnsToThePool(t *testing.T) {
	p := &Pool{Size: 1, live: 1}
	wait := make(chan *Process, 1)
	p.waiters = append(p.waiters, wait)
	proc := &Process{}

	p.release(proc)
	p.abandon(wait)

	if len(p.idle) != 1 || p.idle[0] != proc {
		t.Fatalf("the process handed to a waiter that gave up was lost: idle %v, live %d", p.idle, p.live)
	}
	if len(p.waiters) != 0 {
		t.Errorf("the waiter is still queued")
	}
}
