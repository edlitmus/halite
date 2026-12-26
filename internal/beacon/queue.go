package beacon

import (
	"context"
	"sync"
	"time"
)

// queued is one event waiting to be sent.
type queued struct {
	tag  string
	data map[string]any
	// key is what two events have to share to be the same event: the
	// beacon and the digest of what it said.
	key string
	at  time.Time
	// window is how long this event waits for a twin before it goes.
	window time.Duration
	// count is how many events this one stands for.
	count int
	// ordered marks an event that must not be folded into an earlier
	// one, because others between them would then be told out of order.
	ordered bool
}

// ready reports whether the coalescing window has closed.
func (q queued) ready(now time.Time) bool { return now.Sub(q.at) >= q.window }

// coalescingQueue is the bounded queue of SPEC 16.3, with the
// coalescing of identical events built into the push.
//
// Bounded and dropping the oldest, rather than a channel that blocks:
// blocking would push the backpressure into the beacon's poll loop and
// then into the node, and a watcher that stops watching because it is
// busy is the failure mode this exists to avoid. Loss is reported.
type coalescingQueue struct {
	mu    sync.Mutex
	cond  *sync.Cond
	items []queued
	limit int
}

func newCoalescingQueue(limit int) *coalescingQueue {
	if limit < 1 {
		limit = DefaultQueueDepth
	}
	q := &coalescingQueue{limit: limit}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// push adds an event, collapsing it into an identical one that is still
// inside its window, and reports how many were dropped to make room.
func (q *coalescingQueue) push(item queued) int {
	q.mu.Lock()
	defer q.mu.Unlock()

	item.count = max(item.count, 1)
	for i := range q.items {
		if item.ordered || q.items[i].key != item.key {
			continue
		}
		if item.at.Sub(q.items[i].at) > q.items[i].window {
			continue
		}
		// Same tag, same significant payload, inside the window: one
		// event carrying a count.
		q.items[i].count += item.count
		q.cond.Broadcast()
		return 0
	}

	dropped := 0
	for len(q.items) >= q.limit {
		q.items = q.items[1:]
		dropped++
	}
	q.items = append(q.items, item)
	q.cond.Broadcast()
	return dropped
}

// pop blocks until an event's window has closed, or the context ends.
//
// The head becomes ready with the clock rather than with an event, so
// nothing else signals the condition when its window closes: pop sets a
// timer for that moment. A waker that broadcast every 50 ms did this
// before, and woke an idle node twenty times a second for nothing; it
// was most of what a node with one beacon spent (issue 1280).
func (q *coalescingQueue) pop(ctx context.Context, now func() time.Time) (queued, bool) {
	stop := context.AfterFunc(ctx, q.broadcast)
	defer stop()

	q.mu.Lock()
	defer q.mu.Unlock()
	for {
		if ctx.Err() != nil {
			return queued{}, false
		}
		if len(q.items) == 0 {
			q.cond.Wait()
			continue
		}
		head := q.items[0]
		t := now()
		if head.ready(t) {
			q.items = q.items[1:]
			return head, true
		}
		timer := time.AfterFunc(head.window-t.Sub(head.at), q.broadcast)
		q.cond.Wait()
		timer.Stop()
	}
}

func (q *coalescingQueue) broadcast() {
	q.mu.Lock()
	q.cond.Broadcast()
	q.mu.Unlock()
}

// Len reports the depth, for a metric and for a test.
func (q *coalescingQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}
