package hub

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/ratelimit"
	"github.com/halostat/halostat/internal/value"
)

// Reactor is the output side of the automation loop: it reads the bus
// and runs what the configuration says an event means.
//
// Salt's reactor is single-threaded and serialized, so a burst of
// events becomes a backlog and the backlog becomes an outage. It is the
// most common scaling failure in a Salt estate, and SPEC 18.2 is
// explicit about not repeating it: a worker pool, ordering only where
// ordering is needed, a bounded queue that drops the oldest and says
// so, and per-glob debounce, deduplication, and rate limiting.
type Reactor struct {
	Server  *Server
	Entries []ReactorEntry

	// Workers is the pool size, default 2 x NumCPU.
	Workers int
	// QueueDepth is the total bounded queue, default 10,000.
	QueueDepth int
	// MaxDepth breaks a causality chain longer than this, default 5.
	MaxDepth int
	// Timeout bounds rendering and dispatch for one reaction.
	Timeout time.Duration
	// OffsetFile is where the reactor remembers where it had read to,
	// so a restart is lossless rather than a gap nobody notices.
	OffsetFile string
	// Now is the clock, for the tests.
	Now func() time.Time

	workers []*reactorWorker
	// running counts the workers, so that Run returns only once none of
	// them is part way through a reaction. See Run.
	running sync.WaitGroup
	// limits are the per-entry controls, keyed by the entry's position in
	// Entries and not by its tag glob: two entries can share a glob, and
	// sharing a bucket, a dedupe window and a debounce timer made the second
	// one's events duplicates of the first's. DIVERGENCE 5.497.
	limits map[int]*reactorLimit
	mu     sync.Mutex
	// chains counts how many reactions a causality chain has caused.
	chains map[string]*chainCount
	// lastPrune is when chains was last swept for forgotten entries, and
	// chainScans how many sweeps there have been, for a test.
	lastPrune  time.Time
	chainScans int
	// acks holds the position of the oldest event still being worked on,
	// which is what the offset file records: see ackTracker.
	acks ackTracker
	// written is the last position put in the offset file, so an
	// unchanged one is not written again.
	written string

	// Handled is called after each event is processed, for a test that
	// needs to know the work is done. Nil in production.
	Handled func(tag string, results []ReactionResult)
}

func (r *Reactor) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Reactor) workerCount() int {
	if r.Workers > 0 {
		return r.Workers
	}
	return 2 * runtime.NumCPU()
}

// DefaultReactorQueueDepth is the bound the reactor's worker queues
// share when nothing overrides it.
//
// Exported so that `halostat-hub doctor` can report the bound without
// repeating the number: a diagnostic that says 10,000 while the reactor
// uses something else is worse than one that says nothing.
const DefaultReactorQueueDepth = 10000

func (r *Reactor) queueDepth() int {
	if r.QueueDepth > 0 {
		return r.QueueDepth
	}
	return DefaultReactorQueueDepth
}

func (r *Reactor) maxDepth() int {
	if r.MaxDepth > 0 {
		return r.MaxDepth
	}
	return 5
}

func (r *Reactor) timeout() time.Duration {
	if r.Timeout > 0 {
		return r.Timeout
	}
	return reactionTimeout
}

// chainCount is how many reactions one causality chain has caused, and
// when it was last seen.
type chainCount struct {
	n    int
	seen time.Time
}

// reactorLimit holds the per-glob controls: the token bucket, the
// deduplication window, and the debounce timer.
type reactorLimit struct {
	mu     sync.Mutex
	bucket ratelimit.Bucket
	// seen is the deduplication window, keyed by the dedupe key.
	seen map[string]time.Time
	// pending is the debounce state, keyed by the dedupe key.
	pending map[string]*eventbus.Event
	timers  map[string]*time.Timer
}

// Run reads the bus and reacts until the context ends.
func (r *Reactor) Run(ctx context.Context) error {
	if r.Server == nil || r.Server.Events == nil {
		return fmt.Errorf("the reactor needs a hub with an event bus")
	}
	if len(r.Entries) == 0 {
		return nil
	}
	r.start(ctx)
	// Run returning is how `halostat-hub serve` knows the reactor has
	// stopped, and a worker can be part way through a reaction when the
	// context ends: a runner reaction's return and `ret` event are
	// written when the runner finishes, not when it is asked to stop.
	// Returning without waiting left those writes to a hub that had
	// already said it was done. A worker the stop cut short still does
	// not release its event, so the offset stays behind it either way.
	// DIVERGENCE 5.567.
	defer r.running.Wait()
	// Declared here rather than with the hub's other families, because
	// the reactor is what holds the queues and a gauge read off
	// something that does not exist yet would read zero for ever.
	r.Server.Metrics.GaugeFunc("halostat_reactor_queue_depth",
		"Events waiting in the reactor's worker queues.", r.queuedEvents)

	tags := ReactorTags(r.Entries)
	bus := r.Server.Events
	// A concrete position, not "earliest" or "latest": the position before
	// the first event read is what the offset file may have to record, and
	// a symbolic one would resume somewhere else after a restart.
	from := r.concrete(r.readOffset())
	for {
		wake := bus.Wait()
		events, next, err := bus.Read(from, tags, 500)
		if err != nil {
			// A reactor that has fallen off the back of the bus and one
			// whose offset file is corrupt are different, and they
			// resume from different places.
			//
			// Lagged: the offset says exactly where the reactor was, and
			// the oldest event still on the bus is the nearest surviving
			// point to it. Resuming there loses the least, and nothing
			// before it can be re-run because everything the reactor
			// processed is older than the offset it is holding.
			//
			// Malformed: the offset says nothing at all about where the
			// reactor was, so there is nowhere to resume but the end.
			// Replaying the whole bus on the strength of an unreadable
			// file would fire every reaction the retention window still
			// holds.
			var lag *eventbus.LagError
			if errors.As(err, &lag) {
				r.Server.m().eventsDropped.With("subscriber_lag").Inc()
				r.Server.warn("the reactor fell behind the event bus and events were lost",
					"offset", lag.From, "segments_pruned", lag.Segments,
					"resuming_from", lag.Oldest)
				// Recorded on the bus as well as in the log, because a
				// reaction that did not happen leaves no other trace and
				// this is the only moment anything knows it did not.
				r.Server.emit("halostat/reactor/lag", "", map[string]any{
					"offset": lag.From, "segments_pruned": int64(lag.Segments),
					"resuming_from": lag.Oldest,
				})
				// Everything held was behind the resumed position, which
				// the reactor can no longer read from.
				r.acks.reset()
				from = r.concrete(lag.Oldest)
				r.written = from
				r.writeOffset(from)
				continue
			}
			// A bad offset must not wedge the reactor for ever: start
			// from what is there now and say so, because the
			// alternative is a reactor that has silently stopped.
			if errors.Is(err, eventbus.ErrBadOffset) {
				r.Server.warn("the reactor's offset is not one this bus issued; starting from the end",
					"offset", from, "error", err.Error())
				r.acks.reset()
				from = r.concrete(eventbus.Latest)
				continue
			}
			// Anything else is the disk or the bus failing, which says
			// nothing about where the reactor was. This used to be the
			// bad-offset answer as well, so a segment that could not be
			// read for a moment skipped every event between the offset and
			// now (reactions that never fired, on events that will not come
			// again), and a persistent failure was retried with no pause
			// and no look at the context. Keep the position and try again
			// after a pause. DIVERGENCE 5.519.
			r.Server.warn("the reactor could not read the event bus; will retry from the same offset",
				"offset", from, "error", err.Error())
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(5 * time.Second):
			}
			continue
		}
		// Each event is tracked from before it is offered, with the
		// position that precedes it: the offset file records the position
		// before the oldest event still being worked on, so an event that
		// was debouncing, queued or mid-reaction when the hub stopped is
		// read again after the restart. SPEC 17.2 calls a reactor restart
		// lossless, and the position used to be written as soon as the
		// batch was *offered*. DIVERGENCE 5.495.
		before := from
		for i := range events {
			r.acks.track(&events[i], before)
			r.Offer(&events[i])
			r.acks.release(&events[i])
			before = events[i].Offset
		}
		from = next
		r.commit(from)
		if len(events) > 0 {
			// More may be waiting; read again before sleeping.
			continue
		}
		select {
		case <-wake:
		case <-ctx.Done():
			r.commit(from)
			return nil
		case <-time.After(time.Second):
			// Reactions finish on their own schedule, so the position
			// moves when they do and not only when a batch arrives.
			r.commit(from)
		}
	}
}

// start builds the worker pool.
func (r *Reactor) start(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.workers != nil {
		return
	}
	r.limits = map[int]*reactorLimit{}
	r.chains = map[string]*chainCount{}
	n := r.workerCount()
	per := r.queueDepth() / n
	if per < 1 {
		per = 1
	}
	for i := 0; i < n; i++ {
		w := &reactorWorker{reactor: r, queue: newBoundedQueue(per)}
		r.workers = append(r.workers, w)
		r.running.Go(func() { w.run(ctx) })
	}
}

// Offer applies the SPEC 18.2 controls and hands the event to a worker.
func (r *Reactor) Offer(e *eventbus.Event) {
	// Every event the reactor acts on belongs to a chain, so that what
	// a reaction causes can be traced back and so that a loop is
	// countable. One that arrives without a chain starts its own,
	// named by where it sits on the log -- unique, and something an
	// operator can look up afterwards.
	if e.Correlation == "" {
		e.Correlation = e.Offset
	}
	if e.Correlation == "" {
		e.Correlation = string(r.Server.clock().Next())
	}
	// Over the entries themselves rather than Matching's copies, so each keeps
	// its position: the controls belong to the entry, not to its glob.
	for i, entry := range r.Entries {
		if eventbus.MatchTag(entry.Tag, e.Tag) {
			r.offerTo(i, entry, e)
		}
	}
}

func (r *Reactor) offerTo(index int, entry ReactorEntry, e *eventbus.Event) {
	limit := r.limitFor(index)
	key := dedupeKey(entry, e)

	// One hold per entry the event is offered to, released when that entry
	// is done with it: at once if it throttles, deduplicates or breaks the
	// chain, when the reaction finishes if it is queued, and when a later
	// event replaces it if it is debouncing. See ackTracker.
	r.acks.hold(e)
	if entry.RateLimit > 0 && !limit.allow(entry, r.now()) {
		r.Server.emitCorrelated("halostat/reactor/throttled", e.Node, correlationOf(e), map[string]any{
			"tag": e.Tag, "reactor": entry.Tag, "rate_limit": entry.RateLimit,
		})
		r.acks.release(e)
		return
	}
	if entry.DedupeWindow > 0 && limit.duplicate(key, entry.DedupeWindow, r.now()) {
		r.acks.release(e)
		return
	}
	if entry.Debounce > 0 {
		if superseded := limit.debounce(key, e, entry.Debounce, func(latest *eventbus.Event) {
			r.enqueue(entry, latest)
		}); superseded != nil {
			// Its reaction is the latest event's: coalesced, and done.
			r.acks.release(superseded)
		}
		return
	}
	r.enqueue(entry, e)
}

// enqueue picks the worker and puts the event on its queue.
//
// Events in the same causality chain, or from the same node when the
// chain is unnamed, hash to a fixed worker so they are processed in
// order. Unrelated events proceed in parallel, which is the whole point
// of the pool.
func (r *Reactor) enqueue(entry ReactorEntry, e *eventbus.Event) {
	if r.overLength(e) {
		r.Server.warn("breaking a reactor causality chain",
			"tag", e.Tag, "correlation", correlationOf(e), "max_depth", r.maxDepth())
		r.Server.emitCorrelated("halostat/reactor/loop", e.Node, correlationOf(e), map[string]any{
			"tag": e.Tag, "reactor": entry.Tag, "max_causality_depth": int64(r.maxDepth()),
		})
		r.acks.release(e)
		return
	}
	key := e.Correlation
	if key == "" {
		key = e.Node
	}
	w := r.workers[hashIndex(key, len(r.workers))]
	if lost := w.queue.pushReporting(reactorJob{entry: entry, event: e}); len(lost) > 0 {
		dropped := len(lost)
		r.Server.m().reactorDropped.Add(float64(dropped))
		r.Server.warn("the reactor queue overflowed", "dropped", dropped, "tag", e.Tag)
		r.Server.emit("halostat/reactor/overflow", "", map[string]any{
			"dropped": int64(dropped), "tag": e.Tag, "reactor": entry.Tag,
		})
		// Dropped on purpose and reported, which is not the same as lost
		// without a trace: they no longer hold the position back.
		for _, j := range lost {
			r.acks.release(j.event)
		}
	}
}

// chainForgetAfter is how long a chain may go unseen before it is
// forgotten, and chainPruneEvery how often the map is swept for those. A
// chain is therefore held for between chainForgetAfter and
// chainForgetAfter+chainPruneEvery.
const (
	chainForgetAfter = 10 * time.Minute
	chainPruneEvery  = 10 * time.Second
)

// overLength reports whether a chain has caused more reactions than it
// is allowed to. SPEC 16.3: a file that changes in a loop fires a
// beacon that fires a reactor that changes the file.
func (r *Reactor) overLength(e *eventbus.Event) bool {
	chain := e.Correlation
	if chain == "" {
		// An event with no chain starts one, and cannot be part of a
		// loop yet.
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	// Chains are forgotten after a while, or a busy estate would
	// accumulate one entry per job for ever.
	//
	// Swept every chainPruneEvery, not on every event. It was a scan of
	// every chain held, under the lock every event takes, and an event with
	// no chain of its own starts one, so the map held about ten minutes of
	// events and each new one walked all of them: 74 us per event at 10,000
	// chains, 335 us at 40,000 and 813 us at 80,000, measured, where SPEC 30's
	// 5,000 events a second leaves 200. The reactor fell behind its
	// own stated throughput within seconds and kept falling. DIVERGENCE
	// 5.494.
	if r.lastPrune.IsZero() || now.Sub(r.lastPrune) >= chainPruneEvery {
		r.lastPrune = now
		r.chainScans++
		for k, c := range r.chains {
			if now.Sub(c.seen) > chainForgetAfter {
				delete(r.chains, k)
			}
		}
	}
	c, ok := r.chains[chain]
	if !ok {
		c = &chainCount{}
		r.chains[chain] = c
	}
	c.n++
	c.seen = now
	return c.n > r.maxDepth()
}

func (r *Reactor) limitFor(index int) *reactorLimit {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.limits[index]
	if !ok {
		l = &reactorLimit{
			seen:    map[string]time.Time{},
			pending: map[string]*eventbus.Event{},
			timers:  map[string]*time.Timer{},
		}
		r.limits[index] = l
	}
	return l
}

// allow is the token bucket.
func (l *reactorLimit) allow(entry ReactorEntry, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.bucket.Take(now, entry.RateLimit, entry.RateBurst)
}

// duplicate reports whether this key was seen inside the window.
func (l *reactorLimit) duplicate(key string, window time.Duration, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, at := range l.seen {
		if now.Sub(at) > window {
			delete(l.seen, k)
		}
	}
	if at, ok := l.seen[key]; ok && now.Sub(at) <= window {
		return true
	}
	l.seen[key] = now
	return false
}

// debounce holds the latest event for a key and runs once the burst has
// stopped.
//
// It returns the event the new one replaced, if one was waiting, because that
// event will never be reacted to on its own.
func (l *reactorLimit) debounce(key string, e *eventbus.Event, window time.Duration, run func(*eventbus.Event)) *eventbus.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	superseded := l.pending[key]
	l.pending[key] = e
	if t, ok := l.timers[key]; ok {
		t.Reset(window)
		return superseded
	}
	l.timers[key] = time.AfterFunc(window, func() {
		l.mu.Lock()
		latest := l.pending[key]
		delete(l.pending, key)
		delete(l.timers, key)
		l.mu.Unlock()
		if latest != nil {
			run(latest)
		}
	})
	return superseded
}

// dedupeKey is what "the same event twice" means for an entry.
func dedupeKey(entry ReactorEntry, e *eventbus.Event) string {
	if entry.DedupeKey == "" {
		return e.Tag
	}
	if v, ok := value.Traverse(payloadMap(e), entry.DedupeKey, ":"); ok {
		return e.Tag + "\x00" + value.KeyString(v)
	}
	return e.Tag
}

func payloadMap(e *eventbus.Event) *value.Map {
	out := value.NewMap(len(e.Data))
	for _, k := range sortedKeys(e.Data) {
		out.Set(k, e.Data[k])
	}
	return out
}

func hashIndex(key string, n int) int {
	if n <= 1 {
		return 0
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return int(h.Sum32() % uint32(n))
}

// reactorJob is one event matched to one entry.
type reactorJob struct {
	entry ReactorEntry
	event *eventbus.Event
}

// reactorWorker runs the reactions for the events hashed to it.
type reactorWorker struct {
	reactor *Reactor
	queue   *boundedQueue
}

func (w *reactorWorker) run(ctx context.Context) {
	for {
		job, ok := w.queue.pop(ctx)
		if !ok {
			return
		}
		w.reactor.react(ctx, job)
		// A reaction cut short because the reactor is stopping did not
		// happen, and keeps the position behind its event so the next
		// start reads it again. One that ran, or timed out, is done.
		if ctx.Err() == nil {
			w.reactor.acks.release(job.event)
		}
	}
}

// react renders and dispatches one event's reactions.
func (r *Reactor) react(ctx context.Context, j reactorJob) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout())
	defer cancel()

	started := r.now()
	defer func() {
		observeSeconds(r.Server.m().reactorDuration.With(tagPrefix(j.event.Tag)), r.now().Sub(started))
	}()

	var all []ReactionResult
	for _, file := range j.entry.SLS {
		doc, err := r.Server.renderReaction(file, j.event)
		if err != nil {
			r.reportError(j, file, err)
			continue
		}
		reactions, err := parseReactions(doc, file)
		if err != nil {
			r.reportError(j, file, err)
			continue
		}
		results := r.Server.runReactions(ctx, j.entry, j.event, reactions)
		for _, res := range results {
			if res.Succeeded() {
				r.Server.info("reaction dispatched",
					"tag", j.event.Tag, "reaction", res.Reaction.ID,
					"kind", res.Reaction.Kind, "fun", res.Reaction.Fun, "jid", res.JID)
				continue
			}
			r.Server.m().reactorFailures.With("dispatch").Inc()
			r.Server.warn("a reaction did not dispatch",
				"tag", j.event.Tag, "reaction", res.Reaction.ID, "error", res.Error)
			r.Server.emitCorrelated("halostat/reactor/error", j.event.Node, correlationOf(j.event),
				map[string]any{
					"tag": j.event.Tag, "file": file,
					"reaction": res.Reaction.ID, "error": res.Error,
				})
		}
		all = append(all, results...)
	}
	if r.Handled != nil {
		r.Handled(j.event.Tag, all)
	}
}

// reportError says that a reaction failed to render or parse.
//
// Never silently, which is what Salt does: an event that should have
// caused something and did not is invisible there, and the event does
// not come again.
func (r *Reactor) reportError(j reactorJob, file string, err error) {
	r.Server.m().reactorFailures.With("prepare").Inc()
	r.Server.warn("a reaction could not be prepared",
		"tag", j.event.Tag, "file", file, "error", err.Error())
	r.Server.emitCorrelated("halostat/reactor/error", j.event.Node, correlationOf(j.event),
		map[string]any{"tag": j.event.Tag, "file": file, "error": err.Error()})
	if r.Handled != nil {
		r.Handled(j.event.Tag, []ReactionResult{{Error: err.Error()}})
	}
}

// readOffset is where the reactor had got to.
//
// "No file" and "the file could not be read" are different answers and
// used to be the same one. The first is a first start, and beginning at
// the end is right: reacting to a month of history on first boot would
// be worse than missing what happened while there was no reactor. The
// second is a reactor that *has* a recorded position and cannot see it,
// and silently starting at the end there skips everything that happened
// while it was down — which looks exactly like an estate with nothing
// to react to.
//
// The retry is for the writer, which is this same reactor: writeOffset
// replaces the file atomically, and on Windows a replace makes the
// target briefly unopenable, so a read that lands in that window fails
// for a reason that will be gone in microseconds. Reported as a flake
// by CI, where a slower machine widens the window; the defect underneath
// it is the conflation above, which no platform was safe from.
func (r *Reactor) readOffset() string {
	if r.OffsetFile == "" {
		return eventbus.Latest
	}
	var raw []byte
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		raw, err = os.ReadFile(filepath.Clean(r.OffsetFile))
		if err == nil || os.IsNotExist(err) {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	switch {
	case err != nil && os.IsNotExist(err):
		return eventbus.Latest
	case err != nil:
		r.Server.warn("the reactor's recorded position could not be read; starting from the end, "+
			"so anything the bus holds from before now is not reacted to",
			"file", r.OffsetFile, "error", err.Error())
		return eventbus.Latest
	}
	offset := strings.TrimSpace(string(raw))
	if offset == "" {
		return eventbus.Latest
	}
	return offset
}

// commit records the position the reactor may resume from: the one before
// the oldest event still being worked on, or `read` when nothing is.
func (r *Reactor) commit(read string) {
	at := r.acks.committed(read)
	if at == r.written {
		return
	}
	r.written = at
	r.writeOffset(at)
}

// concrete turns "earliest" and "latest" into the position they mean now, and
// leaves a position alone. A position that cannot be resolved is returned
// as it is, for Read to refuse in its own words.
func (r *Reactor) concrete(from string) string {
	switch from {
	case "", eventbus.Latest, eventbus.Earliest:
		seg, at, err := r.Server.Events.Resolve(from)
		if err != nil {
			return from
		}
		return fmt.Sprintf("%08d:%d", seg, at)
	}
	return from
}

func (r *Reactor) writeOffset(offset string) {
	if r.OffsetFile == "" {
		return
	}
	if err := writeAtomic(r.OffsetFile, []byte(offset+"\n"), 0o600); err != nil {
		r.Server.warn("could not record the reactor's position",
			"file", r.OffsetFile, "error", err.Error())
	}
}

// boundedQueue is a ring that drops the oldest when it is full.
//
// A channel would block the reader instead, which turns a burst into
// backpressure on the bus reader and then into a backlog -- the failure
// SPEC 18.2 names. Dropping the oldest and reporting the count is the
// stated behaviour: loss is reported, never silent.
type boundedQueue struct {
	mu    sync.Mutex
	cond  *sync.Cond
	items []reactorJob
	limit int
}

func newBoundedQueue(limit int) *boundedQueue {
	q := &boundedQueue{limit: limit}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// push adds an item and reports how many were dropped to make room.
func (q *boundedQueue) push(j reactorJob) int { return len(q.pushReporting(j)) }

// pushReporting is push, returning the items it dropped rather than how many.
func (q *boundedQueue) pushReporting(j reactorJob) []reactorJob {
	q.mu.Lock()
	defer q.mu.Unlock()
	var dropped []reactorJob
	for len(q.items) >= q.limit {
		dropped = append(dropped, q.items[0])
		q.items = q.items[1:]
	}
	q.items = append(q.items, j)
	q.cond.Signal()
	return dropped
}

// pop blocks until an item is available or the context ends.
func (q *boundedQueue) pop(ctx context.Context) (reactorJob, bool) {
	stop := context.AfterFunc(ctx, func() {
		q.mu.Lock()
		q.cond.Broadcast()
		q.mu.Unlock()
	})
	defer stop()

	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 {
		if ctx.Err() != nil {
			return reactorJob{}, false
		}
		q.cond.Wait()
	}
	j := q.items[0]
	q.items = q.items[1:]
	return j, true
}

// Len reports the queue depth, for a metric and for a test.
// queuedEvents is every worker's queue, summed — what is waiting, as
// against queueDepth, which is what the queues hold at most. SPEC 26.2
// asks for it because a bounded queue whose occupancy nobody can see is
// a drop nobody predicted.
func (r *Reactor) queuedEvents() float64 {
	r.mu.Lock()
	workers := append([]*reactorWorker(nil), r.workers...)
	r.mu.Unlock()
	total := 0
	for _, w := range workers {
		total += w.queue.Len()
	}
	return float64(total)
}

func (q *boundedQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// ReactorSummary describes the configured entries, for `reactor.list`.
func ReactorSummary(entries []ReactorEntry) *value.Map {
	out := value.NewMap(len(entries))
	for _, e := range entries {
		item := value.NewMap(6)
		item.Set("sls", stringList(e.SLS))
		item.Set("principal", e.Principal)
		if e.Debounce > 0 {
			item.Set("debounce", e.Debounce.String())
		}
		if e.DedupeWindow > 0 {
			item.Set("dedupe_window", e.DedupeWindow.String())
			if e.DedupeKey != "" {
				item.Set("dedupe_key", e.DedupeKey)
			}
		}
		if e.RateLimit > 0 {
			item.Set("rate_limit", e.RateLimit)
		}
		out.Set(e.Tag, item)
	}
	return out
}

// ackTracker knows which events the reactor is still working on, so that the
// offset file can say where the oldest of them began.
//
// The file used to be written when a batch had been offered to the workers,
// which is before anything had been done with it: an event waiting out a
// debounce window, sitting in a worker's queue or halfway through its reaction
// when the hub stopped was behind the recorded position, and the next start
// never saw it. Nothing recorded the loss, which is the failure SPEC 18.2 says
// the reactor must not have. Now each event is tracked with the position that
// precedes it, holds the position back while any entry is still working on
// it, and lets go when the last does. A restart then reads again from before
// the oldest unfinished event, which makes it **at least once**: the events
// that finished after that one are repeated. DIVERGENCE 5.495.
type ackTracker struct {
	mu   sync.Mutex
	open []*ackedEvent
	by   map[*eventbus.Event]*ackedEvent
}

type ackedEvent struct {
	before string
	holds  int
}

// track starts following an event, with one hold for the offer itself.
func (t *ackTracker) track(e *eventbus.Event, before string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.by == nil {
		t.by = map[*eventbus.Event]*ackedEvent{}
	}
	a := &ackedEvent{before: before, holds: 1}
	t.open = append(t.open, a)
	t.by[e] = a
}

// hold adds a hold to a tracked event. An event nobody tracked -- one offered
// straight to the reactor, as the tests do -- is not followed.
func (t *ackTracker) hold(e *eventbus.Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if a := t.by[e]; a != nil {
		a.holds++
	}
}

// release lets go of one hold.
func (t *ackTracker) release(e *eventbus.Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.by[e]
	if a == nil {
		return
	}
	a.holds--
	if a.holds <= 0 {
		delete(t.by, e)
	}
}

// committed is the position to record: before the oldest event still held,
// or `read`, how far the reactor has read, when none is.
func (t *ackTracker) committed(read string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	for len(t.open) > 0 && t.open[0].holds <= 0 {
		t.open[0] = nil
		t.open = t.open[1:]
	}
	if len(t.open) == 0 {
		return read
	}
	return t.open[0].before
}

// reset forgets everything held, when the position it would record can no
// longer be read from.
func (t *ackTracker) reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.open, t.by = nil, nil
}
