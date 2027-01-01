package beacon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/exec"
)

// Engine polls the configured beacons and forwards what they say.
//
// Beacon events are the classic source of a self-inflicted denial of
// service: a file that changes in a loop fires a beacon that fires a
// reactor that changes the file. SPEC 16.3 addresses it at the source,
// and this is where: a token bucket per instance, coalescing of
// identical events, a bounded queue that drops the oldest and reports
// the count, and suppression while a state run is in progress.
type Engine struct {
	Registry *Registry
	// Instances is what the configuration asked for.
	Instances []*Instance
	// Context builds the execution context each poll runs under. A
	// function rather than a value, because grains and pillar move and
	// a beacon polling for an hour on a stale context is reading a
	// stale node.
	Context func() *exec.Context
	// Send forwards one event. The node's implementation puts it on the
	// hub's bus, which namespaces it under this node.
	Send func(tag string, data map[string]any) error
	// StateRunning reports whether a state run is in progress, for
	// `disable_during_state_run`.
	StateRunning func() bool
	// Log receives a line. Nil discards.
	Log func(level, msg string, kv ...any)
	// Observe reports what one beacon did, for a caller keeping
	// metrics: `fired` once per event offered, `rate_limited` for one
	// the token bucket refused, `dropped` with the number the bounded
	// queue discarded to make room, and `failed` for a poll that
	// errored.
	//
	// SPEC 26.2 requires a counter behind every drop path, and the
	// queue's overflow is one. It was reported as a log line and as an
	// event, neither of which is a number an alert can watch.
	Observe func(event, beaconName string, n int)
	// Now is the clock, for the tests.
	Now func() time.Time

	// Tick is how soon the loop looks again at a beacon whose previous
	// poll is still running. Zero takes a quarter second. The loop
	// otherwise sleeps until the next beacon is due.
	Tick time.Duration

	// beforeRun is how long a state run waits for the beacons to be read
	// before it starts. Zero takes readBeforeRun.
	beforeRun time.Duration

	// queue is set by Run, under mu.
	queue *coalescingQueue
	mu    sync.Mutex
	// paused is `beacons.disable`: every beacon held without any of
	// them being forgotten.
	paused bool
	// kick wakes the loop when the configured set changes.
	kick chan struct{}
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) logf(level, msg string, kv ...any) {
	if e.Log != nil {
		e.Log(level, msg, kv...)
	}
}

func (e *Engine) observe(event, beaconName string, n int) {
	if e.Observe != nil {
		e.Observe(event, beaconName, n)
	}
}

func (e *Engine) stateRunning() bool {
	return e.StateRunning != nil && e.StateRunning()
}

// Run polls until the context ends.
//
// One scheduler loop rather than a goroutine per beacon, because the
// configured set changes while it runs: `beacons.add` and its
// neighbours are meant to take effect without restarting the node, and
// a goroutine started per instance at boot cannot be told about one
// that arrives later. Each due poll is still dispatched into its own
// goroutine, so a slow beacon delays itself and nothing else.
func (e *Engine) Run(ctx context.Context) error {
	if e.Registry == nil || e.Send == nil || e.Context == nil {
		return fmt.Errorf("a beacon engine needs a registry, a context, and somewhere to send")
	}
	if err := e.check(); err != nil {
		return err
	}

	depth := e.totalDepth()
	e.mu.Lock()
	e.queue = newCoalescingQueue(depth)
	e.mu.Unlock()
	go e.forward(ctx)

	// The loop sleeps until the next beacon is due, and a change to the
	// configured set wakes it early. It ticked every quarter second,
	// which with the queue's own waker was most of what an idle node
	// with one beacon spent: about 0.2% of a core, against 0.01% for
	// the diskusage poll itself (issue 1280).
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			e.mu.Lock()
			all := append([]*Instance(nil), e.Instances...)
			e.mu.Unlock()
			e.release(all...)
			return nil
		case <-timer.C:
		case <-e.kicked():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
		e.pollDue()
		timer.Reset(e.untilNext(e.now()))
	}
}

// kicked is the channel a change to the configured set signals.
func (e *Engine) kicked() <-chan struct{} {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.kick == nil {
		e.kick = make(chan struct{}, 1)
	}
	return e.kick
}

// nudge wakes the loop to look again, after a change to the configured
// set. The caller holds e.mu.
func (e *Engine) nudge() {
	if e.kick == nil {
		e.kick = make(chan struct{}, 1)
	}
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// untilNext is how long the loop may sleep before a beacon is due. A
// beacon whose last poll is still running is looked at again after the
// tick, which is what `beacon_tick` now sets; nothing configured, or
// everything disabled, sleeps until a change wakes the loop.
func (e *Engine) untilNext(now time.Time) time.Duration {
	const idle = time.Hour
	next := idle
	for _, in := range e.live() {
		wait := in.untilDue(now)
		if in.inFlight() && wait < e.tick() {
			wait = e.tick()
		}
		if wait < next {
			next = wait
		}
	}
	if next < 0 {
		next = 0
	}
	return next
}

// release closes what each instance holds open. It is called without
// e.mu held: a poll in flight keeps the instance's own lock until it
// returns, and nothing else should wait behind that.
func (e *Engine) release(ins ...*Instance) {
	for _, in := range ins {
		mod, _ := e.Registry.Lookup(in.Name)
		in.releaseResource(mod.Close)
	}
}

// tick is how soon the loop looks again at a beacon whose poll is still
// running.
func (e *Engine) tick() time.Duration {
	if e.Tick > 0 {
		return e.Tick
	}
	return 250 * time.Millisecond
}

// pollDue runs every beacon whose interval has elapsed.
func (e *Engine) pollDue() {
	now := e.now()
	for _, in := range e.live() {
		if !in.due(now) {
			continue
		}
		if !in.claim() {
			// The previous poll of this beacon has not finished. Its
			// own turn is what it delays, which is the honest
			// behaviour for a watcher that cannot keep up.
			continue
		}
		go func(in *Instance) {
			defer in.release()
			e.once(in)
		}(in)
	}
}

// live is the enabled instances, copied so the loop does not hold the
// lock while it polls.
func (e *Engine) live() []*Instance {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]*Instance, 0, len(e.Instances))
	for _, in := range e.Instances {
		if in.Disabled || e.paused {
			continue
		}
		if mod, ok := e.Registry.Lookup(in.Name); !ok || mod.Pending != "" {
			continue
		}
		out = append(out, in)
	}
	return out
}

func (e *Engine) totalDepth() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	total := 0
	for _, in := range e.Instances {
		total += in.queueDepth()
	}
	if total < DefaultQueueDepth {
		total = DefaultQueueDepth
	}
	return total
}

// Check refuses a configuration this build cannot run, which is what a
// caller does before starting the engine.
func (e *Engine) Check() error { return e.check() }

// check refuses a configuration that names a beacon this build does not
// have, and reports the ones that are declared and not built.
//
// Refusing rather than skipping: a beacon that is configured and never
// runs is indistinguishable from a quiet estate, which is the worst
// available outcome for a watcher.
func (e *Engine) check() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, in := range e.Instances {
		if err := e.checkOne(in); err != nil {
			return err
		}
		e.adopt(in)
		if in.Disabled {
			e.logf("info", "beacon disabled by configuration", "beacon", in.Name)
		}
	}
	return nil
}

// checkOne is the same question about one instance, which is what
// `beacons.add` asks before accepting a change.
func (e *Engine) checkOne(in *Instance) error {
	mod, ok := e.Registry.Lookup(in.Name)
	if !ok {
		return fmt.Errorf("%s is not a beacon this build has; `beacons.list available=True` says which are", in.Name)
	}
	if mod.Pending != "" {
		return fmt.Errorf("the %s beacon is declared and not built yet: it arrives in %s",
			in.Name, mod.Pending)
	}
	if err := checkPlatform(mod); err != nil {
		return err
	}
	if mod.Notifier && in.Delay > 0 {
		return fmt.Errorf("beacon %s: `delay` waits for a condition to last, and this beacon reports changes, which do not", in.Name)
	}
	if mod.Validate != nil {
		if err := mod.Validate(in); err != nil {
			return fmt.Errorf("beacon %s: %w", in.Name, err)
		}
	}
	return nil
}

// adopt gives an accepted instance what it needs from this engine. The
// caller holds mu.
func (e *Engine) adopt(in *Instance) {
	mod, _ := e.Registry.Lookup(in.Name)
	in.defaultInterval = mod.Interval
	in.clock = e.now
	in.quiet = func() bool {
		return in.held.Load() || (in.DisableDuringStateRun && e.stateRunning())
	}
	in.hold(in.Disabled || e.paused)
}

// once is one poll of one beacon, with the SPEC 16.3 controls applied.
func (e *Engine) once(in *Instance) {
	// Marked before the guard, so a beacon suppressed by a state run
	// does not poll the instant the run ends and then again on its
	// own interval.
	in.markPolled(e.now())
	in.run.turns() <- struct{}{}
	defer func() { <-in.run.turns() }()
	// Asked once the turn is held: a run that started while this waited
	// for one has been past already. A notifier has already forgotten
	// what the run did, and what it still holds happened before.
	if in.DisableDuringStateRun && e.stateRunning() {
		if mod, ok := e.Registry.Lookup(in.Name); !ok || !mod.Notifier {
			return
		}
	}
	e.poll(in)
}

// poll reads one beacon and says what there is to say. The caller holds
// its turn.
func (e *Engine) poll(in *Instance) {
	mod, ok := e.Registry.Lookup(in.Name)
	if !ok {
		return
	}

	abandoned, unsettled := in.run.look()
	events, err := mod.Fn(e.Context(), in)
	if errors.Is(err, errClosed) {
		// Replaced or removed while it ran: the new instance, if any,
		// speaks for this beacon now.
		return
	}
	// A state run went on without waiting for this reading, which may
	// hold what it changed.
	if now, _ := in.run.look(); now != abandoned {
		return
	}
	if err != nil {
		e.logf("warn", "a beacon failed", "beacon", in.Name, "error", err.Error())
		e.observe("failed", in.Name, 1)
		// A beacon that cannot read the thing it watches is itself
		// worth an event: silence is what a healthy system looks like,
		// and a watcher that has stopped watching must not look like
		// one.
		e.offer(in, Event{Suffix: "error", Data: map[string]any{"error": err.Error()}})
		return
	}

	if unsettled {
		if in.run.move(abandoned, false) {
			for _, ev := range events {
				e.remember(in, ev)
			}
		}
		return
	}

	first := !in.started
	in.started = true
	now := e.now()
	for _, ev := range events {
		if ev.dropped > 0 {
			e.observe("dropped", in.Name, ev.dropped)
		}
		if mod.Notifier {
			e.offer(in, ev)
			continue
		}
		if !e.held(in, ev, now) {
			continue
		}
		if in.OnChangeOnly && first && in.QuietAtStartup {
			e.remember(in, ev)
			continue
		}
		if in.OnChangeOnly && !e.changed(in, ev) && !(first && in.EmitAtStartup) {
			continue
		}
		e.remember(in, ev)
		e.offer(in, ev)
	}
	e.forget(in, events, now)
}

// held applies `delay`: a condition has to hold for that long before it
// is worth saying, which is what stops a service that restarts in two
// seconds from being reported as down.
func (e *Engine) held(in *Instance, ev Event, now time.Time) bool {
	if in.Delay <= 0 {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	since, seen := in.holding[ev.Suffix]
	if !seen {
		in.holding[ev.Suffix] = now
		return false
	}
	return now.Sub(since) >= in.Delay
}

// forget drops the delay state for conditions that have gone away, so
// that a condition returning later starts its delay again.
func (e *Engine) forget(in *Instance, events []Event, now time.Time) {
	if in.Delay <= 0 {
		return
	}
	present := make(map[string]bool, len(events))
	for _, ev := range events {
		present[ev.Suffix] = true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for suffix := range in.holding {
		if !present[suffix] {
			delete(in.holding, suffix)
		}
	}
}

func (e *Engine) changed(in *Instance, ev Event) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return in.last[ev.Suffix] != digest(ev)
}

func (e *Engine) remember(in *Instance, ev Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	in.last[ev.Suffix] = digest(ev)
}

// Depth is how many events are waiting to be sent, for a gauge.
//
// Zero before Run has built the queue, which is the honest answer: a
// queue that does not exist holds nothing.
func (e *Engine) Depth() int {
	e.mu.Lock()
	queue := e.queue
	e.mu.Unlock()
	if queue == nil {
		return 0
	}
	return queue.Len()
}

// offer applies the rate limit and puts the event on the queue.
func (e *Engine) offer(in *Instance, ev Event) {
	if !in.allow(e.now()) {
		e.logf("debug", "a beacon event was rate limited", "beacon", in.Name)
		e.observe("rate_limited", in.Name, 1)
		return
	}
	tag := TagPrefix + in.Name
	if ev.Suffix != "" {
		// The bus refuses a tag holding `..`, and a refused event is lost.
		// `v1..2` is an ordinary file name. Changed here and not in the
		// Suffix, because `onchangeonly` and `delay` tell one thing from
		// another by the Suffix, and `v1__2` may be watched as well. The
		// event's data keeps the name as it is.
		tag += "/" + strings.ReplaceAll(ev.Suffix, "..", "__")
	}
	item := queued{
		tag:    tag,
		data:   ev.Data,
		key:    in.Name + "\x00" + digest(ev),
		at:     e.now(),
		window: in.coalesceWindow(),
		count:  ev.Count,
	}
	if mod, ok := e.Registry.Lookup(in.Name); ok && mod.Notifier {
		// It has folded its own repeats, the ones next to each other, so
		// there is no twin to wait for.
		item.ordered, item.window = true, 0
	}
	dropped := e.queue.push(item)
	e.observe("fired", in.Name, 1)
	if dropped > 0 {
		e.logf("warn", "the beacon queue overflowed", "beacon", in.Name, "dropped", dropped)
		e.observe("dropped", in.Name, dropped)
		// Loss is reported, never silent. SPEC 16.3.
		_ = e.Send(TagPrefix+in.Name+"/overflow", map[string]any{"dropped": int64(dropped)})
	}
}

// allow is the per-instance token bucket.
func (in *Instance) allow(now time.Time) bool {
	in.bucketMu.Lock()
	defer in.bucketMu.Unlock()
	in.refill(now)
	if in.tokens < 1 {
		return false
	}
	in.tokens--
	return true
}

// refill adds the tokens earned since the last time. The caller holds
// bucketMu.
func (in *Instance) refill(now time.Time) {
	limit := in.rateLimit()
	// Never less than one whole token, which is what an event costs: held
	// at a limit below one, the bucket could never pay for any.
	capacity := max(limit, 1)
	if in.filled.IsZero() {
		in.filled, in.tokens = now, capacity
	}
	in.tokens += now.Sub(in.filled).Seconds() * limit
	if in.tokens > capacity {
		in.tokens = capacity
	}
	in.filled = now
}

// forward sends what the queue holds, once each event's coalescing
// window has closed.
func (e *Engine) forward(ctx context.Context) {
	for {
		item, ok := e.queue.pop(ctx, e.now)
		if !ok {
			return
		}
		data := item.data
		if item.count > 1 {
			// The count is what makes coalescing honest: one event
			// stands for several, and says how many.
			if data == nil {
				data = map[string]any{}
			}
			data["_count"] = int64(item.count)
		}
		if err := e.Send(item.tag, data); err != nil {
			e.logf("warn", "a beacon event could not be sent",
				"tag", item.tag, "error", err.Error())
		}
	}
}

// checkPlatform refuses a beacon on a platform it cannot work on,
// rather than running it and reporting nothing.
func checkPlatform(mod Module) error {
	if len(mod.Platforms) == 0 {
		return nil
	}
	for _, p := range mod.Platforms {
		if p == runtimeGOOS() {
			return nil
		}
	}
	return fmt.Errorf("the %s beacon runs on %v, and this node is %s",
		mod.Name, mod.Platforms, runtimeGOOS())
}
