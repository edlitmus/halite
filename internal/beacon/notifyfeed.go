package beacon

import "sync"

// changeFeed is what a kernel-notified beacon has been told and not yet
// handed to the engine, for kqueue, inotify and fanotify (issue 1278).
//
// The engine's controls were written for a reading taken at a poll, and a
// change is not a reading. Three things follow, and this holds them:
//
//   - Whether a change is a state run's is decided as it arrives (quiet),
//     not at the poll that collects it: a poll after the run cannot tell
//     the run's changes from anybody else's, and a run that starts and
//     ends between two polls is never seen at all.
//   - A poll hands over only what the rate limit will pass (take's
//     budget). The rest waits for the next poll, where a reading would
//     have been taken again and a change will not be.
//   - What waits is bounded by queue_depth, and what that drops is said,
//     in a gap event with the count, as SPEC 16.2 asks of a lost change.
//
// watchdirs' dirSource does the same for Windows, where the reader is one
// per directory and renames are paired; this is the simpler shape the
// other three need.
type changeFeed struct {
	// mu is held by whoever touches the beacon's watcher: its reader as
	// changes arrive, and the poll.
	mu    sync.Mutex
	quiet func() bool
	// epoch moves each time the beacon is disabled, and seen is the one
	// the backlog belongs to: what waited from before is forgotten.
	epoch   func() uint64
	seen    uint64
	limit   int
	backlog []Event
	dropped int
}

func newChangeFeed(in *Instance) *changeFeed {
	return &changeFeed{quiet: in.isQuiet, epoch: in.epoch.Load, seen: in.epoch.Load(), limit: in.queueDepth()}
}

// add takes what has just arrived, unless now is a time to forget it. The
// caller holds mu.
func (f *changeFeed) add(events []Event) {
	f.catchUp()
	if len(events) == 0 || f.quiet() {
		return
	}
	for _, ev := range events {
		if len(f.backlog) >= f.limit {
			f.backlog = f.backlog[1:]
			f.dropped++
		}
		f.backlog = append(f.backlog, ev)
	}
}

// take hands over at most budget events, any loss first. The caller holds
// mu.
func (f *changeFeed) take(budget int) []Event {
	f.catchUp()
	var out []Event
	if f.dropped > 0 && budget > 0 {
		out = append(out, Event{
			Suffix: "overflow",
			Data: map[string]any{
				"change":  "overflow",
				"gap":     true,
				"dropped": int64(f.dropped),
				"error":   "more changes were waiting than queue_depth allows, and the oldest were dropped",
			},
			dropped: f.dropped,
		})
		f.dropped = 0
	}
	n := min(budget-len(out), len(f.backlog))
	if n > 0 {
		out = append(out, f.backlog[:n]...)
		f.backlog = f.backlog[n:]
	}
	return out
}

func (f *changeFeed) catchUp() {
	if now := f.epoch(); now != f.seen {
		f.seen, f.backlog, f.dropped = now, nil, 0
	}
}
