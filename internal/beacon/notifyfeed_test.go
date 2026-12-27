package beacon

import (
	"fmt"
	"sync/atomic"
	"testing"
)

func feedEvents(n int) []Event {
	out := make([]Event, n)
	for i := range out {
		out[i] = Event{Suffix: fmt.Sprint(i), Data: map[string]any{"path": fmt.Sprint(i)}}
	}
	return out
}

// More changes than queue_depth: the oldest go, and the next poll says how
// many, ahead of what is left.
func TestANotifiersFeedSaysHowManyChangesItDroppedBeforeTheRest(t *testing.T) {
	var epoch atomic.Uint64
	f := &changeFeed{quiet: func() bool { return false }, epoch: epoch.Load, limit: 3}
	f.add(feedEvents(5))

	got := f.take(10)
	if len(got) != 4 || got[0].Suffix != "overflow" || got[0].Data["dropped"] != int64(2) || got[0].dropped != 2 {
		t.Fatalf("took %v, want the gap for 2 and then the newest 3", got)
	}
	if got[1].Suffix != "2" || got[3].Suffix != "4" {
		t.Errorf("kept %v, want 2 to 4", got[1:])
	}
	if again := f.take(10); len(again) != 0 {
		t.Errorf("the gap and the changes came back: %v", again)
	}
}

// A poll takes no more than its budget, and the rest waits in order.
func TestANotifiersFeedKeepsWhatTheBudgetDoesNotTake(t *testing.T) {
	var epoch atomic.Uint64
	f := &changeFeed{quiet: func() bool { return false }, epoch: epoch.Load, limit: 100}
	f.add(feedEvents(5))
	if got := f.take(2); len(got) != 2 || got[0].Suffix != "0" {
		t.Fatalf("a budget of 2 took %v", got)
	}
	if got := f.take(0); len(got) != 0 {
		t.Fatalf("a budget of 0 took %v", got)
	}
	if got := f.take(10); len(got) != 3 || got[0].Suffix != "2" {
		t.Fatalf("the rest came as %v", got)
	}
}

// What arrives while quiet is forgotten, and what waited from before the
// beacon was disabled goes when it is.
func TestANotifiersFeedForgetsWhatArrivesQuietAndWhatWaitedBeforeADisable(t *testing.T) {
	var epoch atomic.Uint64
	var quiet atomic.Bool
	f := &changeFeed{quiet: quiet.Load, epoch: epoch.Load, limit: 100}
	f.add(feedEvents(2))
	epoch.Add(1)
	quiet.Store(true)
	f.add(feedEvents(2))
	quiet.Store(false)
	if got := f.take(10); len(got) != 0 {
		t.Fatalf("after a disable, took %v", got)
	}
	f.add(feedEvents(1))
	if got := f.take(10); len(got) != 1 {
		t.Fatalf("after it was enabled again, took %v", got)
	}
}
