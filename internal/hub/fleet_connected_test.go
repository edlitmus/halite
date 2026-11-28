package hub

import (
	"fmt"
	"reflect"
	"sort"
	"testing"
	"time"
)

// mixedFleet has every shape of connected that Connected has a rule for:
// nodes connected directly, a relay with its subordinates, a relay that
// names a node that is connected directly (which it may not take), and a
// relay whose stream has gone while its routes were kept, which Connected
// hides (DIVERGENCE 5.533).
func mixedFleet(t *testing.T) *Fleet {
	t.Helper()
	f := newFleet()
	now := time.Now()
	for _, id := range []string{"a", "b", "r1", "r2"} {
		f.attach(id, now)
	}
	f.Relay("r1", []string{"c", "d", "a", "g"})
	f.Relay("r2", []string{"e", "f"})
	// g connects directly after r1 claimed it, so the fleet holds a route
	// and a stream for the same node, and it is one node.
	f.attach("g", now)
	// r2's stream ends and its routes stay, as they do until dropRelay.
	gone := f.streams["r2"]
	f.detach(gone)
	return f
}

var everyID = []string{"a", "b", "c", "d", "e", "f", "g", "r1", "r2", "nobody"}

// Absent is Connected's complement for the ids it is asked about, in the
// order it is asked. It is the same answer through a smaller door, so the
// test holds it to the old one over a fleet with every special case.
func TestAbsentIsWhatConnectedDoesNotList(t *testing.T) {
	f := mixedFleet(t)

	connected := f.Connected()
	var want []string
	for _, id := range everyID {
		if _, up := connected[id]; !up {
			want = append(want, id)
		}
	}
	got := f.Absent(everyID)

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Absent = %v; Connected leaves out %v", got, want)
	}
	if len(want) != 4 {
		t.Fatalf("the fixture should leave out e, f, r2 and nobody; left out %v", want)
	}
}

func TestAbsentIsNilWhenEveryNodeIsReachable(t *testing.T) {
	f := mixedFleet(t)

	if got := f.Absent([]string{"a", "b", "c", "d", "g", "r1"}); got != nil {
		t.Fatalf("Absent = %v; want nil", got)
	}
}

func TestConnectedCountIsTheLengthOfConnected(t *testing.T) {
	f := mixedFleet(t)

	if got, want := f.ConnectedCount(), len(f.Connected()); got != want {
		t.Fatalf("ConnectedCount = %d; len(Connected()) = %d", got, want)
	}
	// a, b, g, r1 directly; c and d through r1; g is not counted twice.
	if got := f.ConnectedCount(); got != 6 {
		t.Fatalf("ConnectedCount = %d; want 6", got)
	}
}

// Both change with the fleet, the way a presence event sees it.
func TestConnectedCountFollowsNodesJoiningAndLeaving(t *testing.T) {
	f := newFleet()
	now := time.Now()
	var streams []*stream
	for i := range 5 {
		streams = append(streams, f.attach(fmt.Sprintf("n%d", i), now))
	}
	f.detach(streams[1])
	f.detach(streams[3])

	got := f.ConnectedCount()

	if got != 3 {
		ids := make([]string, 0)
		for id := range f.Connected() {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		t.Fatalf("ConnectedCount = %d after 5 joined and 2 left; Connected has %v", got, ids)
	}
}
