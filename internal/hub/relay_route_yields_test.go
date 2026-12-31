package hub

import (
	"testing"

	"github.com/halostat/halostat/internal/transport"
)

// A relay's route to a node ends when the node enrolls or connects here
// directly. A relay that named x1 before x1 enrolled kept the route: it
// filed returns for x1, took x1's jobs while x1 was offline, and kept a
// revoked x1 targetable (finding 44 of the 2026-12-10 audit, DIVERGENCE
// 5.916).
func TestARelaysRouteEndsWhenItsNodeEnrollsOrConnectsDirectly(t *testing.T) {
	l := newLab(t)
	f := l.server.fleet()
	relay := f.attach("relay1.example", nowForTest())
	defer f.detach(relay)
	f.Relay("relay1.example", []string{"x1.example", "y1.example"})
	for _, node := range []string{"x1.example", "y1.example"} {
		if !l.server.relayMayReturn("relay1.example", node) {
			t.Fatalf("the relay does not hold %s before the test starts", node)
		}
	}

	// x1 enrolls over the hub's own enrollment route.
	l.enrolled(t, "x1.example")
	// y1 connects directly, and goes away again.
	f.detach(f.attach("y1.example", nowForTest()))

	for _, node := range []string{"x1.example", "y1.example"} {
		if l.server.relayMayReturn("relay1.example", node) {
			t.Errorf("the relay may still file returns for %s", node)
		}
		if f.Targetable(node) {
			t.Errorf("%s is still targetable through the relay", node)
		}
		if f.Send(node, transport.Message{}) {
			t.Errorf("a message for %s still goes down the relay's stream", node)
		}
	}
}
