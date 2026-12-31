package relay

import (
	"testing"

	"github.com/halostat/halostat/internal/hub"
	"github.com/halostat/halostat/internal/transport"
)

// What the upstream says about a relay's depth reaches the relay's own
// hub, one deeper, so that a relay connecting to it is counted from there.
//
// Nothing told a relay how deep it was: Options.Depth was never set, every
// relay subscribed at 0, and relay_max_depth could not refuse a third tier
// (DIVERGENCE 5.780).
func TestTheUpstreamsWordOnDepthReachesThisRelaysHub(t *testing.T) {
	r := relayForTest(t)
	r.opts.Server.SetBehindRelays(hub.BehindUnknown)
	if err := r.handle(transport.Message{T: transport.MsgRelayDepth, Depth: 1}); err != nil {
		t.Fatal(err)
	}
	if got := r.opts.Server.BehindRelays(); got != 2 {
		t.Errorf("a relay told it is behind 1 left its hub at %d; want 2", got)
	}
	if got := r.depth.Load(); got != 1 {
		t.Errorf("the relay will next subscribe claiming %d; want 1", got)
	}
}

// Until the upstream has said, the relay's hub does not know where it sits.
func TestANewRelaysHubDoesNotYetKnowItsDepth(t *testing.T) {
	server := &hub.Server{}
	if _, err := New(Options{
		Server: server, Upstream: &transport.Client{}, ID: "relay1.example",
		SpoolDir: t.TempDir(),
	}); err != nil {
		t.Fatal(err)
	}
	if got := server.BehindRelays(); got != hub.BehindUnknown {
		t.Errorf("a relay that has not reached its upstream left its hub at %d; want unknown", got)
	}
}
