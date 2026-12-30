package relay

import (
	"testing"

	"github.com/halostat/halostat/internal/transport"
)

// A relay passes quiesce and drain down although neither is part of the
// protocol (DIVERGENCE 5.699.1). The node behind it is what warns, by
// name, that it did nothing; a relay that dropped them would leave that
// node silent and the operator looking at the wrong machine.
//
// This holds the relay's choice, not the delivery: the path down is
// forwardDown, which revoke, reload and kill share, and a subordinate's
// stream cannot be attached from outside package hub.
func TestARelayPassesDownTheMessagesItsNodesWarnAbout(t *testing.T) {
	for _, kind := range []string{transport.MsgQuiesce, transport.MsgDrain} {
		if !passesDown(kind) {
			t.Errorf("a relay drops %q, so the node behind it never says it ignored one", kind)
		}
	}
}

// A ping is the upstream checking on the relay itself, and a type the
// relay does not know is nothing it can vouch for to its subordinates.
func TestARelayKeepsAPingAndAnUnknownTypeToItself(t *testing.T) {
	for _, kind := range []string{transport.MsgPing, "an-unknown-type"} {
		if passesDown(kind) {
			t.Errorf("a relay passes %q down", kind)
		}
	}
}

// A renew from the upstream is for the relay's own upstream certificate:
// the upstream's CA rotation (SPEC 7.5) does not concern the nodes behind
// the relay, which hold its own CA's certificates. So it is acted on here,
// with the key algorithm asked for, and never passed down. One naming a
// node is not for the relay either, and is dropped (DIVERGENCE 5.788).
func TestARelayRenewsItselfWhenAskedAndPassesNothingDown(t *testing.T) {
	if passesDown(transport.MsgRenew) {
		t.Error("a relay passes renew down to nodes the upstream's CA never issued")
	}
	var asked []string
	r := &Relay{opts: Options{Renew: func(alg string) { asked = append(asked, alg) }}}
	if err := r.handle(transport.Message{T: transport.MsgRenew, KeyAlgorithm: "ecdsa-p384"}); err != nil {
		t.Fatal(err)
	}
	if err := r.handle(transport.Message{T: transport.MsgRenew, Node: "web1.example"}); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "ecdsa-p384" {
		t.Errorf("the relay was asked to renew %v, want once, for ecdsa-p384", asked)
	}
}
