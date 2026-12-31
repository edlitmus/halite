package hub

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/transport"
)

// relayedFleet is a fleet with one relay holding n subordinates and one
// node connected directly.
func relayedFleet(t *testing.T, n int) (*Fleet, *stream, *stream, []string) {
	t.Helper()
	f := newFleet()
	relay := f.attach("relay1.example", nowForTest())
	direct := f.attach("db1.example", nowForTest())
	subs := make([]string, n)
	for i := range subs {
		subs[i] = fmt.Sprintf("web%05d.example", i)
	}
	f.Relay("relay1.example", subs)
	return f, relay, direct, subs
}

// queued is everything waiting on a stream.
func queued(st *stream) []*transport.Message {
	var out []*transport.Message
	for {
		select {
		case m := <-st.out:
			out = append(out, m)
		default:
			return out
		}
	}
}

// **A relay is sent one message for all of its nodes.** A message each
// filled the relay's queue at queueDepth: a job to 100 nodes behind one
// relay reached 65 of them on every ping, and the rest were counted
// absent (DIVERGENCE 5.771). 200 is past the queue's depth three times.
func TestARelayIsSentOneMessageForAllItsNodes(t *testing.T) {
	f, relay, direct, subs := relayedFleet(t, 200)
	nodes := append([]string{"db1.example"}, subs...)
	sent, refused := f.SendMany(nodes, transport.Message{T: transport.MsgJob, JID: "20261202T120000000000"})
	if len(refused) != 0 || len(sent) != len(nodes) {
		t.Fatalf("sent %d, refused %d of %d", len(sent), len(refused), len(nodes))
	}
	onRelay := queued(relay)
	if len(onRelay) != 1 {
		t.Fatalf("the relay's stream holds %d messages for one job, want 1", len(onRelay))
	}
	if got := onRelay[0].Nodes; len(got) != 200 || onRelay[0].Node != "" {
		t.Errorf("the relay's message names %d nodes (Node %q), want all 200 in Nodes", len(got), onRelay[0].Node)
	}
	onDirect := queued(direct)
	if len(onDirect) != 1 || onDirect[0].Node != "" || len(onDirect[0].Nodes) != 0 {
		t.Errorf("the directly connected node was sent %+v, want its own message naming nobody", onDirect)
	}
}

// One node behind a relay is named as it always was, in Node, so a relay
// from before Nodes existed still understands it.
func TestOneRelayedNodeIsStillNamedInNode(t *testing.T) {
	f, relay, _, subs := relayedFleet(t, 3)
	if _, refused := f.SendMany(subs[:1], transport.Message{T: transport.MsgJob}); len(refused) != 0 {
		t.Fatalf("refused %v", refused)
	}
	got := queued(relay)
	if len(got) != 1 || got[0].Node != subs[0] || len(got[0].Nodes) != 0 {
		t.Errorf("the relay was sent %+v, want Node %q and no Nodes", got, subs[0])
	}
}

// A relay whose queue is full refuses every node of the message it could
// not take, and a node connected directly is unaffected: the answer for
// each node is what it would have been had it been sent alone.
func TestAFullRelayRefusesEveryNodeItWasNotSent(t *testing.T) {
	f, relay, _, subs := relayedFleet(t, 10)
	for i := 0; i < queueDepth; i++ {
		relay.out <- &transport.Message{T: transport.MsgPing}
	}
	sent, refused := f.SendMany(append([]string{"db1.example"}, subs...), transport.Message{T: transport.MsgJob})
	if len(sent) != 1 || sent[0] != "db1.example" {
		t.Errorf("sent %v, want only the direct node", sent)
	}
	if len(refused) != len(subs) {
		t.Errorf("refused %d, want all %d of the relay's", len(refused), len(subs))
	}
}

// A relay's list is split so that every message fits on one line of the
// relay's stream, which its reader refuses past MaxSubscribeLine. 30,000
// names of 40 bytes is over a megabyte on its own.
func TestARelaysListIsSplitToFitItsStream(t *testing.T) {
	f := newFleet()
	relay := f.attach("relay1.example", nowForTest())
	subs := make([]string, 30000)
	for i := range subs {
		subs[i] = fmt.Sprintf("%s%05d.example", strings.Repeat("n", 27), i)
	}
	f.Relay("relay1.example", subs)
	msg := transport.Message{T: transport.MsgJob, JID: "20261202T120000000000", Fun: "test.ping",
		Kwarg: map[string]any{"pad": strings.Repeat("x", 4096)}}
	sent, refused := f.SendMany(subs, msg)
	if len(refused) != 0 || len(sent) != len(subs) {
		t.Fatalf("sent %d, refused %d of %d", len(sent), len(refused), len(subs))
	}
	parts := queued(relay)
	if len(parts) < 2 {
		t.Fatalf("%d names went in %d message; want them split", len(subs), len(parts))
	}
	total := 0
	for i, m := range parts {
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) > transport.MaxSubscribeLine {
			t.Errorf("part %d is %d bytes, over the %d the relay reads", i, len(raw), transport.MaxSubscribeLine)
		}
		total += len(m.Nodes)
	}
	if total != len(subs) {
		t.Errorf("the parts name %d nodes, want %d", total, len(subs))
	}
}

// deliver, which every job goes through, reaches all of a relay's nodes:
// the 65 of 100 that DIVERGENCE 5.771 measured, from the hub's side.
func TestDeliveringToARelaysNodesRefusesNone(t *testing.T) {
	f, _, _, subs := relayedFleet(t, 200)
	s := &Server{Fleet: f, Now: func() time.Time { return nowForTest() }}
	n, refused := s.deliver(&job.Job{JID: "20261202T120000000000"}, transport.Message{T: transport.MsgJob}, subs)
	if n != len(subs) || len(refused) != 0 {
		t.Errorf("delivered %d of %d, refused %d", n, len(subs), len(refused))
	}
}
