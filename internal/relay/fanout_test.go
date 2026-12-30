package relay

import (
	"testing"
	"time"

	"github.com/halostat/halostat/internal/hub"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/transport"
)

const fanoutJID = "20261202T120000000000"

func fanoutJob(nodes ...string) transport.Message {
	m := transport.Message{
		T: transport.MsgJob, JID: fanoutJID, Fun: "test.ping",
		Expires: time.Date(2026, 8, 26, 13, 0, 0, 0, time.UTC).Format(time.RFC3339),
	}
	if len(nodes) == 1 {
		m.Node = nodes[0]
	} else {
		m.Nodes = nodes
	}
	return m
}

// **A job is recorded once for every node it names, and a second message
// for the job adds to the record rather than replacing it.** The relay
// used to write a record naming only the node of the message in hand, one
// message a node, so each replaced the last, and a return from any node
// but the last was refused as one "the job was not sent to": 9 or 10 of 65
// on each of two pings through one relay (DIVERGENCE 5.772). A batched job
// still arrives a slice at a time.
func TestAForwardedJobIsRecordedForEveryNodeItNames(t *testing.T) {
	r := relayForTest(t)
	r.opts.Server.Fleet = hub.NewFleet()
	if err := r.dispatch(fanoutJob("web1.example", "web2.example", "web3.example")); err != nil {
		t.Fatal(err)
	}
	if err := r.dispatch(fanoutJob("web4.example")); err != nil {
		t.Fatal(err)
	}
	rec, err := r.opts.Server.Jobs.Get(job.ID(fanoutJID))
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Nodes) != 4 {
		t.Fatalf("the record names %v, want all four nodes of both messages", rec.Nodes)
	}
	for _, node := range []string{"web1.example", "web2.example", "web3.example", "web4.example"} {
		if _, err := r.opts.Server.Jobs.File(&job.Return{JID: job.ID(fanoutJID), NodeID: node, Success: true, Schema: job.ReturnSchema}); err != nil {
			t.Errorf("the return from %s was refused: %v", node, err)
		}
	}
}

// Every node a relay cannot reach is answered at once with a failed
// return, one each, as a single node was: the upstream's respondent list
// names all of them, and a job that waits out its timeout for machines the
// relay knows are absent is time wasted. None is connected here, so all
// three are answered, and with no upstream session they are spooled.
func TestEveryNodeTheRelayCannotReachIsAnswered(t *testing.T) {
	r := relayForTest(t)
	r.opts.Server.Fleet = hub.NewFleet()
	if err := r.dispatch(fanoutJob("web1.example", "web2.example", "web3.example")); err != nil {
		t.Fatal(err)
	}
	if got := r.Spooled(); got != 3 {
		t.Errorf("%d failed returns spooled for three unreachable nodes, want 3", got)
	}
}
