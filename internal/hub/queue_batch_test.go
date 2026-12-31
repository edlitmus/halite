package hub

import (
	"fmt"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/job"
)

// **A relay's queued nodes are delivered together.** Delivery went a node at
// a time, each reading the job's record twice and writing it once: on AWS a
// ping queued for 50,000 relayed nodes in a job of 100,000 took 51 minutes at
// 16 nodes a second, and the record was 4.2 MB (DIVERGENCE 5.808.2, 5.808.4).
// The relay is now sent one message naming them, and the job written once.
// A node that cannot be reached stays queued for its next chance.
func TestARelaysQueuedNodesAreDeliveredTogether(t *testing.T) {
	jobs, err := job.OpenCache(t.TempDir() + "/jobs")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Jobs: jobs, Policy: allowEverything(t)}
	now := time.Now()
	var nodes []string
	for i := 1; i <= 100; i++ {
		nodes = append(nodes, fmt.Sprintf("web%03d.example", i))
	}
	j := &job.Job{JID: job.NewID(now), Fun: "test.ping", Created: now, Expires: now.Add(time.Hour),
		Nodes: nodes, State: job.Dispatched, Offline: job.Queue, Queued: nodes,
		Submitter: "node:relay1.example", Target: "*"}
	if err := jobs.Put(j); err != nil {
		t.Fatal(err)
	}
	s.queued.add(j)
	st := s.fleet().attach("relay1.example", now)
	// The last node is named but not behind the relay: it cannot be sent to.
	s.fleet().Relay("relay1.example", nodes[:99])

	s.deliverQueuedVia(nodes)

	if n := len(st.out); n != 1 {
		t.Fatalf("the relay was sent %d messages for 99 queued nodes, want 1", n)
	}
	msg := <-st.out
	if msg.JID != string(j.JID) || len(msg.Nodes) != 99 {
		t.Errorf("the relay was sent %s naming %d nodes, want %s naming 99", msg.JID, len(msg.Nodes), j.JID)
	}
	got, err := jobs.Get(j.JID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Queued) != 1 || got.Queued[0] != "web100.example" {
		t.Errorf("after delivery the job is queued for %v, want only web100.example", got.Queued)
	}
	if !s.queued.has("web100.example") {
		t.Error("the node that could not be sent to was dropped from the index")
	}
	if s.queued.has("web001.example") {
		t.Error("a delivered node is still in the index")
	}
}

// An expired queued job is cleared for every node delivered together, and
// each is told, as one node alone was.
func TestAnExpiredQueuedJobIsClearedForEveryNodeTogether(t *testing.T) {
	jobs, err := job.OpenCache(t.TempDir() + "/jobs")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Jobs: jobs}
	now := time.Now()
	nodes := []string{"web1.example", "web2.example", "web3.example"}
	j := &job.Job{JID: job.NewID(now.Add(-2 * time.Hour)), Fun: "test.ping",
		Created: now.Add(-2 * time.Hour), Expires: now.Add(-time.Hour),
		Nodes: nodes, State: job.Dispatched, Offline: job.Queue, Queued: nodes}
	if err := jobs.Put(j); err != nil {
		t.Fatal(err)
	}
	s.queued.add(j)
	st := s.fleet().attach("relay1.example", now)
	s.fleet().Relay("relay1.example", nodes)

	s.deliverQueuedVia(nodes)

	if n := len(st.out); n != 0 {
		t.Errorf("an expired job was sent %d times", n)
	}
	got, err := jobs.Get(j.JID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Queued) != 0 {
		t.Errorf("an expired job is still queued for %v", got.Queued)
	}
}
