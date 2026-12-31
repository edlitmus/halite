package hub

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/job"
)

// A queued job is asked about again before it is delivered. Its submitter
// was authorized when it queued it; a grant withdrawn since -- here, a
// principal the policy no longer binds -- stops it, as it stops a resume
// (finding 112 of the 2026-12-10 audit, DIVERGENCE 5.934). The job leaves
// the queue and says why.
func TestAQueuedJobWhoseSubmitterLostTheGrantIsNotDelivered(t *testing.T) {
	dir := t.TempDir()
	jobs, err := job.OpenCache(filepath.Join(dir, "jobs"))
	if err != nil {
		t.Fatal(err)
	}
	bus, err := eventbus.Open(filepath.Join(dir, "events"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bus.Close() })
	s := &Server{Jobs: jobs, Events: bus, Policy: allowEverything(t)}
	now := time.Now()
	nodes := []string{"web1.example", "web2.example"}
	queue := func(submitter string) *job.Job {
		j := &job.Job{JID: job.NewID(now), Fun: "test.ping", Created: now, Expires: now.Add(time.Hour),
			Nodes: nodes, State: job.Dispatched, Offline: job.Queue, Queued: nodes,
			Submitter: submitter, Target: "web*"}
		if err := jobs.Put(j); err != nil {
			t.Fatal(err)
		}
		s.queued.add(j)
		return j
	}
	withdrawn := queue("cert:CN=formerly-trusted")
	st := s.fleet().attach("relay1.example", now)
	s.fleet().Relay("relay1.example", nodes)

	s.deliverQueuedVia(nodes)

	if n := len(st.out); n != 0 {
		t.Fatalf("a job its submitter may no longer run was sent %d times", n)
	}
	got, err := jobs.Get(withdrawn.JID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Queued) != 0 {
		t.Errorf("the refused job is still queued for %v, and would be asked about at every connect", got.Queued)
	}
	events, _, err := bus.Read(eventbus.Earliest, []string{"halostat/job/" + string(withdrawn.JID) + "/withdrawn"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != len(nodes) {
		t.Errorf("%d withdrawn events for %d nodes", len(events), len(nodes))
	}

	// The same job from a principal the policy still binds is delivered.
	queue("node:relay1.example")
	s.deliverQueuedVia(nodes)
	if n := len(st.out); n != 1 {
		t.Errorf("a job its submitter may still run was sent %d times, want 1", n)
	}
}
