package hub

import (
	"testing"
	"time"
)

// **A run left `running` by a stopped hub is marked `interrupted`** (issue
// 999, DIVERGENCE 5.819), with its steps, and a finished run is left alone.
func TestARunLeftRunningByAStoppedHubIsMarkedInterrupted(t *testing.T) {
	store, err := OpenOrchStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	started := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	dead := &OrchRun{JID: "20261211T100000000001", State: OrchRunning, Started: started,
		Steps: []*OrchStep{{ID: "step1"}, {ID: "step2", Pending: true, JID: "20261211T100000000002"}}}
	done := &OrchRun{JID: "20261211T100000000003", State: OrchComplete, Started: started}
	for _, run := range []*OrchRun{dead, done} {
		if err := store.Put(run); err != nil {
			t.Fatal(err)
		}
	}

	marked, err := store.MarkInterrupted(started.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(marked) != 1 || marked[0].JID != dead.JID {
		t.Fatalf("marked %v, want only %s", marked, dead.JID)
	}
	got, err := store.Get(dead.JID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != OrchInterrupted || got.DurationMS != time.Minute.Milliseconds() {
		t.Errorf("the dead run is %q after %dms", got.State, got.DurationMS)
	}
	if len(got.Steps) != 2 || !got.Steps[1].Pending {
		t.Errorf("the steps were not kept as they were: %+v", got.Steps)
	}
	if kept, _ := store.Get(done.JID); kept.State != OrchComplete {
		t.Errorf("a finished run became %q", kept.State)
	}
	if again, _ := store.MarkInterrupted(started); len(again) != 0 {
		t.Errorf("a second start marked %d runs again", len(again))
	}
}
