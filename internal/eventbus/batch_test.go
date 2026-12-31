package eventbus

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// waitFor polls cond until it holds or the deadline passes, so that a
// broken batch fails the test rather than hanging it.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// Appends that arrive while one is being written are written together,
// by the next caller, rather than one at a time under the lock
// (DIVERGENCE 5.808.19). And batching changes nothing a reader can see:
// every record is there once, at the offset its Append returned, and a
// batch that crosses SegmentBytes rotates where a record would have.
func TestAppendsThatQueueAreWrittenAsOneBatch(t *testing.T) {
	b := newBus(t)
	b.SegmentBytes = 2048 // several rotations inside the second batch

	hold := make(chan struct{})
	held := make(chan struct{})
	var mu sync.Mutex
	var sizes []int
	b.onBatch = func(n int) {
		mu.Lock()
		sizes = append(sizes, n)
		first := len(sizes) == 1
		mu.Unlock()
		if first {
			close(held)
			<-hold
		}
	}

	const followers = 50
	offsets := make([]string, followers+1)
	errs := make([]error, followers+1)
	var returned atomic.Int32
	var wg sync.WaitGroup
	appendOne := func(i int) {
		defer wg.Done()
		offsets[i], errs[i] = b.Append(&Event{Tag: "halostat/job/1/ret/n", Data: map[string]any{"n": i}})
		returned.Add(1)
	}
	wg.Add(1)
	go appendOne(0)
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("the first append never reached its batch")
	}
	for i := 1; i <= followers; i++ {
		wg.Add(1)
		go appendOne(i)
	}
	waitFor(t, "the followers to queue", func() bool {
		b.queueMu.Lock()
		defer b.queueMu.Unlock()
		return len(b.queue) == followers
	})
	if n := returned.Load(); n != 0 {
		t.Fatalf("%d appends returned before anything was written", n)
	}
	close(hold)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the queued appends were never answered")
	}

	mu.Lock()
	got := fmt.Sprint(sizes)
	mu.Unlock()
	if want := fmt.Sprint([]int{1, followers}); got != want {
		t.Errorf("batches of %s, want %s", got, want)
	}
	for i, err := range errs {
		if err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}

	events, _, err := b.Read(Earliest, nil, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != followers+1 {
		t.Fatalf("read %d records, want %d", len(events), followers+1)
	}
	seen := map[int]bool{}
	for _, e := range events {
		n := int(e.Data["n"].(int64))
		if seen[n] {
			t.Errorf("record %d read twice", n)
		}
		seen[n] = true
		if offsets[n] != e.Offset {
			t.Errorf("record %d: Append said %s, the log says %s", n, offsets[n], e.Offset)
		}
	}
	segs, err := b.segments()
	if err != nil {
		t.Fatal(err)
	}
	if len(segs) < 3 {
		t.Errorf("%d segments; the batch should have rotated at 2048 bytes", len(segs))
	}
}

// A batch that cannot be written answers every caller in it with the
// error rather than leaving them waiting, and the next append leads again.
func TestAFailedBatchAnswersEveryCaller(t *testing.T) {
	b := newBus(t)
	put(t, b, "halostat/job/1/new", nil)
	// Shut the segment underneath the bus, so the next write fails.
	b.mu.Lock()
	b.current.Close()
	b.mu.Unlock()

	var wg sync.WaitGroup
	var failed atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := b.Append(&Event{Tag: "halostat/job/1/ret/n"}); err != nil {
				failed.Add(1)
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("appends in a failed batch were never answered")
	}
	if n := failed.Load(); n != 20 {
		t.Errorf("%d of 20 appends failed, want all", n)
	}
	b.queueMu.Lock()
	leading := b.leading
	b.queueMu.Unlock()
	if leading {
		t.Error("the bus is still marked as leading after every caller was answered")
	}
}

// Sync copies the segment under the lock and syncs it outside, so a
// rotation can close the file first. That file was synced as it closed,
// so finding it closed is not an error.
func TestSyncOfASegmentClosedUnderneathIsNotAnError(t *testing.T) {
	b := newBus(t)
	put(t, b, "halostat/job/1/new", nil)
	b.mu.Lock()
	b.current.Close()
	b.mu.Unlock()
	if err := b.Sync(); err != nil {
		t.Errorf("Sync: %v", err)
	}
}
