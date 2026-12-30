package relay

import (
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/job"
)

// spoolingRelay is relayForTest with one job known to be this relay's and
// the upstream away, so every return Return is given is spooled.
func spoolingRelay(t *testing.T) (*Relay, job.ID) {
	t.Helper()
	r := relayForTest(t)
	jid := job.ID("20261216T090000000001")
	r.remember(jid, true, r.opts.now().Add(time.Hour))
	return r, jid
}

// **A return being spooled does not wait for the spool's write.** Each
// waited in Spool.Put for the spool's lock, with the file write inside it,
// and on r720 a million returns arriving with the upstream down left
// 743,311 goroutines waiting there and the relay at 22 GB (DIVERGENCE
// 5.808.18). Now a return is queued and its caller goes; one caller writes
// what is queued, one file at a time, and goes only when nothing is left.
func TestASpooledReturnDoesNotWaitForTheSpoolsWrite(t *testing.T) {
	r, jid := spoolingRelay(t)
	var inWrite, mostAtOnce atomic.Int64
	r.spool.write = func(path string, data []byte, mode os.FileMode) error {
		n := inWrite.Add(1)
		for m := mostAtOnce.Load(); n > m && !mostAtOnce.CompareAndSwap(m, n); m = mostAtOnce.Load() {
		}
		time.Sleep(time.Millisecond)
		inWrite.Add(-1)
		return fileperm.WriteFile(path, data, mode)
	}
	const n = 2000
	var finished atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Return(&job.Return{JID: jid, NodeID: fmt.Sprintf("r1-%05d.simfleet", i), Fun: "test.ping"})
			finished.Add(1)
		}()
	}
	// Two thousand writes of a millisecond each take two seconds one at a
	// time. Every caller but the one writing should be gone long before.
	time.Sleep(500 * time.Millisecond)
	if f := finished.Load(); f < n-1 {
		t.Errorf("%d of %d returns were still waiting for the spool %v after they were given to it",
			n-f, n, time.Since(start).Round(time.Millisecond))
	}
	wg.Wait()
	if m := mostAtOnce.Load(); m != 1 {
		t.Errorf("%d spool writes ran at once, want 1: each is a blocking system call and so a thread", m)
	}
	if c := r.spool.Count(); c != n {
		t.Errorf("%d returns spooled once every caller had gone, want %d: "+
			"the writer left some queued", c, n)
	}
}

// **What waits for the spool is no more than the spool would take.** A
// return that would not fit beside what is spooled and what is queued is
// refused when it arrives, and counted, as Put would refuse it, so the
// memory a relay holds for its spool is bounded by relay_spool_max_size.
func TestTheSpoolsQueueHoldsNoMoreThanTheSpoolWouldTake(t *testing.T) {
	r, jid := spoolingRelay(t)
	body := len(fmt.Sprintf(`{"jid":%q,"node_id":"r1-00001.simfleet","fun":"test.ping"}`, jid))
	r.spool.max = int64(10 * (body + 20))
	release := make(chan struct{})
	r.spool.write = func(path string, data []byte, mode os.FileMode) error {
		<-release
		return fileperm.WriteFile(path, data, mode)
	}
	writer := make(chan struct{})
	go func() {
		r.Return(&job.Return{JID: jid, NodeID: "r1-00000.simfleet", Fun: "test.ping"})
		close(writer)
	}()
	for deadline := time.Now().Add(5 * time.Second); ; {
		r.toSpool.Lock()
		writing := r.toSpool.writing && len(r.toSpool.items) == 0
		r.toSpool.Unlock()
		if writing {
			break
		}
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("no return became the spool's writer")
		}
		time.Sleep(time.Millisecond)
	}
	given := make(chan struct{})
	go func() {
		for i := 1; i < 50; i++ {
			r.Return(&job.Return{JID: jid, NodeID: fmt.Sprintf("r1-%05d.simfleet", i), Fun: "test.ping"})
		}
		close(given)
	}()
	select {
	case <-given:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("returns given to the spool waited for a write under way")
	}
	r.toSpool.Lock()
	queued, bytes := len(r.toSpool.items), r.toSpool.bytes
	r.toSpool.Unlock()
	if bytes > r.spool.max {
		t.Errorf("%d bytes waiting for a spool of %d, with %d returns queued", bytes, r.spool.max, queued)
	}
	if queued >= 49 {
		t.Errorf("all %d returns were queued for a spool with room for about 10", queued)
	}
	if d := r.spool.Dropped(); d != 49-queued {
		t.Errorf("the spool counts %d refused, want the %d not queued", d, 49-queued)
	}
	close(release)
	<-writer
	if c := r.spool.Count(); c != queued+1 {
		t.Errorf("%d returns spooled, want the %d queued and the one being written", c, queued+1)
	}
}
