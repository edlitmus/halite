package hub

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/job"
)

// **Filling the queue index reads a record at a time and keeps only what is
// queued.** seed read the cache with List, which decoded every record whole,
// the names of every node each job reached and was delivered to, and held
// them all until the index was filled: on AWS 41 records of a 100,000-node
// estate, 221 MB on disk, were about 0.5 GB of an upstream's memory, and on
// FreeBSD 0.7 to 0.8 GB for 238 MB (DIVERGENCE 5.808.8, 5.808.9, 5.808.16).
//
// What is measured is what seed allocates, against the size of the records
// it reads, because that is exact where a peak sampled from another
// goroutine is not. Decoding the node lists costs more than the text they
// are read from; reading the text costs about once its size. One job in
// eight queues for a tenth of its nodes, as a ping with the queue policy
// does whose relay was down.
func TestFillingTheQueueIndexDoesNotDecodeWholeRecords(t *testing.T) {
	cache, onDisk, wantQueued := largeStore(t)
	var q queueIndex
	allocated := allocatedBy(func() {
		if err := q.seed(cache); err != nil {
			t.Fatal(err)
		}
	})
	if got := len(q.by); got != wantQueued {
		t.Fatalf("the index holds %d nodes, want the %d queued", got, wantQueued)
	}
	checkScanCost(t, "filling the queue index", onDisk, allocated)
}

// **Closing the runner calls a restart orphaned reads summaries.** It ran at
// every start through List, decoding every record in its window whole; on
// FreeBSD it was a third of what a start allocated (DIVERGENCE 5.808.16).
func TestClosingOrphanedRunnerCallsDoesNotDecodeWholeRecords(t *testing.T) {
	cache, onDisk, _ := largeStore(t)
	s := &Server{Jobs: cache}
	allocated := allocatedBy(func() {
		if _, err := s.AbandonRunnerJobs(); err != nil {
			t.Fatal(err)
		}
	})
	checkScanCost(t, "closing orphaned runner calls", onDisk, allocated)
}

// largeStore is a job cache of 24 records naming 20,000 nodes each, reached
// and delivered, of which one in eight queues for a tenth of its nodes, as a
// ping with the queue policy does whose relay was down. It returns the cache,
// the bytes of job.json in it, and how many nodes are queued.
func largeStore(t *testing.T) (*job.Cache, int64, int) {
	t.Helper()
	const records, nodes = 24, 20000
	cache, err := job.OpenCache(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, nodes)
	for i := range names {
		names[i] = fmt.Sprintf("r1-%05d.simfleet", i+1)
	}
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	queued := 0
	for i := 0; i < records; i++ {
		j := &job.Job{JID: job.NewID(at.Add(time.Duration(i) * time.Second)), Fun: "test.ping", Nonce: "n",
			Created: at, Expires: at.Add(QueuedTTL), State: job.Dispatched, Nodes: names, Delivered: names}
		if i%8 == 0 {
			j.Offline, j.Queued = job.Queue, names[:nodes/10]
			queued = nodes / 10
		}
		if err := cache.Put(j); err != nil {
			t.Fatal(err)
		}
	}
	var onDisk int64
	_ = filepath.Walk(cache.Dir(), func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Name() == "job.json" {
			onDisk += info.Size()
		}
		return nil
	})
	return cache, onDisk, queued
}

// allocatedBy is what fn allocates, by the runtime's own count, which is
// exact where a peak sampled from another goroutine is not.
func allocatedBy(fn func()) int64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return int64(after.TotalAlloc - before.TotalAlloc)
}

// checkScanCost fails a scan of the store that allocated more than half as
// much again as the records it read. Reading a record costs about its size;
// decoding its node lists costs several times that, so a scan that decodes
// whole records is well past the bound (five times, measured, with List).
func checkScanCost(t *testing.T, what string, onDisk, allocated int64) {
	t.Helper()
	if allocated > onDisk*3/2 {
		t.Errorf("%s allocated %.1f MB for %.1f MB of job.json, %.1f times the records; it decodes them whole",
			what, float64(allocated)/1e6, float64(onDisk)/1e6, float64(allocated)/float64(onDisk))
	}
	t.Logf("%s: %.1f MB of job.json, %.1f MB allocated", what, float64(onDisk)/1e6, float64(allocated)/1e6)
}

// **Settling expired jobs reads summaries.** Settle runs every minute and
// read the newest 500 records whole through List, to look at their state
// and expiry (DIVERGENCE 5.808.16). Nothing in this store has expired, so
// nothing should be read whole.
func TestSettlingJobsDoesNotDecodeWholeRecords(t *testing.T) {
	cache, onDisk, _ := largeStore(t)
	s := &Server{Jobs: cache, Now: func() time.Time { return time.Date(2026, 12, 15, 12, 30, 0, 0, time.UTC) }}
	allocated := allocatedBy(func() {
		if _, err := s.Settle(); err != nil {
			t.Fatal(err)
		}
	})
	checkScanCost(t, "settling expired jobs", onDisk, allocated)
}
