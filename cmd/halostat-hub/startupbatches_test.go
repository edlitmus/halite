package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/job"
	hlog "github.com/halostat/halostat/internal/log"
)

// A hub that starts with a job still `batching` names it, with the command
// that carries it on, and says nothing of a job that finished or expired
// (issue 1017, DIVERGENCE 5.826).
func TestAHubStartingWithABatchLeftBatchingNamesIt(t *testing.T) {
	cache, err := job.OpenCache(filepath.Join(t.TempDir(), "jobs"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	put := func(jid string, state job.State, expires time.Time) {
		t.Helper()
		j := &job.Job{JID: job.ID(jid), Fun: "state.apply", State: state, Created: now.Add(-time.Hour),
			Expires: expires, Nodes: []string{"web1", "web2", "web3"}, Delivered: []string{"web1"}}
		if err := cache.Put(j); err != nil {
			t.Fatal(err)
		}
	}
	put(now.Add(-3*time.Hour).UTC().Format("20060102T150405")+"000001", job.Batching, now.Add(time.Hour))
	put(now.Add(-2*time.Hour).UTC().Format("20060102T150405")+"000002", job.Complete, now.Add(time.Hour))
	put(now.Add(-1*time.Hour).UTC().Format("20060102T150405")+"000003", job.Batching, now.Add(-time.Minute))

	var logged bytes.Buffer
	logger, err := hlog.New(hlog.Options{Level: hlog.Info, Format: hlog.JSON, Stderr: &logged})
	if err != nil {
		t.Fatal(err)
	}
	warnOfBatchesLeftBatching(logger, cache, now)

	out := logged.String()
	if want := now.Add(-3*time.Hour).UTC().Format("20060102T150405") + "000001"; !strings.Contains(out, want) ||
		!strings.Contains(out, "jobs resume "+want) {
		t.Errorf("the batching job is not named with its resume command: %s", out)
	}
	// The counts come from the batch's whole record, read for it alone once a
	// summary has found it (DIVERGENCE 5.808.16).
	if !strings.Contains(out, `"delivered":1`) || !strings.Contains(out, `"nodes":3`) {
		t.Errorf("the batching job's counts are not its record's (1 delivered of 3): %s", out)
	}
	for _, unwanted := range []string{"000002", "000003"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("a job that is not batching and live was named (%s): %s", unwanted, out)
		}
	}
}

// **Looking for batches at a start reads summaries.** It ran through List,
// which decoded every record whole, node lists and all, at every start; on
// FreeBSD it was a third of what a start allocated (DIVERGENCE 5.808.16).
// Twenty-four records naming 20,000 nodes each, one of them left batching.
func TestLookingForBatchesAtAStartDoesNotDecodeWholeRecords(t *testing.T) {
	cache, err := job.OpenCache(filepath.Join(t.TempDir(), "jobs"))
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 20000)
	for i := range names {
		names[i] = fmt.Sprintf("r1-%05d.simfleet", i+1)
	}
	now := time.Now()
	for i := 0; i < 24; i++ {
		j := &job.Job{JID: job.NewID(now.Add(-time.Hour + time.Duration(i)*time.Second)), Fun: "test.ping", Nonce: "n",
			State: job.Complete, Created: now.Add(-time.Hour), Expires: now.Add(time.Hour), Nodes: names, Delivered: names}
		if i == 5 {
			j.State = job.Batching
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
	var logged bytes.Buffer
	logger, err := hlog.New(hlog.Options{Level: hlog.Info, Format: hlog.JSON, Stderr: &logged})
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	warnOfBatchesLeftBatching(logger, cache, now)
	runtime.ReadMemStats(&after)
	allocated := int64(after.TotalAlloc - before.TotalAlloc)
	if !strings.Contains(logged.String(), `"nodes":20000`) {
		t.Fatalf("the batch left batching was not reported with its counts: %s", logged.String())
	}
	// One record read whole, for the batch it reports, and the rest as
	// summaries: about the store once, and a record's decoding more.
	if allocated > onDisk*3/2 {
		t.Errorf("looking for batches allocated %.1f MB for %.1f MB of job.json, %.1f times the records; it decodes them whole",
			float64(allocated)/1e6, float64(onDisk)/1e6, float64(allocated)/float64(onDisk))
	}
	t.Logf("%.1f MB of job.json, %.1f MB allocated", float64(onDisk)/1e6, float64(allocated)/1e6)
}
