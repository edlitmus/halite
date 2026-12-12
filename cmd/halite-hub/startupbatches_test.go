package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edlitmus/halite/internal/job"
	hlog "github.com/edlitmus/halite/internal/log"
)

// A hub that starts with a job still `batching` names it, with the command
// that carries it on, and says nothing of a job that finished or expired
// (issue 1017, DIVERGENCE 5.825).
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
	for _, unwanted := range []string{"000002", "000003"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("a job that is not batching and live was named (%s): %s", unwanted, out)
		}
	}
}
