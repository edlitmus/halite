package main

import (
	"time"

	"github.com/halostat/halostat/internal/job"
	hlog "github.com/halostat/halostat/internal/log"
)

// warnOfBatchesLeftBatching names every job the last hub left `batching`.
// Issue 1017, DIVERGENCE 5.826.
//
// A hub does not resume a batch by itself, deliberately: a job half sent
// should not carry on unattended after a restart nobody was watching. The
// price is that the batch stops with nodes never reached and the record
// still says `batching`, and the operator who started it is waiting on it.
// This says so, as the hub already does for an orchestration it finds
// running (5.819), and names the command that carries it on.
//
// A job past its expiry is left out, as `jobs active` leaves it out: the
// hub settles those on a timer and a resume would be refused anyway.
//
// A cache that cannot be read is a warning and not a failure to start. The
// hub is what an operator would use to look at the cache, and refusing to
// start over a diagnostic would take away the means of fixing it (the
// reasoning behind "a node that cannot boot cannot be fixed").
func warnOfBatchesLeftBatching(log *hlog.Logger, jobs *job.Cache, now time.Time) {
	// Summaries, not List: this runs at every start, and List decoded every
	// record whole, node lists and all (DIVERGENCE 5.808.16). A batch left
	// batching is rare, and only its record is read whole, for the counts.
	var left []job.ID
	if err := jobs.Summaries(0, func(j *job.Summary) bool {
		if j.State == job.Batching && !j.Expired(now) {
			left = append(left, j.JID)
		}
		return false
	}); err != nil {
		log.Warn("could not look for batches the last hub left batching", "error", err.Error())
		return
	}
	for _, id := range left {
		j, err := jobs.Get(id)
		if err != nil {
			log.Warn("could not look for batches the last hub left batching", "jid", string(id), "error", err.Error())
			continue
		}
		log.Warn("a batch was still being delivered when the last hub stopped, and does not resume by itself",
			"jid", string(j.JID), "fun", j.Fun,
			"delivered", len(j.Delivered), "nodes", len(j.Nodes),
			"next", "halostat-hub jobs resume "+string(j.JID)+"; jobs kill stops it")
	}
}
