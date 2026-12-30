package relay

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/transport"
)

// countReads makes r's job reads go through the store, counted.
func countReads(r *Relay) *atomic.Int64 {
	var n atomic.Int64
	r.getJobFn = func(id job.ID) (*job.Job, error) {
		n.Add(1)
		return r.opts.Server.Jobs.Get(id)
	}
	return &n
}

// A return for a job this relay forwarded is checked without reading the
// job's record.
//
// The check read and decoded the record for every return, and the record
// names every node the job went to: through a relay of 25,000 nodes on
// AWS, one ping decoded a list of 25,000 names 25,000 times, 77% of the
// relay's CPU, and returns came back at p95 10.5 to 11.7 s (DIVERGENCE
// 5.778). Recording the job is where the relay learns it forwarded it.
func TestAReturnForAForwardedJobIsCheckedWithoutReadingTheRecord(t *testing.T) {
	r := relayForTest(t)
	reads := countReads(r)
	jid := "20260826T150532427456"
	if err := r.dispatch(transport.Message{
		T: transport.MsgJob, JID: jid, Fun: "test.ping", Node: "web1.example",
		Expires: time.Date(2026, 8, 26, 13, 0, 0, 0, time.UTC).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1000; i++ {
		if !r.forwarded(job.ID(jid)) {
			t.Fatal("a job this relay forwarded is not recognised as forwarded")
		}
	}
	if n := reads.Load(); n != 0 {
		t.Errorf("1,000 returns for a job this relay recorded read its record %d times; want 0", n)
	}
}

// A relay that restarted has no memory of what it forwarded, and a burst
// of returns then arrives at once for the same job. They read its record
// once between them, not once each.
func TestABurstOfReturnsAfterARestartReadsTheRecordOnce(t *testing.T) {
	r := relayForTest(t)
	jid := job.ID("20260826T150532427456")
	if err := r.opts.Server.Jobs.Put(&job.Job{
		JID: jid, Fun: "test.ping", Nodes: []string{"web1.example"},
		Submitter: r.submitter(), Expires: time.Date(2026, 8, 26, 13, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}
	reads := countReads(r)
	var wg sync.WaitGroup
	var refused atomic.Int64
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !r.forwarded(jid) {
				refused.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := refused.Load(); n != 0 {
		t.Errorf("%d of 200 returns for a forwarded job were not recognised", n)
	}
	if n := reads.Load(); n != 1 {
		t.Errorf("200 returns at once read the record %d times; want 1", n)
	}
}

// A job submitted to the relay directly is remembered as not forwarded,
// and a job whose record is not there yet is not remembered at all: the
// record may be written a moment later, and a remembered "no" would then
// refuse every return for it until it expired.
func TestAJobWithNoRecordYetIsNotRememberedAsNotForwarded(t *testing.T) {
	r := relayForTest(t)
	jid := job.ID("20260826T150532427456")
	if r.forwarded(jid) {
		t.Fatal("a job with no record was taken as forwarded")
	}
	if err := r.opts.Server.Jobs.Put(&job.Job{
		JID: jid, Fun: "test.ping", Nodes: []string{"web1.example"},
		Submitter: r.submitter(), Expires: time.Date(2026, 8, 26, 13, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}
	if !r.forwarded(jid) {
		t.Error("a job recorded after its first return was refused is still refused")
	}

	local := job.ID("20260826T150532999999")
	if err := r.opts.Server.Jobs.Put(&job.Job{
		JID: local, Fun: "test.ping", Nodes: []string{"web1.example"},
		Submitter: "cert:CN=ed", Expires: time.Date(2026, 8, 26, 13, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}
	reads := countReads(r)
	for i := 0; i < 3; i++ {
		if r.forwarded(local) {
			t.Fatal("a job submitted to the relay was taken as forwarded")
		}
	}
	if n := reads.Load(); n != 1 {
		t.Errorf("three returns for a local job read its record %d times; want 1", n)
	}
}

// What is kept for a job goes when the job expires, so a relay that runs
// for months does not keep every job ID it ever saw; and a store that
// fails is not taken as an answer.
func TestAJobsOriginIsForgottenWhenItExpires(t *testing.T) {
	r := relayForTest(t)
	now := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
	r.opts.Now = func() time.Time { return now }
	jid := job.ID("20260826T150532427456")
	r.remember(jid, true, now.Add(time.Minute))
	r.getJobFn = func(job.ID) (*job.Job, error) { return nil, errors.New("the store failed") }
	if !r.forwarded(jid) {
		t.Fatal("a remembered job was not recognised before it expired")
	}
	now = now.Add(2 * time.Minute)
	if r.forwarded(jid) {
		t.Error("a job past its expiry was still answered from memory")
	}

	for i := 0; i < maxOrigins+10; i++ {
		r.remember(job.ID(time.Unix(int64(i), 0).UTC().Format("20060102T150405")+"000000"), true, now.Add(time.Hour))
	}
	if n := len(r.origin); n > maxOrigins {
		t.Errorf("%d job IDs are kept; the bound is %d", n, maxOrigins)
	}
}
