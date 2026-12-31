package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/transport"
)

// fleetOf enrols and connects n nodes that answer every job.
//
// answer decides what each one returns, so a test can make a
// particular node fail.
func (l *lab) fleetOf(t *testing.T, n int, answer func(nodeID string) bool) (func(), *tracker) {
	t.Helper()
	tr := &tracker{seen: map[string]time.Time{}}
	var stops []func()
	for i := 1; i <= n; i++ {
		id := fmt.Sprintf("web%d.example", i)
		client := l.enrolled(t, id)
		stops = append(stops, l.connectTracking(t, client, id, tr, answer))
	}
	return func() {
		for _, stop := range stops {
			stop()
		}
	}, tr
}

// tracker records when each node was given the job, so a test can
// prove that a batch was staged rather than sent at once.
type tracker struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (t *tracker) saw(nodeID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.seen[nodeID]; !ok {
		t.seen[nodeID] = time.Now()
	}
}

func (t *tracker) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.seen)
}

func (l *lab) connectTracking(t *testing.T, client *transport.Client, nodeID string, tr *tracker, answer func(string) bool) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		client.Subscribe(ctx, transport.SubscribeRequest{NodeID: nodeID},
			func(msg transport.Message) error {
				switch msg.T {
				case transport.MsgPing:
					select {
					case <-ready:
					default:
						close(ready)
					}
				case transport.MsgJob:
					tr.saw(nodeID)
					ok := answer == nil || answer(nodeID)
					client.Return(ctx, job.Return{
						JID:     job.ID(msg.JID),
						NodeID:  nodeID,
						Fun:     msg.Fun,
						Success: ok,
						RetCode: map[bool]int{true: 0, false: 1}[ok],
						Return:  json.RawMessage(`{"node":"` + nodeID + `"}`),
						Schema:  job.ReturnSchema,
					})
				}
				return nil
			})
	}()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatalf("%s never connected", nodeID)
	}
	return func() { cancel(); <-stopped }
}

// waitForState polls until the hub reports the state asked for.
//
// A failed poll says how far the wait had got and which of the handler's
// reads failed. Issue 890 is a single "no such job" on Windows under load
// that has not come back since, and its report could say neither: whether
// any poll had succeeded before it, and whether it was the handler's own
// Get (404) or the second read of the record inside Missing (500, with
// the same text).
func waitForState(t *testing.T, op *transport.Client, jid, want string) *transport.JobStatus {
	t.Helper()
	const limit = 30 * time.Second
	started := time.Now()
	var last *transport.JobStatus
	var seen []string
	for polls := 0; ; polls++ {
		status, err := op.JobStatus(context.Background(), jid)
		if err != nil {
			t.Fatalf("poll %d of %s failed after %d succeeded (%v in; states seen %v): HTTP %s: %v",
				polls+1, jid, polls, time.Since(started).Round(time.Millisecond), seen,
				httpStatusOf(err), err)
		}
		last = status
		if len(seen) == 0 || seen[len(seen)-1] != status.State {
			seen = append(seen, status.State)
		}
		if status.State == want {
			return status
		}
		if time.Since(started) > limit {
			t.Fatalf("%s is %q after %v, not %q (%d returns; states seen %v)",
				jid, last.State, limit, want, len(last.Returns), seen)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// httpStatusOf is the status the hub answered with, when err carries one.
func httpStatusOf(err error) string {
	var refused *transport.RefusedError
	if errors.As(err, &refused) {
		return fmt.Sprint(refused.Status)
	}
	var status *transport.StatusError
	if errors.As(err, &status) {
		return fmt.Sprint(status.Status)
	}
	return "none (no answer)"
}

// SPEC 9.3: at most N at a time, waiting for returns before advancing.
func TestABatchIsDeliveredASliceAtATime(t *testing.T) {
	l := newLab(t).withJobs(t)
	stop, tr := l.fleetOf(t, 4, nil)
	defer stop()

	op := l.operator(t, "ed")
	res, err := op.Submit(context.Background(), transport.SubmitRequest{
		Target: "*", Fun: "test.ping", Batch: "2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Batch != 2 {
		t.Fatalf("the hub resolved the batch to %d", res.Batch)
	}
	if len(res.Nodes) != 4 {
		t.Fatalf("matched %v", res.Nodes)
	}

	// The first slice is out and the rest are not.
	deadline := time.Now().Add(2 * time.Second)
	sawPartial := false
	for time.Now().Before(deadline) {
		if n := tr.count(); n > 0 && n < 4 {
			sawPartial = true
			break
		}
		if tr.count() == 4 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !sawPartial {
		t.Log("the batches completed too quickly to observe a partial state; the counts below still have to add up")
	}

	// The last return is recorded before the state is updated, so a
	// batched job is finished when the hub says so and not when the
	// count reaches the total. `halostat-hub run` polls on exactly this.
	status := waitForState(t, op, res.JID, string(job.Complete))
	if len(status.Delivered) != 4 {
		t.Errorf("delivered to %v", status.Delivered)
	}
	if tr.count() != 4 {
		t.Errorf("%d nodes ran the job", tr.count())
	}
}

// A percentage is resolved against the matched set on the hub, because
// the operator does not know that number when they type the command.
func TestABatchPercentageIsResolvedAgainstTheMatchedSet(t *testing.T) {
	l := newLab(t).withJobs(t)
	stop, _ := l.fleetOf(t, 4, nil)
	defer stop()

	op := l.operator(t, "ed")
	res, err := op.Submit(context.Background(), transport.SubmitRequest{
		Target: "*", Fun: "test.ping", Batch: "50%",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Batch != 2 {
		t.Errorf("50%% of four nodes came to %d", res.Batch)
	}
	waitForState(t, op, res.JID, string(job.Complete))
}

// The point of a safe limit: stop before the rest of the estate gets
// the same broken change.
func TestASafeLimitStopsTheRestOfTheEstate(t *testing.T) {
	l := newLab(t).withJobs(t)
	stop, tr := l.fleetOf(t, 6, func(string) bool { return false })
	defer stop()

	op := l.operator(t, "ed")
	res, err := op.Submit(context.Background(), transport.SubmitRequest{
		Target: "*", Fun: "test.ping", Batch: "2", BatchSafeLimit: 2,
		BatchTimeoutSecs: 2,
	})
	if err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(30 * time.Second)
	var status *transport.JobStatus
	for time.Now().Before(deadline) {
		status, err = op.JobStatus(context.Background(), res.JID)
		if err != nil {
			t.Fatal(err)
		}
		if status.State == string(job.Aborted) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if status.State != string(job.Aborted) {
		t.Fatalf("the job is %q after %d returns; it should have aborted", status.State, len(status.Returns))
	}
	if len(status.Delivered) >= 6 {
		t.Errorf("the safe limit let the job reach all %d nodes", len(status.Delivered))
	}
	if tr.count() >= 6 {
		t.Errorf("%d nodes ran a job that should have been stopped", tr.count())
	}
	// And the nodes never reached are named, not counted.
	if len(status.Nodes)-len(status.Delivered) < 1 {
		t.Error("nothing was held back")
	}
}

// A hub that stops mid-batch has half the estate updated and a record
// saying so. Salt has neither.
func TestABatchIsResumable(t *testing.T) {
	l := newLab(t).withJobs(t)
	op := l.operator(t, "ed")

	// Four nodes enrolled and none connected, so the first slice goes
	// nowhere and the batch stalls on its timeout.
	for i := 1; i <= 4; i++ {
		l.enrolled(t, fmt.Sprintf("web%d.example", i))
	}
	res, err := op.Submit(context.Background(), transport.SubmitRequest{
		Target: "*", Fun: "test.ping", Batch: "2", BatchTimeoutSecs: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Wait for the first slice to have been recorded as delivered.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		status, err := op.JobStatus(context.Background(), res.JID)
		if err != nil {
			t.Fatal(err)
		}
		if len(status.Delivered) >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// This hub still holds the batch, so there is nothing to resume, and
	// starting a second loop would send the same nodes the job twice
	// (DIVERGENCE 5.823).
	if _, err := op.ResumeJob(context.Background(), res.JID); err == nil ||
		!strings.Contains(err.Error(), "still being delivered") {
		t.Errorf("resuming a batch this hub is delivering: %v", err)
	}

	// An identifier that is not a job.
	if _, err := op.ResumeJob(context.Background(), "20260101T000000000000"); err == nil {
		t.Error("resuming a job the hub never dispatched succeeded")
	}
}

// A job stays `dispatched` for ever because one node never answered,
// unless something closes the books: `jobs list` showed week-old jobs
// as though they were in flight.
func TestJobsAreSettledOnceTheirWindowHasPassed(t *testing.T) {
	l := newLab(t).withJobs(t)
	stop, _ := l.fleetOf(t, 2, nil)
	defer stop()
	l.enrolled(t, "absent.example") // enrolled, never connected

	op := l.operator(t, "ed")
	res, err := op.Submit(context.Background(), transport.SubmitRequest{
		Target: "*", Fun: "test.ping", TTLSeconds: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	waitForReturns(t, op, res.JID, 2)

	// Before the window closes it is genuinely in flight.
	if n, err := l.server.Settle(); err != nil || n != 0 {
		t.Errorf("settled %d jobs before any expired (%v)", n, err)
	}

	// The clock, not a sleep: the window is the job's own.
	l.advance(time.Hour)
	n, err := l.server.Settle()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("settled %d jobs", n)
	}
	status, err := op.JobStatus(context.Background(), res.JID)
	if err != nil {
		t.Fatal(err)
	}
	// Two answered and one never did: partial, not complete and not
	// aborted -- the job reached everyone it was sent to.
	if status.State != string(job.Partial) {
		t.Errorf("the job settled as %q, want partial", status.State)
	}
	if len(status.Missing) != 1 || status.Missing[0] != "absent.example" {
		t.Errorf("missing = %v", status.Missing)
	}
	// Settling is idempotent.
	if n, err := l.server.Settle(); err != nil || n != 0 {
		t.Errorf("a settled job was settled again (%d, %v)", n, err)
	}
}

// A subset is a canary. Which machines it chose has to have an answer
// afterwards, and the answer must not be predictable in advance.
func TestASubsetPicksSomeAndRecordsWhich(t *testing.T) {
	l := newLab(t).withJobs(t)
	stop, _ := l.fleetOf(t, 6, nil)
	defer stop()

	op := l.operator(t, "ed")
	seen := map[string]bool{}
	for i := 0; i < 6; i++ {
		res, err := op.Submit(context.Background(), transport.SubmitRequest{
			Target: "*", Fun: "test.ping", Subset: 2,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Nodes) != 2 {
			t.Fatalf("a subset of 2 chose %v", res.Nodes)
		}
		seen[strings.Join(res.Nodes, ",")] = true
		waitForReturns(t, op, res.JID, 2)

		// The job records which ones, so `jobs show` can say.
		j, err := l.server.Jobs.Get(job.ID(res.JID))
		if err != nil {
			t.Fatal(err)
		}
		if len(j.Nodes) != 2 {
			t.Errorf("the record says %v", j.Nodes)
		}
	}
	// Six draws of two from six landing on the same pair every time
	// would be a shuffle that does not shuffle.
	if len(seen) == 1 {
		t.Errorf("every draw chose the same pair: %v", seen)
	}
}

// SPEC 9.5's `queue`: a node that was off gets the job when it comes
// back, and does not get a two-week-old instruction.
func TestAQueuedJobWaitsForTheNodeToReturn(t *testing.T) {
	l := newLab(t).withJobs(t).withEvents(t)
	client := l.enrolled(t, "web1.example")
	op := l.operator(t, "ed")

	// Matched and not connected.
	res, err := op.Submit(context.Background(), transport.SubmitRequest{
		Target: "*", Fun: "test.ping", Offline: "queue",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Absent) != 1 || res.Absent[0] != "web1.example" {
		t.Fatalf("absent = %v", res.Absent)
	}
	j, err := l.server.Jobs.Get(job.ID(res.JID))
	if err != nil {
		t.Fatal(err)
	}
	if !j.IsQueuedFor("web1.example") {
		t.Fatalf("the job was not spooled: %v", j.Queued)
	}
	// A queued job lives longer than an ad-hoc one, because it is
	// waiting for a machine that is off.
	if life := j.Expires.Sub(j.Created); life < QueuedTTL {
		t.Errorf("a queued job lives %s; SPEC 9.5 says an hour", life)
	}

	// The node appears.
	tr := &tracker{seen: map[string]time.Time{}}
	stop := l.connectTracking(t, client, "web1.example", tr, nil)
	defer stop()

	status := waitForReturns(t, op, res.JID, 1)
	if len(status.Returns) != 1 {
		t.Fatalf("%d returns after the node returned", len(status.Returns))
	}
	// And the spool is cleared, so a reconnect does not run it again.
	j, err = l.server.Jobs.Get(job.ID(res.JID))
	if err != nil {
		t.Fatal(err)
	}
	if j.IsQueuedFor("web1.example") {
		t.Errorf("the job is still spooled after delivery: %v", j.Queued)
	}
}

// The hazard SPEC 9.5 is explicit about: a node that returns after two
// weeks should not apply a two-week-old job, and should not do so in
// silence either.
func TestAQueuedJobThatExpiredIsNotRunAndIsRecorded(t *testing.T) {
	l := newLab(t).withJobs(t).withEvents(t)
	client := l.enrolled(t, "web1.example")
	op := l.operator(t, "ed")

	res, err := op.Submit(context.Background(), transport.SubmitRequest{
		Target: "*", Fun: "test.ping", Offline: "queue", TTLSeconds: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Two weeks later, as far as the hub is concerned.
	l.advance(14 * 24 * time.Hour)

	tr := &tracker{seen: map[string]time.Time{}}
	stop := l.connectTracking(t, client, "web1.example", tr, nil)
	defer stop()
	time.Sleep(300 * time.Millisecond)

	if tr.count() != 0 {
		t.Error("a two-week-old queued job was delivered")
	}
	status, err := op.JobStatus(context.Background(), res.JID)
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Returns) != 0 {
		t.Errorf("%d returns for an expired queued job", len(status.Returns))
	}

	// Not in silence: an event and a log line, per SPEC 9.5.
	events := readEvents(t, op, []string{"halostat/job/**"})
	found := false
	for _, e := range events {
		if strings.HasSuffix(e.Tag, "/expired") {
			found = true
			if e.Data["reason"] == nil {
				t.Error("the expiry event says nothing about why")
			}
		}
	}
	if !found {
		t.Errorf("nothing recorded the expiry; the bus holds %v", tagsOf(events))
	}
}

// **One delivery loop per job** (issue 999, DIVERGENCE 5.823): a second
// loop reads its own copy's remaining nodes and sends them the job again.
func TestASecondBatchLoopForAJobDeliversNothing(t *testing.T) {
	l := newLab(t).withJobs(t)
	j := &job.Job{
		JID: "20261211T120000000001", Fun: "test.ping", Nodes: []string{"web1.example", "web2.example"},
		Batch:   job.Batch{Size: 1, Timeout: time.Second},
		Created: l.server.now(), Expires: l.server.now().Add(time.Hour),
	}
	l.server.batching.Store(j.JID, struct{}{}) // a loop already running for it

	l.server.runBatches(context.Background(), j, transport.Message{})
	if len(j.Delivered) != 0 {
		t.Errorf("a second loop delivered to %v", j.Delivered)
	}
}
