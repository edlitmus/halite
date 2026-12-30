package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/transport"
)

// A runner that panics is a failed run, not a record that stays running.
//
// `net/http` recovers a handler's panic for the request and for nothing else.
// CallRunner had already written the `new` event and a job record in the state
// `dispatched`; with the panic nothing wrote a `ret` event or a return, so the
// record was listed as running for ever and the caller got a dropped
// connection. DIVERGENCE 5.527.
func TestAPanickingRunnerIsAFailedRunAndItsJobIsClosed(t *testing.T) {
	l := newLab(t).withJobs(t).withEvents(t)
	l.server.runners().Add(RunnerModule{
		Reach: ReachHub,
		Sig:   runnerSig("test", "boom", "Panic.", "19.2", runnerOpt("x", signature.String, "", "unused")),
		Fn:    func(c *RunnerContext) (any, error) { panic("boom") },
	})
	op := l.operator(t, "ed")

	res, err := op.Runner(context.Background(), transport.RunnerRequest{Fun: "test.boom"})
	if err != nil {
		t.Fatalf("the caller was given an error and not a result: %v", err)
	}
	if res.Success || res.Error == "" {
		t.Errorf("a panic was reported as success=%v error=%q", res.Success, res.Error)
	}
	// The stack goes to the hub's log and nowhere else: the caller is told
	// the log has it. Code scanning reads the logger's io.Writer as one
	// that could be an HTTP response (go/stack-trace-exposure, alerts 64
	// and 65); this is what holds that it is not.
	if strings.Contains(res.Error, "goroutine ") || strings.Contains(res.Error, "runtime/debug") {
		t.Errorf("the caller was given the panic's stack: %q", res.Error)
	}

	jobs, err := l.server.Jobs.List(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("%d jobs recorded", len(jobs))
	}
	if jobs[0].State == job.Dispatched {
		t.Errorf("the job of a runner that panicked is still %q", jobs[0].State)
	}
	events := readEvents(t, op, []string{"halostat/run/*/ret"})
	if len(events) != 1 || events[0].Data["success"] != false {
		t.Errorf("the `ret` event of the panicked run: %v", events)
	}
	if b, _ := json.Marshal(events); bytes.Contains(b, []byte("goroutine ")) {
		t.Errorf("the `ret` event carries the panic's stack: %s", b)
	}
}
