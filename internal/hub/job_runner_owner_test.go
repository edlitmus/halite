package hub

import (
	"context"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/transport"
)

// A runner call read or stopped through /v1/jobs/{jid} is the caller's
// own, as jobs.lookup_jid has it, unless the caller's scope for that
// runner is everything. A caller granted runners against `web*` read
// another operator's runner calls and their returns (finding 80 of the
// 2026-12-10 audit, DIVERGENCE 5.911).
func TestAnotherCallersRunnerCallIsNotReadableByJID(t *testing.T) {
	l := newLab(t).withJobs(t)
	l.server.Policy = runnerScopePolicy(t)
	alice, ed := l.operator(t, "alice"), l.operator(t, "ed")
	ctx := context.Background()

	edsCall, err := ed.Runner(ctx, transport.RunnerRequest{Fun: "manage.status"})
	if err != nil {
		t.Fatal(err)
	}
	alicesCall, err := alice.Runner(ctx, transport.RunnerRequest{Fun: "manage.status"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := alice.JobStatus(ctx, edsCall.JID); err == nil {
		t.Error("a caller bound to web nodes read another operator's runner call")
	}
	if _, err := alice.JobStatus(ctx, alicesCall.JID); err != nil {
		t.Errorf("a caller could not read its own runner call: %v", err)
	}
	if _, err := ed.JobStatus(ctx, alicesCall.JID); err != nil {
		t.Errorf("a caller whose scope is everything could not read another's runner call: %v", err)
	}
	// The call has finished, so a kill that got as far as the job's state
	// would be refused as "already completed": the refusal has to come
	// first, and say nothing about the job.
	if _, err := alice.KillJob(ctx, edsCall.JID); err == nil || strings.Contains(err.Error(), "already completed") {
		t.Errorf("a caller bound to web nodes reached another operator's runner call to stop it: %v", err)
	}
}
