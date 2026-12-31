package hub

import (
	"context"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/transport"
)

// A runner call is stopped by its own caller, or by one whose runner scope
// is '*', and nobody else holding the runner: any holder could mark
// another operator's call aborted and learn which JIDs exist (finding 109
// of the 2026-12-10 audit, DIVERGENCE 5.974).
func TestOnlyItsCallerOrAFullScopeStopsARunnerCall(t *testing.T) {
	l := newLab(t).withJobs(t).withEvents(t)
	loaded, _, err := policy.Load([]byte(`
roles:
  webrunner:
    - target: 'web*'
      runners: ['pillar.show_pillar']
  allrunner:
    - target: '*'
      runners: ['pillar.show_pillar']
  api-service:
    - target: '*'
      runners: ['pillar.show_pillar']
      act_for: ['local:*']
bindings:
  - principal: 'cert:CN=rita'
    roles: ['webrunner']
  - principal: 'cert:CN=sam'
    roles: ['webrunner']
  - principal: 'cert:CN=ada'
    roles: ['allrunner']
  - principal: 'cert:CN=api'
    roles: ['api-service']
`), "kill-runner-owner.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)
	l.server.Policy = loaded
	record := func(jid, principal string) {
		l.server.recordRunnerJob(job.ID(jid), RunnerCall{Principal: principal, Fun: "pillar.show_pillar"}, l.server.now())
	}
	record("20261101T000000000011", "cert:CN=sam")
	record("20261101T000000000012", "cert:CN=rita")
	record("20261101T000000000013", "cert:CN=sam")
	ctx := context.Background()

	_, err = l.operator(t, "rita").KillJob(ctx, "20261101T000000000011")
	if err == nil || !strings.Contains(err.Error(), "no such job") {
		t.Errorf("a scoped runner holder stopping another's call got %v, want not found", err)
	}
	if j, _ := l.server.Jobs.Get("20261101T000000000011"); j.State == job.Aborted {
		t.Error("another operator's runner call was marked aborted")
	}
	if _, err := l.operator(t, "rita").KillJob(ctx, "20261101T000000000012"); err != nil {
		t.Errorf("rita could not stop her own call: %v", err)
	}
	// The API's scope is '*', but acting for an operator whose scope is
	// web* it may stop only that operator's calls: the narrower grant is
	// the one that counts.
	_, err = l.operator(t, "api").KillJobFor(ctx, "20261101T000000000013",
		&transport.Delegation{Principal: "local:rita", Roles: []string{"webrunner"}})
	if err == nil || !strings.Contains(err.Error(), "no such job") {
		t.Errorf("the API acting for a scoped operator stopping another's call got %v, want not found", err)
	}
	if _, err := l.operator(t, "ada").KillJob(ctx, "20261101T000000000013"); err != nil {
		t.Errorf("a runner scope of '*' could not stop another's call: %v", err)
	}
}
