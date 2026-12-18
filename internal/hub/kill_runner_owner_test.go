package hub

import (
	"context"
	"strings"
	"testing"

	"github.com/edlitmus/halite/internal/job"
	"github.com/edlitmus/halite/internal/policy"
)

// A runner call is stopped by its own caller, or by one whose runner scope
// is '*', and nobody else holding the runner: any holder could mark
// another operator's call aborted and learn which JIDs exist (finding 109
// of the 2026-12-10 audit, DIVERGENCE 5.954).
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
bindings:
  - principal: 'cert:CN=rita'
    roles: ['webrunner']
  - principal: 'cert:CN=sam'
    roles: ['webrunner']
  - principal: 'cert:CN=ada'
    roles: ['allrunner']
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
	if _, err := l.operator(t, "ada").KillJob(ctx, "20261101T000000000013"); err != nil {
		t.Errorf("a runner scope of '*' could not stop another's call: %v", err)
	}
}
