package hub

import (
	"context"
	"testing"

	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/transport"
)

// A runner call reaches the targets of the rules that accept its
// arguments, not of every rule granting the runner. carol's db* rule
// denies pillarenv and her web* rule does not; the web* rule authorized
// a call naming db1 with pillarenv, and the scope took db* from the
// other rule, so she read db1's pillar with the keyword her db* rule
// forbids (finding 52 of the 2026-12-10 audit, DIVERGENCE 5.913).
func TestARunnerCallReachesOnlyWhatTheRulesAcceptingItCover(t *testing.T) {
	l := newLab(t).withJobs(t)
	p, _, err := policy.Load([]byte(`
roles:
  reader:
    - target: 'db*.example'
      runners: ['pillar.show_pillar']
      args:
        'pillar.show_pillar':
          deny_kwargs: ['pillarenv']
    - target: 'web*.example'
      runners: ['pillar.show_pillar']
bindings:
  - principal: 'cert:CN=carol'
    roles: ['reader']
`), "call-scope.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(p)
	l.server.Policy = p
	l.enrolled(t, "web1.example")
	l.enrolled(t, "db1.example")
	carol := l.operator(t, "carol")

	call := func(node string, kwarg map[string]any) error {
		_, err := carol.Runner(context.Background(), transport.RunnerRequest{
			Fun: "pillar.show_pillar", Arg: []string{node}, Kwarg: kwarg,
		})
		return err
	}
	if err := call("db1.example", map[string]any{"pillarenv": "base"}); err == nil {
		t.Error("a call with a keyword the db* rule denies read db1's pillar")
	} else {
		t.Logf("refused: %v", err)
	}
	if err := call("db1.example", nil); err != nil {
		t.Errorf("a call the db* rule accepts was refused db1: %v", err)
	}
	if err := call("web1.example", map[string]any{"pillarenv": "base"}); err != nil {
		t.Errorf("a call the web* rule accepts was refused web1: %v", err)
	}
}
