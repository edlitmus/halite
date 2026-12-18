package policy

import (
	"slices"
	"testing"
)

// A runner call reaches the targets of the rules that accept its
// arguments. A role granting pillar.show_pillar on db* with deny_kwargs
// and on web* with none was authorized by the web* rule and scoped by
// both, so a call with the denied keyword read db1's pillar (finding 52
// of the 2026-12-10 audit, DIVERGENCE 5.913).
func TestARunnerCallIsScopedByTheRulesThatAcceptItsArguments(t *testing.T) {
	p, _, err := Load([]byte(`
roles:
  reader:
    - target: 'db*'
      runners: ['pillar.show_pillar']
      args:
        'pillar.show_pillar':
          deny_kwargs: ['saltenv']
    - target: 'web*'
      runners: ['pillar.show_pillar']
bindings:
  - principal: 'cert:CN=carol'
    roles: ['reader']
`), "callscope.yaml")
	if err != nil {
		t.Fatal(err)
	}
	roles := p.RolesFor("cert:CN=carol")
	call := func(kwarg map[string]any) []string {
		return p.RunnerCallScope(roles, Request{
			Principal: "cert:CN=carol", Fun: "pillar.show_pillar", Runner: true,
			Arg: []string{"db1"}, Kwarg: kwarg,
		}).Targets
	}
	if got := call(map[string]any{"saltenv": "prod"}); !slices.Equal(got, []string{"web*"}) {
		t.Errorf("a call with a keyword the db* rule denies reaches %v", got)
	}
	if got := call(nil); !slices.Equal(got, []string{"db*", "web*"}) {
		t.Errorf("a call every rule accepts reaches %v", got)
	}
}
