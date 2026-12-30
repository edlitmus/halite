package policy

import (
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/builtin"
)

// allow_env and deny_env judge a job's `pillarenv` keyword as they judge
// its environment. A role allowed only `base` ran
// `state.apply pillarenv=prod` and rendered with prod's pillar (finding
// 51 of the 2026-12-10 audit, DIVERGENCE 5.914).
func TestAllowEnvJudgesTheJobsPillarEnvironment(t *testing.T) {
	p, _, err := Load([]byte(`
roles:
  basic:
    - target: '*'
      functions: ['state.*']
      args:
        'state.apply':
          allow_env: ['base']
  notprod:
    - target: '*'
      functions: ['state.*']
      args:
        'state.apply':
          deny_env: ['prod']
bindings:
  - principal: 'cert:CN=basic'
    roles: ['basic']
  - principal: 'cert:CN=notprod'
    roles: ['notprod']
`), "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	reg := builtin.New()
	p.UseCatalog(reg.Exec.Signatures(), reg.States.Signatures())

	job := func(principal, env string, pillarenv any) Request {
		r := Request{Principal: principal, Target: "web1", Fun: "state.apply", Env: env}
		if pillarenv != nil {
			r.Kwarg = map[string]any{"pillarenv": pillarenv}
		}
		return r
	}
	cases := []struct {
		name  string
		req   Request
		allow bool
	}{
		{"another pillar environment, no env named", job("cert:CN=basic", "", "prod"), false},
		{"another pillar environment, in an allowed env", job("cert:CN=basic", "base", "prod"), false},
		{"another pillar environment, by the state family", Request{Principal: "cert:CN=basic", Target: "web1",
			Fun: "state.sls", Arg: []string{"web"}, Kwarg: map[string]any{"pillarenv": "prod"}}, false},
		{"a pillarenv that is not a string", job("cert:CN=basic", "", 7), false},
		{"a denied pillar environment", job("cert:CN=notprod", "", "prod"), false},
		{"the allowed pillar environment", job("cert:CN=basic", "", "base"), true},
		{"an empty pillarenv", job("cert:CN=basic", "", ""), true},
		{"no pillarenv", job("cert:CN=basic", "", nil), true},
		{"a pillar environment the deny list does not name", job("cert:CN=notprod", "", "dev"), true},
	}
	for _, c := range cases {
		d := p.Authorize(c.req)
		if d.Allowed != c.allow {
			t.Errorf("%s: allowed=%v, want %v (%s)", c.name, d.Allowed, c.allow, d.Reason)
		}
		if !c.allow && !strings.Contains(d.Reason, "pillar") {
			t.Errorf("%s: the refusal does not say it was the pillar environment: %s", c.name, d.Reason)
		}
	}
}
