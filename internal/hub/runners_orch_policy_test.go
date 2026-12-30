package hub

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/value"
)

// allow_mods has to judge the orchestration the runner will compile,
// not the positional arguments the request happened to carry. The
// runner binds `sls` by keyword as readily as by position, and splits
// it on commas, so a policy that read only the positional arguments
// allowed `halostat-hub orch run teardown.everything` -- which sends the
// name as a keyword -- to a role limited to `deploy.*`, and allowed
// `deploy.web,teardown.everything` as one positional argument because
// `deploy.*` matches the whole string. DIVERGENCE 5.321.
//
// This drives CallRunner, the path an operator, a reaction and the API
// all reach, against a tree that has both orchestrations, and checks
// what was compiled as well as what was decided: a refusal that said
// "denied" while the runner had run would be no better.
func TestAllowModsJudgesTheOrchestrationTheRunnerCompiles(t *testing.T) {
	step := func(id string) string {
		return id + ":\n  salt.function:\n    - name: test.ping\n    - tgt: '*'\n"
	}
	l := orchLab(t, map[string]string{
		"deploy/web.sls":          step("deploy_web"),
		"teardown/everything.sls": step("teardown_everything"),
	})

	loaded, _, err := policy.Load([]byte(`
roles:
  deployer:
    - runners: ['state.orchestrate', 'state.orch', 'state.orchestrate_show_sls']
      args:
        'state.orchestrate':
          allow_mods: ['deploy.*']
        'state.orch':
          allow_mods: ['deploy.*']
        'state.orchestrate_show_sls':
          allow_mods: ['deploy.*']
bindings:
  - principal: 'cert:CN=ci-pipeline'
    roles: ['deployer']
`), "orch-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)
	l.server.Policy = loaded

	cases := []struct {
		name      string
		arg       []string
		kwarg     map[string]any
		wantAllow bool
	}{
		{"an allowed name by position", []string{"deploy.web"}, nil, true},
		// What `halostat-hub orch run deploy.web` sends.
		{"an allowed name by keyword", nil, map[string]any{"sls": "deploy.web"}, true},
		{"a refused name by position", []string{"teardown.everything"}, nil, false},
		// What `halostat-hub orch run teardown.everything` sends.
		{"a refused name by keyword", nil, map[string]any{"sls": "teardown.everything"}, false},
		{"a refused name in a comma list by position", []string{"deploy.web,teardown.everything"}, nil, false},
		// What `halostat-hub orch run deploy.web teardown.everything` sends.
		{"a refused name in a comma list by keyword", nil, map[string]any{"sls": "deploy.web,teardown.everything"}, false},
		{"a refused name behind a space in a comma list", nil, map[string]any{"sls": "deploy.web, teardown.everything"}, false},
		{"no name at all", nil, map[string]any{"sls": " , "}, false},
		{"sls as a list", nil, map[string]any{"sls": []any{"teardown.everything"}}, false},
	}
	for _, fun := range []string{"state.orchestrate", "state.orch", "state.orchestrate_show_sls"} {
		for _, tc := range cases {
			t.Run(fun+"/"+tc.name, func(t *testing.T) {
				kwarg := map[string]any{}
				for k, v := range tc.kwarg {
					kwarg[k] = v
				}
				if fun != "state.orchestrate_show_sls" {
					// Report rather than dispatch; there is no node.
					kwarg["test"] = true
				}
				out, err := l.server.CallRunner(context.Background(), RunnerCall{
					Principal: "cert:CN=ci-pipeline", Fun: fun, Arg: tc.arg, Kwarg: kwarg,
				})
				var refusal *policyRefusal
				refused := errors.As(err, &refusal)
				if tc.wantAllow {
					if err != nil {
						t.Fatalf("refused: %v", err)
					}
					if !out.Success {
						t.Fatalf("the runner failed: %s", out.Err)
					}
					got := compiledSLS(t, out.Return)
					if strings.Join(got, ",") != "deploy.web" {
						t.Errorf("compiled %v, want [deploy.web]", got)
					}
					return
				}
				if !refused {
					// Say what ran, which is the point of the test.
					if err == nil {
						t.Fatalf("allowed, and the runner compiled %v", compiledSLS(t, out.Return))
					}
					t.Fatalf("not refused by the policy (the runner said %v)", err)
				}
			})
		}
	}
}

// compiledSLS reads the orchestration names a runner's return says it
// compiled. orchestrate, orch and orchestrate_show_sls all carry `sls`.
func compiledSLS(t *testing.T, ret any) []string {
	t.Helper()
	m, ok := ret.(*value.Map)
	if !ok {
		t.Fatalf("the return is %T", ret)
	}
	raw, _ := m.Get("sls")
	list, _ := raw.([]any)
	out := make([]string, 0, len(list))
	for _, v := range list {
		out = append(out, value.KeyString(v))
	}
	return out
}

// The policy's reading of a runner request (internal/policy runnerNames:
// every positional argument and the keyword `sls`) is only sound while
// every runner that takes orchestration names takes them as a string
// parameter called `sls`. A runner added later that took them as
// `mods`, or as a list, would be judged on nothing. This holds the two
// paths together: if it fails, runnerNames has to learn the new shape
// before the runner ships.
func TestEveryRunnerThatTakesOrchestrationNamesTakesThemAsSLS(t *testing.T) {
	reg := NewRunners()
	for _, name := range reg.Names() {
		sig, _ := reg.sigs.Lookup(name)
		for i, p := range sig.Params {
			switch p.Name {
			case "sls":
				if i != 0 || p.Type != signature.String || p.KeywordOnly {
					t.Errorf("%s takes `sls` as parameter %d of type %s (keyword only: %v); "+
						"the policy judges it as the first positional string or the keyword",
						name, i, p.Type, p.KeywordOnly)
				}
			case "mods", "names", "orchestration":
				t.Errorf("%s takes orchestration names as %q, which the policy does not judge", name, p.Name)
			}
		}
	}
}

// An argument rule written for one orchestration runner holds every runner
// that takes `sls`, because each compiles the orchestration it names
// (issue 621): allow_mods written under `state.orchestrate` used to leave
// `state.orch` free. The policy cannot read this registry, so it keeps the
// list itself (policy.OrchestrationRunners); this holds the list to the
// registry both ways. A runner that starts taking `sls` and is not added is
// a runner an operator's allow_mods does not reach, and a name left on the
// list after its runner stops taking `sls` is a refusal nobody can explain.
func TestTheOrchestrationFamilyIsEveryRunnerThatTakesSLS(t *testing.T) {
	reg := NewRunners()
	var takesSLS []string
	for _, name := range reg.Names() {
		sig, _ := reg.sigs.Lookup(name)
		if _, ok := sig.Param("sls"); ok {
			takesSLS = append(takesSLS, name)
		}
	}
	family := policy.OrchestrationRunners()
	if strings.Join(takesSLS, " ") != strings.Join(family, " ") {
		t.Errorf("the runners that take sls are %v, and the policy's orchestration family is %v", takesSLS, family)
	}
}

// `state.orch_resume` runs the orchestration names of an earlier run, so
// allow_mods written for the orchestration family holds it, judged on
// those names. It takes a job ID and no `sls`, and the policy cannot read
// the run store, so CallRunner's question could not see the names; a role
// whose allow_mods was narrowed after a run started could resume it
// (DIVERGENCE 5.586, "Not changed, and open"; issue 649). The runner now
// asks again once it has found the run.
func TestAllowModsHoldsAResumeToTheRunsNames(t *testing.T) {
	step := func(id string) string {
		return id + ":\n  salt.runner:\n    - name: manage.status\n"
	}
	l := orchLab(t, map[string]string{
		"deploy/web.sls":          step("deploy_web"),
		"teardown/everything.sls": step("teardown_everything"),
	})
	// The runs were started before the role was narrowed: Orchestrate
	// itself does not ask the policy, so each is the caller's own run
	// whatever the policy says now.
	started := map[string]string{}
	for _, sls := range []string{"deploy.web", "teardown.everything"} {
		run, err := l.server.Orchestrate(context.Background(), OrchRequest{
			Principal: "cert:CN=ci-pipeline", SLS: []string{sls}, Test: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		started[sls] = string(run.JID)
	}

	loaded, _, err := policy.Load([]byte(`
roles:
  deployer:
    - runners: ['state.orchestrate', 'state.orch_resume']
      args:
        'state.orchestrate':
          allow_mods: ['deploy.*']
bindings:
  - principal: 'cert:CN=ci-pipeline'
    roles: ['deployer']
`), "orch-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)
	l.server.Policy = loaded

	resume := func(sls, from string) *RunnerOutcome {
		t.Helper()
		out, err := l.server.CallRunner(context.Background(), RunnerCall{
			Principal: "cert:CN=ci-pipeline", Fun: "state.orch_resume",
			Arg: []string{started[sls], from}, Kwarg: map[string]any{"test": true},
		})
		if err != nil {
			t.Fatalf("resuming %s: %v", sls, err)
		}
		return out
	}
	if out := resume("deploy.web", "deploy_web"); !out.Success {
		t.Errorf("a resume of a run inside allow_mods was refused: %s", out.Err)
	}
	out := resume("teardown.everything", "teardown_everything")
	if out.Success {
		t.Fatal("a resume of teardown.everything ran under allow_mods: ['deploy.*']")
	}
	if !strings.Contains(out.Err, "teardown.everything is not in the modules this role may orchestrate") {
		t.Errorf("the refusal does not name the run's orchestration: %s", out.Err)
	}
}
