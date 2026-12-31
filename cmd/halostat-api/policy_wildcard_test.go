package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	hlog "github.com/halostat/halostat/internal/log"
	"github.com/halostat/halostat/internal/policy"
)

// The API authorizes the operator before it forwards to the hub under
// its own certificate (internal/api authorize), so its reading of a
// wildcard has to be the hub's. It loaded the policy and never told it
// which functions run arbitrary code, so `functions: ['*']` granted
// `cmd.run` here: an operator with a wildcard role reached cmd.run
// whenever the API's own role named it, which an API that serves
// anybody's cmd.run has to. And an extension function the hub does not
// ship is arbitrary code on the node whatever either of them knows.
func TestTheAPIsWildcardIsTheHubs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(`
roles:
  everything:
    - target: '*'
      functions: ['*']
bindings:
  - principal: 'cert:CN=root'
    roles: ['everything']
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.API, config.LoadOptions{Root: t.TempDir(), AllowMissing: true})
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	logger, err := hlog.New(hlog.Options{Level: hlog.Info, Stderr: &logged})
	if err != nil {
		t.Fatal(err)
	}
	source := policySource(&service{cfg: cfg, log: logger}, &cli.Args{Flags: map[string]string{"policy": path}})
	check := func(when string, loaded *policy.Policy) {
		for _, fun := range []string{"cmd.run", "cmd.script", "myext.exec"} {
			if d := loaded.Authorize(policy.Request{Principal: "cert:CN=root", Target: "*", Fun: fun}); d.Allowed {
				t.Errorf("%s, the API's policy let a wildcard grant %s", when, fun)
			}
		}
		if d := loaded.Authorize(policy.Request{Principal: "cert:CN=root", Target: "*", Fun: "test.ping"}); !d.Allowed {
			t.Errorf("%s, a wildcard should grant test.ping: %s", when, d.Reason)
		}
	}
	first, err := source.Current()
	if err != nil {
		t.Fatal(err)
	}
	check("at start", first)

	// A policy read again after a change is given the catalog too
	// (DIVERGENCE 5.979): without it, the wildcard would grant cmd.run
	// from the first edit on.
	if err := os.WriteFile(path, []byte(`
roles:
  everything:
    - target: '*'
      functions: ['*']
bindings:
  - principal: 'cert:CN=root'
    roles: ['everything']
  - principal: 'cert:CN=other'
    roles: ['everything']
`), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * policy.DefaultSettle)
	for {
		again, err := source.Current()
		if err != nil {
			t.Fatal(err)
		}
		if again != first {
			check("after a change", again)
			if !strings.Contains(logged.String(), "read the policy file again") {
				t.Errorf("the reload was not logged: %s", logged.String())
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the changed policy was not read again within %s", 10*policy.DefaultSettle)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
