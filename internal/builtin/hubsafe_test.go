package builtin

import (
	"errors"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/value"
)

// The list is read by a person, but it can be held to the part of the
// rule a signature records. An entry that mutates, runs arbitrary code,
// needs a privilege or takes a path is one somebody added without
// reading the paragraph it is for -- `hashutil.digest_file` is the
// example: harmless-looking, and it reads any file on the hub.
func TestHubSafeTouchesNothingOnTheHub(t *testing.T) {
	r := HubSafe()
	if len(r.Names()) != len(hubSafe) {
		t.Fatalf("the hub registry has %d functions and the list %d", len(r.Names()), len(hubSafe))
	}
	for _, name := range r.Names() {
		sig, ok := r.Signatures().Lookup(name)
		if !ok {
			t.Fatalf("%s has no signature", name)
		}
		if sig.Mutates || sig.ArbitraryCode || len(sig.Privileges) > 0 {
			t.Errorf("%s is on the hub's list and mutates=%v arbitrary_code=%v privileges=%v",
				name, sig.Mutates, sig.ArbitraryCode, sig.Privileges)
		}
		for _, p := range sig.Params {
			if p.Type == signature.Path {
				t.Errorf("%s is on the hub's list and takes a path (%s), which on the hub is a path on the hub", name, p.Name)
			}
		}
	}
}

// What the audit found reachable, and its neighbours: a command, a write
// without a shell, a read of the hub's files, a connection from it, the
// hub's own data store, and a provider alias. Each is refused as
// withheld rather than unknown, so the operator is told it is the hub's
// rule and not a misspelling.
func TestHubSafeWithholdsWhatTouchesTheHub(t *testing.T) {
	r := HubSafe()
	c := &exec.Context{Grains: value.NewMap(0), Pillar: value.NewMap(0), Config: value.NewMap(0)}
	for _, name := range []string{
		"cmd.run", "cmd.script", "file.touch", "file.read", "hashutil.digest_file",
		"network.connect", "network.ip_addrs", "data.set", "data.get", "grains.set",
		"pillar.refresh", "http.query", "aptpkg.install",
	} {
		if r.Has(name) {
			t.Errorf("%s is callable from a hub template", name)
		}
		_, err := r.CallPositional(c, name, nil, value.NewMap(0))
		var withheld *exec.WithheldFunctionError
		if !errors.As(err, &withheld) {
			t.Errorf("%s: want a withheld-function error, got %v", name, err)
		}
	}
}

// And what a pillar tree uses still works, through the call a template
// makes.
func TestHubSafeStillAnswersAPillarTemplate(t *testing.T) {
	r := HubSafe()
	grains := value.NewMap(1)
	grains.Set("envtype", "prod")
	c := &exec.Context{Grains: grains, Pillar: value.NewMap(0), Config: value.NewMap(0)}
	got, err := exec.TemplateDispatcher{Registry: r, Context: c}.CallModule("grains.get", []any{"envtype", "dev"}, nil)
	if err != nil || got != "prod" {
		t.Fatalf("grains.get = %v, %v", got, err)
	}
}
