package exec

import (
	"errors"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/value"
)

func onlyFixture() *Registry {
	r := NewRegistry()
	ret := func(s string) Func { return func(*Context, *value.Map) (any, error) { return s, nil } }
	r.Add(
		Module{Sig: signature.Signature{Module: "safe", Function: "read"}, Fn: ret("read")},
		Module{Sig: signature.Signature{Module: "safe", Function: "write", Mutates: true}, Fn: ret("write")},
		Module{Sig: signature.Signature{Module: "virtual", Function: "run"}, Fn: ret("run")},
	)
	r.Alias("provider", Alias{Module: "virtual"})
	return r
}

// Only keeps exactly what it is told to, and refuses the rest by saying
// it was withheld: "not a function this build ships" would be untrue.
func TestOnlyKeepsWhatItNamesAndWithholdsTheRest(t *testing.T) {
	r, err := onlyFixture().Only("not here, for a reason", "safe.read")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.CallPositional(nil, "safe.read", nil, value.NewMap(0)); err != nil || got != "read" {
		t.Fatalf("safe.read = %v, %v", got, err)
	}
	for _, name := range []string{"safe.write", "virtual.run"} {
		_, err := r.CallPositional(nil, name, nil, value.NewMap(0))
		var withheld *WithheldFunctionError
		if !errors.As(err, &withheld) || !strings.Contains(err.Error(), "for a reason") {
			t.Errorf("%s: %v", name, err)
		}
		if r.Has(name) {
			t.Errorf("%s is still reachable", name)
		}
	}
}

// An alias is a second name for a function. A registry made by Only has
// no alias table, so an alias cannot route a call to a function that was
// left out -- and it is reported as withheld, not as a typo.
func TestOnlyDropsAliases(t *testing.T) {
	r, err := onlyFixture().Only("not here", "safe.read")
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.Call(nil, "provider.run", value.NewMap(0))
	var withheld *WithheldFunctionError
	if !errors.As(err, &withheld) {
		t.Fatalf("provider.run through the alias: %v", err)
	}
}

// A name that does not exist is an error: the list lives elsewhere, and
// a rename under it must fail rather than shrink the surface silently.
func TestOnlyRefusesANameThatIsNotRegistered(t *testing.T) {
	if _, err := onlyFixture().Only("x", "safe.read", "safe.missing"); err == nil {
		t.Fatal("Only kept a function that does not exist")
	}
}

// A name nobody ships is still unknown, with its near misses, on a
// registry made by Only: the withheld answer is for what was left out.
func TestOnlyStillCallsAnUnknownNameUnknown(t *testing.T) {
	r, err := onlyFixture().Only("x", "safe.read")
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.Call(nil, "nobody.ships", value.NewMap(0))
	var unknown *UnknownFunctionError
	if !errors.As(err, &unknown) {
		t.Fatalf("nobody.ships: %v", err)
	}
}
