package builtin

import "testing"

// Setting the agent's environment is arbitrary_code, in every function and
// state that does it (finding 33 of the 2026-12-10 audit): PATH decides
// which program a later module's bare name runs as root, and LD_PRELOAD
// what every program loads. Reading it is not.
func TestSettingTheEnvironmentIsArbitraryCodeAndReadingItIsNot(t *testing.T) {
	r := New()
	for name, want := range map[string]bool{
		"environ.setval": true, "environ.setenv": true, "environ.persisted": false, "environ.get": false,
	} {
		sig, ok := r.Exec.Signatures().Lookup(name)
		if !ok {
			t.Errorf("%s is missing", name)
			continue
		}
		if sig.ArbitraryCode != want {
			t.Errorf("%s declares arbitrary_code %v, want %v", name, sig.ArbitraryCode, want)
		}
	}
	if mod, ok := r.States.Lookup("environ.setenv"); !ok || !mod.Sig.ArbitraryCode {
		t.Errorf("the state environ.setenv (found %v) does not declare arbitrary_code", ok)
	}
}
