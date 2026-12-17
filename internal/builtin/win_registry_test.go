package builtin

import "testing"

// win_registry.set_value is arbitrary_code (finding 40 of the 2026-12-10
// audit): a service's ImagePath or a Run key is a program Windows runs as
// SYSTEM. Keys alone are not, since an empty key runs nothing. The
// signature is the same on every platform, so this runs on all of them.
func TestWritingARegistryValueIsArbitraryCodeAndMakingAKeyIsNot(t *testing.T) {
	sigs := New().Exec.Signatures()
	for name, want := range map[string]bool{
		"win_registry.set_value":  true,
		"win_registry.create_key": false,
		"win_registry.delete_key": false,
	} {
		sig, ok := sigs.Lookup(name)
		if !ok {
			t.Errorf("%s is missing", name)
			continue
		}
		if sig.ArbitraryCode != want {
			t.Errorf("%s declares arbitrary_code %v, want %v", name, sig.ArbitraryCode, want)
		}
	}
}
