package builtin

import "testing"

// A mac_defaults domain is a preferences domain, or a path inside a
// Library/Preferences directory, and nothing else. defaults reads any
// plist given as a path, as root, and the local accounts' records with
// their password hashes are plists (finding 71 of the 2026-12-10 audit,
// DIVERGENCE 5.921).
func TestAMacDefaultsDomainIsAPreferencesDomainOnly(t *testing.T) {
	for _, d := range []string{
		"com.apple.dock", "NSGlobalDomain", "-g", "-globalDomain",
		"/Library/Preferences/com.apple.loginwindow",
		"/Users/ed/Library/Preferences/com.apple.finder.plist",
	} {
		if err := macDefaultsDomainValid(d); err != nil {
			t.Errorf("%q was refused: %v", d, err)
		}
	}
	for _, d := range []string{
		"", "/var/db/dslocal/nodes/Default/users/root",
		"/Library/Preferences/../../var/db/dslocal/nodes/Default/users/root",
		"/Library/Preferences/sub/x", "Library/Preferences/x", "../x", "-currentHost",
	} {
		if err := macDefaultsDomainValid(d); err == nil {
			t.Errorf("%q was taken", d)
		}
	}
}
