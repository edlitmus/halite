package main

import (
	"fmt"
	"strings"
	"testing"
)

// A node told to use a hash it cannot compute says so and asks with
// sha256, where it used to send no entity tag and be sent every file in
// full, silently (issue 1264). A usable value passes through unwarned.
func TestANodesUnusableHashTypeWarnsAndFallsBackToSHA256(t *testing.T) {
	for _, tc := range []struct {
		configured, want string
		warns            bool
	}{
		{"sha-384", "sha256", true},
		{"md5", "sha256", true},
		{"sha384", "sha384", false},
		{"sha3-256", "sha3-256", false},
		{"sha256", "sha256", false},
	} {
		var warnings []string
		warn := func(msg string, kv ...any) { warnings = append(warnings, fmt.Sprint(append([]any{msg}, kv...)...)) }

		got := nodeHashType(tc.configured, warn)

		if got != tc.want {
			t.Errorf("hash_type %q: the node asks with %q, want %q", tc.configured, got, tc.want)
		}
		if warned := len(warnings) > 0; warned != tc.warns {
			t.Errorf("hash_type %q: warned %v (%q), want %v", tc.configured, warned, warnings, tc.warns)
		}
		if tc.warns && len(warnings) > 0 && !strings.Contains(warnings[0], tc.configured) {
			t.Errorf("hash_type %q: the warning does not name the value: %q", tc.configured, warnings[0])
		}
	}
}
