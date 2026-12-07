package fileserver

import (
	"strings"
	"testing"
)

// A guard left with no keys because every state_signer_keys line was
// skipped says so, and does not call the list empty (DIVERGENCE 5.793).
// The empty case keeps its own message.
func TestAGuardWhoseKeysWereAllSkippedSaysSo(t *testing.T) {
	for _, c := range []struct {
		skipped int
		want    string
	}{
		{2, "none of the 2 lines in state_signer_keys"},
		{0, "state_signer_keys is empty"},
	} {
		g := &TreeGuard{Mode: SignatureRequired, Skipped: c.skipped}
		_, err := g.accept("base", nil)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("with %d skipped, the refusal is %v; want it to say %q", c.skipped, err, c.want)
		}
	}
}
