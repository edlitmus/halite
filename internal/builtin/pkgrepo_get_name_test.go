package builtin

import (
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// pkgrepo.get_repo refuses a name that holds a path, before it looks for
// a provider or reads anything. It took the name as given, and the name
// becomes a file name, so `../../root/x` had the root agent read and parse
// a file outside the repository directory (finding 104 of the 2026-12-10
// audit, DIVERGENCE 5.960).
func TestGetRepoRefusesANameThatHoldsAPath(t *testing.T) {
	r := New()
	c := &exec.Context{Runner: &exec.RecordingRunner{}, Lookup: func(string) string { return "" }}
	for _, name := range []string{"../../../root/x", "a/b", ".hidden"} {
		_, err := r.Exec.Call(c, "pkgrepo.get_repo", value.MapOf("name", name))
		if err == nil || !strings.Contains(err.Error(), "is not a repository name") {
			t.Errorf("get_repo %q answered %v, want the name refused", name, err)
		}
	}
}
