package builtin

import (
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// A password answer is reported as set, never as itself, in a test run and
// in a real one; another answer is still reported in full. Job returns and
// events reach principals with no right to the pillar it came from
// (finding 122 of the 2026-12-10 audit, DIVERGENCE 5.955).
func TestADebconfPasswordIsNotInTheChanges(t *testing.T) {
	const secret = "hunter2-not-a-real-one"
	for _, test := range []bool{true, false} {
		c := &exec.Context{
			Test:   test,
			Lookup: func(name string) string { return "/usr/bin/" + name },
			Runner: &exec.RecordingRunner{Responses: map[string]exec.Result{
				"debconf-show mysql-server": {Stdout: "  mysql-server/root_password:\n  mysql-server/port: 3306\n"},
			}},
		}
		args := value.MapOf("name", "mysql-server", "data", value.MapOf(
			"mysql-server/root_password", value.MapOf("type", "password", "value", secret),
			"mysql-server/port", value.MapOf("type", "string", "value", "3307"),
		))
		res, err := debconfSetState(c, args)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := res.Changes.Get("mysql-server/root_password")
		change, _ := raw.(*value.Map)
		if change == nil {
			t.Fatalf("test=%v: no change reported for the password: %v", test, res.Changes.StringKeys())
		}
		for _, key := range []string{"old", "new"} {
			if v, _ := change.Get(key); v == secret || strings.Contains(res.Comment, secret) {
				t.Errorf("test=%v: the password is in the result's %s", test, key)
			}
		}
		raw, _ = res.Changes.Get("mysql-server/port")
		if port, _ := raw.(*value.Map); port == nil {
			t.Errorf("test=%v: an ordinary answer's change went missing", test)
		} else if v, _ := port.Get("new"); v != "3307" {
			t.Errorf("test=%v: an ordinary answer is reported as %v", test, v)
		}
	}
}
