package builtin

import (
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// **The mine runs only what it is meant to.** `mine.send` called the
// function its caller named, with the caller's arguments, and was not
// arbitrary_code; `mine.update` called whatever its `mine_functions`
// argument named. So a role that holds `mine.*` by wildcard, and nothing
// else, ran `cmd.run` as root on every node it could target, and a node
// requiring signatures for arbitrary_code took the job unsigned.
// DIVERGENCE 5.847.
func TestTheMineRunsOnlyWhatItIsMeantTo(t *testing.T) {
	ran := func(c *exec.Context) []string {
		var out []string
		for _, cmd := range c.Runner.(*exec.RecordingRunner).Ran {
			out = append(out, strings.Join(cmd.Argv, " "))
		}
		return out
	}

	t.Run("mine.update with a function the node does not publish", func(t *testing.T) {
		m := &recordingMine{}
		c := mineCtx(t, m, value.MapOf("test.ping", nil))
		_, err := New().Exec.Call(c, "mine.update", value.MapOf("mine_functions",
			value.MapOf("pwn", value.MapOf("mine_function", "cmd.run", "name", "id"))))
		if got := ran(c); len(got) != 0 {
			t.Fatalf("mine.update ran %q for a mine_functions argument naming cmd.run", got)
		}
		if err == nil {
			t.Error("mine.update took a mine_functions entry this node is not configured to publish")
		}
		for _, pub := range m.published {
			if _, ok := pub["pwn"]; ok {
				t.Errorf("published %v", pub)
			}
		}
	})

	t.Run("mine.update with a configured name and other arguments", func(t *testing.T) {
		// The name is configured; the definition is not the configured
		// one. A name is not a licence to redefine it.
		m := &recordingMine{}
		c := mineCtx(t, m, value.MapOf("test.ping", nil))
		_, err := New().Exec.Call(c, "mine.update", value.MapOf("mine_functions",
			value.MapOf("test.ping", value.MapOf("mine_function", "cmd.run", "name", "id"))))
		if got := ran(c); len(got) != 0 {
			t.Fatalf("mine.update ran %q under a configured name", got)
		}
		if err == nil {
			t.Error("mine.update took a redefinition of a configured name")
		}
	})

	t.Run("mine.update with a list naming an unconfigured function", func(t *testing.T) {
		m := &recordingMine{}
		c := mineCtx(t, m, value.MapOf("test.ping", nil))
		_, err := New().Exec.Call(c, "mine.update", value.MapOf("mine_functions", []any{"saltutil.sync_all"}))
		if err == nil {
			t.Error("mine.update took a list naming a function this node does not publish")
		}
		if len(m.published) != 0 {
			t.Errorf("published %v", m.published)
		}
	})

	t.Run("an allow_tgt that differs is a redefinition", func(t *testing.T) {
		m := &recordingMine{}
		c := mineCtx(t, m, value.MapOf("ips", value.MapOf("mine_function", "test.ping", "allow_tgt", "lb*")))
		if _, err := New().Exec.Call(c, "mine.update", value.MapOf("mine_functions",
			value.MapOf("ips", value.MapOf("mine_function", "test.ping", "allow_tgt", "*")))); err == nil {
			t.Error("mine.update widened who may read a configured entry")
		}
	})

	t.Run("what is configured still refreshes", func(t *testing.T) {
		m := &recordingMine{}
		configured := value.MapOf("ips", value.MapOf("allow_tgt", "lb*", "mine_function", "test.echo", "text", "a"))
		c := mineCtx(t, m, configured)
		// The same definition, its keys in another order.
		if _, err := New().Exec.Call(c, "mine.update", value.MapOf("mine_functions",
			value.MapOf("ips", value.MapOf("text", "a", "mine_function", "test.echo", "allow_tgt", "lb*")))); err != nil {
			t.Fatalf("the configured definition was refused: %v", err)
		}
		// By name, and with no argument at all, which is the node's own
		// interval and the hub's runner.
		for _, args := range []*value.Map{
			value.MapOf("mine_functions", []any{"ips"}),
			value.MapOf("mine_functions", value.MapOf("ips", nil)),
			value.NewMap(0),
		} {
			if _, err := New().Exec.Call(c, "mine.update", args); err != nil {
				t.Fatalf("mine.update %v: %v", args, err)
			}
		}
		if len(m.published) != 4 {
			t.Fatalf("published %d times, want 4", len(m.published))
		}
		for _, pub := range m.published {
			got, ok := pub["ips"]
			if !ok || got.Data != "a" || got.AllowTgt != "lb*" {
				t.Errorf("published %+v, want ips = a for lb*", pub)
			}
		}
	})

	t.Run("mine.send is arbitrary_code", func(t *testing.T) {
		sig, ok := New().Exec.Signatures().Lookup("mine.send")
		if !ok || !sig.ArbitraryCode {
			t.Error("mine.send calls the function its caller names and is not marked arbitrary_code")
		}
		if sig, _ := New().Exec.Signatures().Lookup("mine.update"); sig.ArbitraryCode {
			t.Error("mine.update is marked arbitrary_code, which takes it out of every wildcard grant")
		}
	})
}
