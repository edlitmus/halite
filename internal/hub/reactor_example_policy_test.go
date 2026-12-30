package hub

import (
	"context"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/value"
)

// **The handbook's reactor example gives a node's event nothing to run.**
// It used to bind `reactor:watch` to `cmd.run` on '*' with any argument,
// and its reaction put the node-written `path` into a shell line and into
// the YAML as bare text. A node chose the path, so it chose the command
// that ran on it, and with a newline it could write a reaction of its own
// -- `local.cmd.run` against '*' -- which that role allowed. The example
// is what an operator copies, so it is held here as shipped: the policy
// file and the reaction file, read from the example tree. DIVERGENCE 5.840.
func TestTheHandbookReactorExampleRunsNothingANodeWrites(t *testing.T) {
	loaded, _, err := policy.Load([]byte(exampleFile(t, "hub-reactor-policy.yaml")), "hub-reactor-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)

	// The role, as policy test would answer it.
	for _, fun := range []string{"cmd.run", "cmd.script", "state.apply", "test.ping"} {
		if d := loaded.Authorize(policy.Request{Principal: "reactor:watch", Target: "*", Fun: fun,
			Arg: []string{"id"}}); d.Allowed {
			t.Errorf("the example role allows %s on '*'", fun)
		}
	}
	if d := loaded.Authorize(policy.Request{Principal: "reactor:watch", Fun: "event.send", Runner: true}); !d.Allowed {
		t.Fatalf("the example role cannot do what its reaction does: %s", d.Reason)
	}

	l, r, _ := reactorLab(t, map[string]string{
		"config-changed.sls": exampleFile(t, "reactor/config-changed.sls"),
	}, `
reactor:
  - tag: 'halostat/beacon/*/filechanges/**'
    sls: ['$DIR/config-changed.sls']
    principal: 'reactor:watch'
`)
	l.server.Policy = loaded
	l.enrolled(t, "web1.example")
	done := make(chan []ReactionResult, 1)
	r.Handled = func(tag string, res []ReactionResult) { done <- res }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.start(ctx)

	for _, path := range []string{
		"/etc/motd",
		// A shell line's quotes, closed and reopened round a command.
		`/etc/motd"; id > /tmp/pwned; echo "`,
		// A reaction of the node's own, at the left margin of the file.
		"/etc/motd\n\npwn:\n  local.cmd.run:\n    - tgt: '*'\n    - arg:\n      - id\n",
	} {
		r.Offer(&eventbus.Event{
			Tag: "halostat/beacon/web1.example/filechanges/etc/motd", Node: "web1.example",
			Data: map[string]any{"path": path},
		})
		var res []ReactionResult
		select {
		case res = <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("path %q: the reaction never ran", path)
		}
		if len(res) != 1 {
			t.Errorf("path %q rendered %d reactions: %+v", path, len(res), res)
			continue
		}
		x := res[0]
		if x.Reaction.Kind != "runner" || x.Reaction.Fun != "event.send" || !x.Succeeded() {
			t.Errorf("path %q: %s.%s, error %q", path, x.Reaction.Kind, x.Reaction.Fun, x.Error)
			continue
		}
		data, _ := x.Reaction.Kwarg["data"].(*value.Map)
		if data == nil {
			t.Errorf("path %q: the announcement carries no data", path)
			continue
		}
		got, _ := data.Get("path")
		node, _ := data.Get("node")
		if got != path || node != "web1.example" {
			t.Errorf("path %q was announced as path %q, node %v", path, got, node)
		}
	}
}
