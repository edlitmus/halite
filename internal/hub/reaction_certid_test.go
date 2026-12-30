package hub

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/transport"
)

// A node posts an event whose data names another node as `id`, and a
// reaction does what the handbook shows: `tgt: {{ data['id'] }}`, "react
// at the node that spoke". The node that spoke is the one whose
// certificate posted the event, and the reaction must reach that node
// and no other. Through the hub's real handler and the reactor's own
// read of the bus, because both halves were part of it: the handler keeps
// the data as sent, and renderReaction decided which `id` won.
func TestANodeCannotChooseWhichNodeItsEventsReactionTargets(t *testing.T) {
	l, r, _ := reactorLab(t, map[string]string{
		"restart.sls": `
restart_it:
  local.service.restart:
    - tgt: {{ data['id'] }}
    - arg:
      - nginx
`,
	}, `
reactor:
  - tag: 'halostat/beacon/**'
    sls:
      - $DIR/restart.sls
    principal: 'cert:CN=ed'
`)
	web1 := l.enrolled(t, "web1.example")
	l.enrolled(t, "db1.example")

	done := make(chan []ReactionResult, 1)
	r.Handled = func(tag string, res []ReactionResult) { done <- res }
	runReactor(t, r)

	if _, err := web1.SendEvent(context.Background(), transport.EventRequest{
		Tag:  "beacon/inotify/etc/nginx/nginx.conf",
		Data: json.RawMessage(`{"id":"db1.example","path":"/etc/nginx/nginx.conf"}`),
	}); err != nil {
		t.Fatal(err)
	}

	var results []ReactionResult
	select {
	case results = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the reaction never ran")
	}
	if len(results) != 1 || !results[0].Succeeded() {
		t.Fatalf("the reaction did not dispatch: %+v", results)
	}
	if got := results[0].Nodes; len(got) != 1 || got[0] != "web1.example" {
		t.Errorf("web1's event, claiming id db1.example, dispatched to %v", got)
	}
}
