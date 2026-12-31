package hub

import (
	"context"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// A wait_for_event step matches only an event its caller may see. It read
// the bus unfiltered and recorded what it matched, so an operator bound to
// web* who may orchestrate read db1's events by choosing the tag (finding
// 133 of the 2026-12-10 audit, DIVERGENCE 5.959).
func TestAWaitForEventStepSeesOnlyWhatItsCallerMay(t *testing.T) {
	l := newLab(t).withJobs(t).withEvents(t)
	loaded, _, err := policy.Load([]byte(`
roles:
  weborch:
    - target: 'web*'
      runners: ['state.orchestrate']
bindings:
  - principal: 'cert:CN=rita'
    roles: ['weborch']
`), "wait-scope.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)
	l.server.Policy = loaded

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	o := &orchRunner{server: l.server, principal: "cert:CN=rita"}
	done := make(chan states.Result, 1)
	go func() {
		res, _ := o.waitForEvent(&exec.Context{Ctx: ctx}, value.MapOf("name", "halostat/test/deploy"))
		done <- res
	}()

	var res states.Result
	eventually(t, "the step to match an event", func() bool {
		// db1's first, every time: an unfiltered read matches it.
		l.server.emit("halostat/test/deploy", "db1.example", map[string]any{"from": "db1"})
		l.server.emit("halostat/test/deploy", "web1.example", map[string]any{"from": "web1"})
		select {
		case res = <-done:
			return true
		default:
			return false
		}
	})
	raw, _ := res.Changes.Get("event")
	event, _ := raw.(*value.Map)
	if event == nil {
		t.Fatalf("the step matched nothing: %+v", res)
	}
	data, _ := event.Get("data")
	from := ""
	if m, ok := data.(*value.Map); ok {
		got, _ := m.Get("from")
		from, _ = got.(string)
	}
	if from != "web1" {
		t.Errorf("a caller bound to web* matched the event from %q", from)
	}
}
