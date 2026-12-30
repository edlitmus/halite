package beacon

import (
	"context"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// recordingDispatch records the names a beacon calls and answers each.
type recordingDispatch struct{ called []string }

func (r *recordingDispatch) Call(_ *exec.Context, name string, _ *value.Map) (any, error) {
	r.called = append(r.called, name)
	return 1.5, nil
}

func (r *recordingDispatch) CallPositional(c *exec.Context, name string, _ []any, kw *value.Map) (any, error) {
	return r.Call(c, name, kw)
}

func (r *recordingDispatch) Has(string) bool { return true }

// The status beacon calls the status module's functions and no others
// (findings 65 and 68 of the 2026-12-10 audit). A dotted name used to be
// called as written, so a principal who could add a beacon had root call
// `system.reboot` at every interval, as no job and past every grant. The
// refused name is reported in the event rather than dropped silently.
func TestTheStatusBeaconCallsOnlyStatusFunctions(t *testing.T) {
	rec := &recordingDispatch{}
	c := &exec.Context{Ctx: context.Background(), Dispatch: rec}
	args := value.NewMap(1)
	args.Set("functions", []any{"loadavg", "status.uptime", "system.reboot", "status.x.y"})
	events, err := statusFields(c, &Instance{Name: "status", Args: args})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rec.called, ","); got != "status.loadavg,status.uptime" {
		t.Fatalf("the status beacon called %s, want status.loadavg and status.uptime only", got)
	}
	if len(events) != 1 {
		t.Fatalf("%d events, want 1", len(events))
	}
	refused, _ := events[0].Data["system.reboot"].(map[string]any)
	if msg, _ := refused["error"].(string); !strings.Contains(msg, "status module only") {
		t.Errorf("system.reboot's entry does not say why it was not called: %v", events[0].Data["system.reboot"])
	}
}
