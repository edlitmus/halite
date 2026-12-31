package hub

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/transport"
)

// event.replay hands its caller's `from` to the bus, and a segment below 1
// made Bus.Lag count up from it to the oldest segment one step at a time:
// `-9223372036854775808:0` held a hub core for about 9.2e18 steps that no
// cancel or runner timeout could stop (finding 48 of the 2026-12-10 audit).
// 5.859 refused such a segment in the bus; this drives the runner, which
// nothing did, and holds it to an answer in well under a second.
func TestEventReplayRefusesANegativeOffsetAtOnce(t *testing.T) {
	l := newLab(t).withJobs(t).withEvents(t)
	l.server.Policy = runnerScopePolicy(t)
	alice := l.operator(t, "alice")
	l.server.emit("halostat/node/web1.example/note", "", map[string]any{"i": 1})

	for _, from := range []string{"-9223372036854775808:0", "-1:0", "0:0"} {
		start := time.Now()
		res, err := alice.Runner(context.Background(), transport.RunnerRequest{
			Fun:   "event.replay",
			Kwarg: map[string]any{"tag": "halostat/**", "from": from, "limit": 5},
		})
		took := time.Since(start)
		if took > 5*time.Second {
			t.Errorf("event.replay from %s took %v", from, took)
		}
		if err != nil {
			t.Fatalf("event.replay from %s: %v", from, err)
		}
		if res.Success || !strings.Contains(strings.ToLower(res.Error), "offset") {
			t.Errorf("event.replay from %s was not refused as an offset: success %v, %q", from, res.Success, res.Error)
		}
	}
}
