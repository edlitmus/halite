package hub

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/transport"
)

// A node cannot push the drop counter to any value it likes, nor put any
// text in a beacon label: one overflow event counts at most
// maxBeaconDropsPerEvent, and a name that is not shaped like a beacon is
// "other" (finding 110 of the 2026-12-10 audit, DIVERGENCE 5.965).
func TestANodeCannotSetTheBeaconDropCountOrLabel(t *testing.T) {
	l := metricsLab(t, metricsPolicy).withEvents(t)
	node := l.enrolled(t, "web1.example")
	send := func(tag string, dropped float64) {
		data, _ := json.Marshal(map[string]any{"dropped": dropped})
		if _, err := node.SendEvent(context.Background(), transport.EventRequest{Tag: tag, Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	send("beacon/diskusage/overflow", 1e308)
	send("beacon/disk usage\"}x/overflow", 3)

	out, err := scrape(t, l, "ed")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `halostat_beacon_dropped_total{beacon="diskusage"} 10000`) {
		t.Errorf("one event's drop count was not capped:\n%s", section(out, "halostat_beacon"))
	}
	if !strings.Contains(out, `halostat_beacon_dropped_total{beacon="other"} 3`) || strings.Contains(out, "disk usage") {
		t.Errorf("a malformed beacon name reached a label:\n%s", section(out, "halostat_beacon"))
	}
}
