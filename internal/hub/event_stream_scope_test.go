package hub

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/policy"
)

// GET /v1/events is event.listen, and a caller sees the events its scope
// covers. It was open to every operator certificate and streamed every
// event: a caller bound to `web*`, or one with no event grant, read
// every node's events (finding 43 of the 2026-12-10 audit, DIVERGENCE
// 5.910).
func TestTheHubEventStreamIsHeldToEventListenAndItsScope(t *testing.T) {
	l := newLab(t).withEvents(t)
	p, _, err := policy.Load([]byte(`
roles:
  weblisten:
    - target: 'web*.example'
      runners: ['event.listen']
  nothing:
    - target: '*'
      runners: ['manage.status']
bindings:
  - principal: 'cert:CN=carol'
    roles: ['weblisten']
  - principal: 'cert:CN=dave'
    roles: ['nothing']
`), "stream-scope.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(p)
	l.server.Policy = p
	l.server.emit("halostat/node/db1.example/note", "", map[string]any{"secret": "db"})
	l.server.emit("halostat/node/web1.example/note", "", map[string]any{"i": 1})

	read := func(name string) ([]string, error) {
		var tags []string
		err := l.operator(t, name).FollowEvents(context.Background(), []string{"halostat/node/**"},
			eventbus.Earliest, false, 50, func(raw json.RawMessage) error {
				var e struct {
					Tag string `json:"_tag"`
				}
				_ = json.Unmarshal(raw, &e)
				tags = append(tags, e.Tag)
				return nil
			})
		return tags, err
	}

	if _, err := read("dave"); err == nil || !strings.Contains(err.Error(), "event.listen") {
		t.Errorf("a caller with no event grant read the stream: %v", err)
	}
	tags, err := read("carol")
	if err != nil {
		t.Fatal(err)
	}
	if len(tags) != 1 || !strings.HasPrefix(tags[0], "halostat/node/web1.example/") {
		t.Errorf("a caller bound to web nodes read %v", tags)
	}
}
