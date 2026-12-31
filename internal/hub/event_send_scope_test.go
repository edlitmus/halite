package hub

import (
	"context"
	"testing"

	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/transport"
)

// event.send is held to its caller's scope: a caller granted it against
// `web*` sent events about db1, and a reaction matching the tag ran with
// the reactor's principal against db1 (finding 81 of the 2026-12-10
// audit, DIVERGENCE 5.912).
func TestEventSendIsHeldToTheCallersScope(t *testing.T) {
	l := newLab(t).withJobs(t).withEvents(t)
	p, _, err := policy.Load([]byte(`
roles:
  websend:
    - target: 'web*.example'
      runners: ['event.send']
  administrator:
    - target: '*'
      runners: ['*']
bindings:
  - principal: 'cert:CN=carol'
    roles: ['websend']
  - principal: 'cert:CN=ed'
    roles: ['administrator']
`), "send-scope.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(p)
	l.server.Policy = p
	carol, ed := l.operator(t, "carol"), l.operator(t, "ed")

	send := func(c *transport.Client, tag string) bool {
		res, err := c.Runner(context.Background(), transport.RunnerRequest{
			Fun: "event.send", Kwarg: map[string]any{"tag": tag},
		})
		return err == nil && res.Success
	}
	for _, tag := range []string{
		"halostat/node/db1.example/start",
		"halostat/key/db1.example/revoked",
		"halostat/job/20261217T000000000000/ret/db1.example",
		"halostat/job/20261217T000000000000/new",
	} {
		if send(carol, tag) {
			t.Errorf("a caller bound to web nodes sent %s", tag)
		}
		if !send(ed, tag) {
			t.Errorf("a caller whose scope is everything could not send %s", tag)
		}
	}
	for _, tag := range []string{"halostat/node/web1.example/note", "halostat/custom/deploy"} {
		if !send(carol, tag) {
			t.Errorf("a caller bound to web nodes could not send %s", tag)
		}
	}
}
