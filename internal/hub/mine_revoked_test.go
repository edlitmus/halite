package hub

import (
	"context"
	"testing"

	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/transport"
)

// A revoked node's mine entries are not served. They outlived its key,
// so a node an operator revoked kept its address in every backend list
// built from the mine until somebody cleared it by hand (finding 47 of
// the 2026-12-10 audit, DIVERGENCE 5.917).
func TestARevokedNodesMineIsNotServed(t *testing.T) {
	l := newLab(t).withJobs(t).withMine(t)
	web1 := l.enrolled(t, "web1.example")
	web2 := l.enrolled(t, "web2.example")
	lb := l.enrolled(t, "lb1.example")
	defer l.connect(t, web1, "web1.example", `{"os":"FreeBSD","role":"web"}`)()
	defer l.connect(t, web2, "web2.example", `{"os":"FreeBSD","role":"web"}`)()
	defer l.connect(t, lb, "lb1.example", `{"os":"FreeBSD","role":"lb"}`)()
	publish(t, web1, "backend", `{"address":"10.0.0.1"}`, "")
	publish(t, web2, "backend", `{"address":"10.0.0.2"}`, "")

	loaded, _, err := policy.Load([]byte(`
roles:
  backends-may-be-read:
    - target: 'web*'
      functions: ['backend']
bindings:
  - principal: 'node:lb1.example'
    roles: ['backends-may-be-read']
`), "mine-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)
	l.server.Policy = loaded

	read := func() map[string]bool {
		got, err := lb.FetchMine(context.Background(), transport.MineGetRequest{Target: "web*", Function: "backend"})
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for node := range got.Data {
			seen[node] = true
		}
		return seen
	}
	if seen := read(); !seen["web1.example"] || !seen["web2.example"] {
		t.Fatalf("before the revoke the balancer saw %v", seen)
	}
	if err := l.server.Revoke("web2.example", "compromised"); err != nil {
		t.Fatal(err)
	}
	seen := read()
	if seen["web2.example"] {
		t.Error("a revoked node's mine entry is still served")
	}
	if !seen["web1.example"] {
		t.Errorf("an accepted node's entry went too: %v", seen)
	}
}
