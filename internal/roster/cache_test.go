package roster

import (
	"testing"

	"github.com/halostat/halostat/internal/value"
)

// A node in the cache roster is reached at its node ID, which is the name
// on its certificate, and never at a host its grains name (finding 87 of
// the 2026-12-10 audit). Grains are what a node says about itself: a
// compromised web1 that reported `fqdn: db1.example` had the operator's
// ssh credentials run web1's states and pillar on db1, whose host key the
// operator's known_hosts already holds, and db1's results filed as
// web1's. The grains are still attached, for targeting.
func TestACacheRosterNodeIsReachedAtItsIDNotAtAHostItReports(t *testing.T) {
	for _, key := range []string{"fqdn", "host", "nodename"} {
		grains := value.NewMap(1)
		grains.Set(key, "db1.example")
		r := FromCache([]KnownNode{{ID: "web1.example", Grains: grains}})
		if len(r.Targets) != 1 {
			t.Fatalf("%d targets from one node", len(r.Targets))
		}
		got := r.Targets[0]
		if got.Host != "web1.example" {
			t.Errorf("a node reporting %s %q is reached at %q, want its ID", key, "db1.example", got.Host)
		}
		if got.Grains != grains {
			t.Errorf("the reported grains are no longer attached for targeting")
		}
	}
}
