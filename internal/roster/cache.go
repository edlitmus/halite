package roster

import (
	"github.com/halostat/halostat/internal/value"
)

// KnownNode is what the hub knows about a node it has heard from.
//
// Defined here, on the consumer, so this package does not depend on the
// hub's node cache.
type KnownNode struct {
	ID     string
	Grains *value.Map
}

// FromCache builds a roster from the hub's known nodes.
//
// SPEC 21.2's `cache` backend. The use is a fleet where most machines
// run the agent and a few cannot: the same names, targeted the same
// way, reached over ssh instead. The grains the node reported are
// attached, so targeting on a grain works before anything has been run.
//
// The host is the node ID, the name on its certificate, and not a host
// from its grains. It used to be the `fqdn`, `host` or `nodename` grain,
// because an ID is not always resolvable from the hub -- but grains are
// what a node says about itself, so a compromised node could name
// another managed host and have the operator's ssh credentials run its
// states and pillar there (finding 87 of the 2026-12-10 audit). A node
// whose ID does not resolve belongs in a roster the operator writes.
func FromCache(nodes []KnownNode) *Roster {
	out := &Roster{}
	for _, node := range nodes {
		target := Target{ID: node.ID, Grains: node.Grains}
		target.applyDefaults()
		out.Targets = append(out.Targets, target)
	}
	return out
}
