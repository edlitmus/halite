package hub

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
)

// restoredRouteGrace is how long a node remembered from the last stop is
// held absent for its relay without the relay saying anything about it.
// A relay that lost its upstream retries at most a minute apart, 72 s with
// its jitter (nodelink.Reconnect), so one still waiting reports inside
// this. The number is chosen from that, not measured.
const restoredRouteGrace = 2 * time.Minute

// savedRoutes is RelayRoutesFile's content.
type savedRoutes struct {
	Saved  time.Time         `json:"saved"`
	Routes map[string]string `json:"routes"`
}

// saveRelayRoutes writes every node a relay holds here, reachable or held
// absent, with its relay, at a graceful stop.
//
// An upstream knew a relay's nodes only from what the relay told it in
// this run. A job sent in the seconds after it started, before its relays
// had reconnected and reported, left every relayed node out: not matched
// and not absent, so `*` went to the directly connected nodes and said
// nothing of the rest, and `offline: queue` queued nothing for them. That
// is the quiet failure 5.808 removed for a relay that is down, and its map
// was in memory only (DIVERGENCE 5.808.23). On beastie, with two relays
// of 4,000 nodes, the window was 2 to 6 s after each start.
//
// Written at the stop rather than on every change: a relay reports a node
// joining or leaving at any time, and at 25,000 nodes that is a write of
// the whole map per report for a file that is read once. A hub that
// crashes leaves none, and starts as it did before this.
func (s *Server) saveRelayRoutes() {
	if s.RelayRoutesFile == "" {
		return
	}
	routes := s.fleet().Lost()
	for node, relay := range s.fleet().Relayed() {
		routes[node] = relay
	}
	if len(routes) == 0 {
		// Nothing to bring back, and a file from an earlier stop must not
		// survive to describe relays this run never saw.
		if err := os.Remove(s.RelayRoutesFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.warn("could not remove the saved relay routes", "path", s.RelayRoutesFile, "error", err.Error())
		}
		return
	}
	data, err := json.Marshal(savedRoutes{Saved: s.now(), Routes: routes})
	if err == nil {
		err = atomicfile.Write(s.RelayRoutesFile, data, 0o600)
	}
	if err != nil {
		s.warn("could not save the relay routes; a job sent before the relays report after the next start will not count their nodes absent",
			"path", s.RelayRoutesFile, "error", err.Error())
		return
	}
	s.info("saved the relay routes", "path", s.RelayRoutesFile, "nodes", len(routes))
}

// restoreRelayRoutes reads what the last graceful stop saved and holds each
// node absent for its relay until the relay speaks for it or
// restoredRouteGrace passes (Fleet.restored).
//
// The file is removed before it is used, so that it is read by one start
// only: a later start after a crash would otherwise bring back routes from
// before both. One it cannot remove is not used, for the same reason.
//
// A route is kept only if its relay may still claim the node, by
// relay_subordinates as configured now: the hub may have been stopped to
// take a relay out, or to enrol one of its nodes directly.
func (s *Server) restoreRelayRoutes() {
	if s.RelayRoutesFile == "" {
		return
	}
	data, err := atomicfile.Read(s.RelayRoutesFile)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err == nil {
		err = os.Remove(s.RelayRoutesFile)
	}
	if err != nil {
		s.warn("could not read the saved relay routes; relayed nodes are unknown until their relays report",
			"path", s.RelayRoutesFile, "error", err.Error())
		return
	}
	var saved savedRoutes
	if err := json.Unmarshal(data, &saved); err != nil {
		s.warn("the saved relay routes do not parse; relayed nodes are unknown until their relays report",
			"path", s.RelayRoutesFile, "error", err.Error())
		return
	}
	kept := make(map[string]string, len(saved.Routes))
	for node, relay := range saved.Routes {
		if s.relayMayNotClaim(relay, node) == "" {
			kept[node] = relay
		}
	}
	until := s.now().Add(restoredRouteGrace)
	s.fleet().Restore(kept, until)
	s.info("holding relayed nodes absent until their relays report",
		"nodes", len(kept), "not_claimable_now", len(saved.Routes)-len(kept),
		"saved", saved.Saved.Format(time.RFC3339), "until", until.Format(time.RFC3339))
}
