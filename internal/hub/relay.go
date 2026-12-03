package hub

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/edlitmus/halite/internal/policy"
	"github.com/edlitmus/halite/internal/target"
	"github.com/edlitmus/halite/internal/transport"
)

// RelayDepth is how many relays a connection may be behind. Zero takes
// SPEC 5.3's default of two.
func (s *Server) relayDepth() int {
	if s.MaxRelayDepth > 0 {
		return s.MaxRelayDepth
	}
	return transport.MaxRelayDepth
}

// acceptRelay records the nodes a relay proxies for.
//
// Authorized as `relay.proxy`, which SPEC 23.1 makes a permission set
// of its own: a relay's certificate covers proxying for its subordinate
// nodes and nothing else, so a compromised relay is a relay rather than
// an operator.
func (s *Server) acceptRelay(relayID string, req transport.SubscribeRequest) error {
	if !s.AcceptRelays {
		// Off by default, and a refusal rather than a silent
		// downgrade to an ordinary node connection: an estate that has
		// not decided to run relays should not acquire one because
		// somebody set a flag on a hub in a branch office.
		return fmt.Errorf("this hub does not accept relays; set `accept_relays: true` on it")
	}
	decision := s.Policy.Authorize(policy.Request{
		Principal: "node:" + relayID,
		Fun:       "relay.proxy",
		Runner:    true,
	})
	s.countDecision(decision)
	if !decision.Allowed {
		return fmt.Errorf("this node is not permitted to relay: %s", decision.Reason)
	}
	if req.Depth >= s.relayDepth() {
		// SPEC 5.3 caps this because unbounded nesting is how syndic
		// estates become undebuggable: a job that does not arrive has
		// to be traced through however many tiers somebody built.
		return fmt.Errorf("this connection is %d relays deep and the limit is %d",
			req.Depth+1, s.relayDepth())
	}

	names, err := s.recordSubordinates(relayID, req.Subordinates)
	if err != nil {
		return err
	}
	// A relay of this build names no node here and reports them in
	// RelayUpdate parts (DIVERGENCE 5.777). Its first part can arrive
	// before this request, and waits in the fleet for the stream; replacing
	// the relay's list with this empty one would throw that part away, and
	// the relay, told the part was taken, would not send it again.
	if len(req.Subordinates) > 0 {
		s.fleet().Relay(relayID, names)
	}
	s.info("relay connected",
		"relay", relayID, "subordinates", len(names), "depth", req.Depth+1)
	s.emit("halite/relay/"+relayID+"/connected", relayID, map[string]any{
		"subordinates": len(names), "depth": req.Depth + 1,
	})
	return nil
}

// recordSubordinates writes each subordinate's grains into the node
// cache, so targeting upstream works on a relayed node exactly as on a
// directly connected one.
func (s *Server) recordSubordinates(relayID string, subordinates []transport.Subordinate) ([]string, error) {
	names := make([]string, 0, len(subordinates))
	for _, sub := range subordinates {
		if sub.NodeID == "" {
			return nil, errors.New("a relay named a subordinate with no id")
		}
		if sub.NodeID == relayID {
			// A relay claiming itself as its own subordinate would
			// route its jobs to itself for ever.
			return nil, fmt.Errorf("%s named itself as its own subordinate", relayID)
		}
		if strings.ContainsAny(sub.NodeID, "/\\ \t") {
			// The id becomes a cache path and a tag segment.
			return nil, fmt.Errorf("%q is not a usable node id", sub.NodeID)
		}
		if why := s.relayMayNotClaim(relayID, sub.NodeID); why != "" {
			// Left out rather than failing the relay's whole list: one
			// stray name must not take every other node behind it out of
			// reach. Said, because a node nobody can target is an
			// incident if nobody is told.
			s.warn("a relay named a node it may not claim", "relay", relayID, "node_id", sub.NodeID, "reason", why)
			s.emit("halite/relay/"+relayID+"/refused", relayID, map[string]any{
				"node_id": sub.NodeID, "reason": why,
			})
			continue
		}
		names = append(names, sub.NodeID)

		if len(sub.Grains) == 0 {
			continue
		}
		if _, err := s.nodes().Record(&NodeData{
			NodeID: sub.NodeID, Grains: sub.Grains,
			Version: sub.Version, LastSeen: s.now(),
		}); err != nil && !errors.Is(err, errNoNodeCache) {
			s.warn("could not record a relayed node",
				"relay", relayID, "node_id", sub.NodeID, "error", err.Error())
		}
	}
	return names, nil
}

// relayMayNotClaim says why relayID may not claim nodeID, or "".
//
// **A relay is bound to the names it was given** (issue 321, M-15). It
// used to be bound by nothing but the policy's `relay.proxy`, which says
// a node may relay and not for whom, so a relay could name any node id
// the upstream did not have connected at that moment: the upstream then
// routed that node's jobs to the relay, took returns for it, and wrote
// the relay's grains for it into the node cache, which is what targeting
// reads. DIVERGENCE 1.9 said a relay "cannot claim a node connected to
// the upstream itself"; it held for routing at the instant of the claim
// and for nothing else.
//
// Two rules now. A relay claims only names matching its globs in
// `relay_subordinates`, and a relay with no entry claims nothing. And no
// relay claims a name that has its own record in this hub's key store,
// in any state, connected or not: that node holds a key here, and a
// relay's say-so is not a substitute for it.
func (s *Server) relayMayNotClaim(relayID, nodeID string) string {
	globs := s.RelaySubordinates[relayID]
	if len(globs) == 0 {
		return fmt.Sprintf("relay_subordinates names no nodes for %s", relayID)
	}
	matched := false
	for _, g := range globs {
		if target.MatchGlob(g, nodeID) {
			matched = true
			break
		}
	}
	if !matched {
		return fmt.Sprintf("%s matches none of %s's relay_subordinates %v", nodeID, relayID, globs)
	}
	if s.Authority != nil && s.Authority.Store != nil {
		if _, err := s.Authority.Store.Get(nodeID); err == nil {
			return fmt.Sprintf("%s is enrolled with this hub directly", nodeID)
		}
	}
	return ""
}

// relayUpdate is POST /v1/relay: a relay saying its fleet changed.
//
// On a change rather than on a timer, because a hub that learns about a
// new node a minute late is a hub that silently left it out of every
// job in that minute — and reported nothing, because it did not know
// the node existed.
func (s *Server) relayUpdate(w http.ResponseWriter, r *http.Request, relayID string) {
	var req transport.RelayUpdate
	// Its own bound, not MaxGrainsPayload, which is one node's grains and
	// was what this read under while an update carried every node behind
	// the relay: 25,000 simulated nodes were about 5 MB, and every update
	// was refused (DIVERGENCE 5.777). A relay keeps each part under
	// RelayUpdatePart.
	if err := transport.ReadJSON(w, r, transport.MaxRelayUpdateBody, &req); err != nil {
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
		return
	}
	// The same refusal the subscribe path gives. This handler did not look
	// at `accept_relays`, so a node the policy allowed `relay.proxy` could
	// register subordinates, and have their jobs routed to it, on a hub that
	// had said it takes no relays (DIVERGENCE 5.507).
	//
	// What is not checked here is that the relay has a stream open: the
	// relay announces itself concurrently with opening one (relay.session),
	// so the update can legitimately arrive first, and refusing it would
	// leave the relay's spool waiting for the next attempt. An update that
	// arrives with no stream is held by the fleet until one does, and
	// dropped if none does within relayAnnounceGrace (DIVERGENCE 5.533).
	if !s.AcceptRelays {
		transport.WriteError(w, http.StatusForbidden, transport.CodeRefused,
			errors.New("this hub does not accept relays; set `accept_relays: true` on it"))
		return
	}
	decision := s.Policy.Authorize(policy.Request{
		Principal: "node:" + relayID,
		Fun:       "relay.proxy",
		Runner:    true,
	})
	s.countDecision(decision)
	if !decision.Allowed {
		transport.WriteError(w, http.StatusForbidden, transport.CodeRefused,
			fmt.Errorf("this node is not permitted to relay: %s", decision.Reason))
		return
	}

	names, err := s.recordSubordinates(relayID, req.Subordinates)
	if err != nil {
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
		return
	}
	s.fleet().RelayChange(relayID, req.Reset, names, req.Left)
	s.info("relay fleet changed",
		"relay", relayID, "joined", len(names), "left", len(req.Left), "reset", req.Reset)
	transport.WriteJSON(w, http.StatusOK, map[string]any{"subordinates": len(names)})
}

// relayReturn reports whether a return arriving on a relay's
// certificate is for a node that relay proxies for.
//
// A relay may post a return for its own subordinates and for nobody
// else. Without this check a relay could file a return for any node in
// the estate, which is a job that looks like it succeeded.
func (s *Server) relayMayReturn(relayID, nodeID string) bool {
	if relayID == nodeID {
		return true
	}
	via, ok := s.fleet().RelayFor(nodeID)
	return ok && via == relayID
}

// targetableNodes is every node a job on this hub may match: the ones
// whose keys it accepted, and the subordinates of its relays.
//
// A relayed node has no key here and never will — the relay issued it,
// which is the whole of the arrangement in SPEC 5.3. Resolving against
// the keystore alone left every relayed node untargetable while
// Connected cheerfully reported it as up, so a job aimed at one matched
// nothing and said so as if the node were absent.
func (s *Server) targetableNodes() ([]string, error) {
	// Accepted, not List: this runs for every job dispatched, and List
	// copies every node's record to be read for its ID (DIVERGENCE
	// 5.671).
	accepted, err := s.Authority.Store.Accepted(s.now())
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(accepted))
	out := accepted
	for _, id := range accepted {
		seen[id] = true
	}
	for node := range s.fleet().Relayed() {
		if seen[node] {
			continue
		}
		seen[node] = true
		out = append(out, node)
	}
	sort.Strings(out)
	return out, nil
}

// targetableAmong is targetableNodes for the ids a target names: those of
// them that are accepted, or reached through a relay, in node ID order.
// It does not list the estate to find them.
func (s *Server) targetableAmong(named []string) ([]string, error) {
	named = slices.Clone(named)
	slices.Sort(named)
	named = slices.Compact(named)
	out, err := s.Authority.Store.AcceptedAmong(s.now(), named)
	if err != nil {
		return nil, err
	}
	for _, id := range named {
		if _, accepted := slices.BinarySearch(out, id); accepted {
			continue
		}
		if _, relayed := s.fleet().RelayFor(id); relayed {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, nil
}
