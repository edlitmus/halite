package hub

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/target"
	"github.com/halostat/halostat/internal/transport"
)

// RelayDepth is how many relays a connection may be behind. Zero takes
// SPEC 5.3's default of two.
func (s *Server) relayDepth() int {
	if s.MaxRelayDepth > 0 {
		return s.MaxRelayDepth
	}
	return transport.MaxRelayDepth
}

// BehindUnknown is how deep a relay's own hub is before its upstream has
// said: it accepts no relay until then.
const BehindUnknown = -1

// SetBehindRelays says how many relays this hub is behind. The relay
// that runs on a hub sets it from what its upstream tells it, one more
// than its own depth, and sets BehindUnknown before that.
//
// The limit is enforced where a relay connects, and that hub has to know
// where it sits itself. It used to take the connecting relay's word, and
// the word was always 0: Options.Depth was never set, because nothing
// could have told the relay what to set it to. Two tiers were accepted at
// depth 0 and 1 by accident of who connected to whom, and a third would
// have been accepted at depth 1 (DIVERGENCE 5.780).
func (s *Server) SetBehindRelays(n int) { s.behindRelays.Store(int64(n)) }

// BehindRelays is how many relays this hub is behind, or BehindUnknown.
func (s *Server) BehindRelays() int { return int(s.behindRelays.Load()) }

// acceptRelay records the nodes a relay proxies for, and answers with how
// many relays it is behind.
//
// Authorized as `relay.proxy`, which SPEC 23.1 makes a permission set
// of its own: a relay's certificate covers proxying for its subordinate
// nodes and nothing else, so a compromised relay is a relay rather than
// an operator.
func (s *Server) acceptRelay(relayID string, req transport.SubscribeRequest) (int, error) {
	if !s.AcceptRelays {
		// Off by default, and a refusal rather than a silent
		// downgrade to an ordinary node connection: an estate that has
		// not decided to run relays should not acquire one because
		// somebody set a flag on a hub in a branch office.
		return 0, fmt.Errorf("this hub does not accept relays; set `accept_relays: true` on it")
	}
	decision := s.Policy.Authorize(policy.Request{
		Principal: "node:" + relayID,
		Fun:       "relay.proxy",
		Runner:    true,
	})
	s.countDecision(decision)
	if !decision.Allowed {
		return 0, fmt.Errorf("this node is not permitted to relay: %s", decision.Reason)
	}
	// The deeper of what the relay says and where this hub sits. The
	// relay's own figure is what its upstream last told it, and a relay
	// that moved to a deeper upstream would claim the shallower one until
	// the new one said; this hub's own figure is the one it can vouch for.
	behind := int(s.behindRelays.Load())
	if behind < 0 {
		return 0, fmt.Errorf("this hub is a relay whose upstream has not yet said how deep it is, " +
			"so it cannot tell whether a relay behind it would pass relay_max_depth; " +
			"it accepts one once its upstream connection is open")
	}
	depth := max(req.Depth, behind)
	if depth >= s.relayDepth() {
		// SPEC 5.3 caps this because unbounded nesting is how syndic
		// estates become undebuggable: a job that does not arrive has
		// to be traced through however many tiers somebody built.
		return 0, fmt.Errorf("this connection is %d relays deep and the limit is %d",
			depth+1, s.relayDepth())
	}

	names, err := s.recordSubordinates(relayID, req.Subordinates)
	if err != nil {
		return 0, err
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
		"relay", relayID, "subordinates", len(names), "depth", depth+1)
	s.emit("halostat/relay/"+relayID+"/connected", relayID, map[string]any{
		"subordinates": len(names), "depth": depth + 1,
	})
	return depth, nil
}

// recordSubordinates writes each subordinate's grains into the node
// cache, so targeting upstream works on a relayed node exactly as on a
// directly connected one.
//
// **Recorded in memory and written afterwards** (NodeCache.Report), as a
// direct node's connection is (DIVERGENCE 5.797). This called Record, which
// waits for the disk, a node after another, and the relay's update was
// answered only after the last. An unchanged report writes nothing (5.770),
// so that was cheap until the held records were older than half of
// grain_stale_after, or not there: then every node took a temporary file,
// a sync, a rename and a directory sync, in a row, and a relay sends its
// fleet in parts of RelayUpdateNodes, one at a time. On AWS a middle
// relay's reset went at one 1,000-node part every 8.3 s, and since a
// relay's drain waits for its sync, it looked dead for minutes (DIVERGENCE
// 5.808.8, 5.808.12). The report is what a dispatch reads from the moment
// Report returns, so nothing a part makes targetable waits for its file.
//
// What a failed write costs is a warning per part, not per node: a part
// names up to 1,000, and a disk that refuses one refuses them all.
func (s *Server) recordSubordinates(relayID string, subordinates []transport.Subordinate) ([]string, error) {
	var written []<-chan recordResult
	defer func() {
		if len(written) > 0 {
			go s.warnUnwritten(relayID, written)
		}
	}()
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
		if !s.relayMayClaim(relayID, sub.NodeID) {
			continue
		}
		names = append(names, sub.NodeID)

		if len(sub.Grains) == 0 {
			continue
		}
		written = append(written, s.nodes().Report(&NodeData{
			NodeID: sub.NodeID, Grains: sub.Grains,
			Version: sub.Version, LastSeen: s.now(),
		}))
	}
	return names, nil
}

// warnUnwritten waits for a part's node writes and says, once, how many
// failed and the first reason.
func (s *Server) warnUnwritten(relayID string, written []<-chan recordResult) {
	failed, first := 0, ""
	for _, done := range written {
		if r := <-done; r.err != nil && !errors.Is(r.err, errNoNodeCache) {
			if failed == 0 {
				first = r.err.Error()
			}
			failed++
		}
	}
	if failed > 0 {
		s.warn("could not record relayed nodes",
			"relay", relayID, "failed", failed, "of", len(written), "error", first)
	}
}

// relayMayClaim reports whether relayID may claim nodeID, and when it may
// not, says so. A refused name is left out rather than failing the relay's
// whole list: one stray name must not take every other node behind it out
// of reach. Said, because a node nobody can target is an incident if
// nobody is told.
func (s *Server) relayMayClaim(relayID, nodeID string) bool {
	why := s.relayMayNotClaim(relayID, nodeID)
	if why == "" {
		return true
	}
	s.warn("a relay named a node it may not claim", "relay", relayID, "node_id", nodeID, "reason", why)
	s.emit("halostat/relay/"+relayID+"/refused", relayID, map[string]any{
		"node_id": nodeID, "reason": why,
	})
	return false
}

// claimableNames is the names a relay gave as absent that it may claim.
// The same rules as a reachable node's (relayMayNotClaim): a relay that
// could name any node absent could make a job report as missing a node
// that is not behind it at all. A name that could not be a node's refuses
// the update, as recordSubordinates does.
func (s *Server) claimableNames(relayID string, ids []string) ([]string, error) {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		switch {
		case id == "":
			return nil, errors.New("a relay named an absent node with no id")
		case id == relayID:
			return nil, fmt.Errorf("%s named itself as its own absent subordinate", relayID)
		case strings.ContainsAny(id, "/\\ \t"):
			return nil, fmt.Errorf("%q is not a usable node id", id)
		}
		if s.relayMayClaim(relayID, id) {
			out = append(out, id)
		}
	}
	return out, nil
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
		// Only a record that is not there lets a relay claim the name.
		// One that cannot be read -- a root-written file with the wrong
		// owner, say -- let the claim through, and the node's jobs went
		// by way of the relay (finding 114 of the 2026-12-10 audit,
		// DIVERGENCE 5.952).
		_, err := s.Authority.Store.Get(nodeID)
		if err == nil {
			return fmt.Sprintf("%s is enrolled with this hub directly", nodeID)
		}
		if !errors.Is(err, keystore.ErrNotFound) {
			return fmt.Sprintf("%s's key record cannot be read, so it is not known not to be enrolled directly: %v", nodeID, err)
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
	absent, err := s.claimableNames(relayID, req.Absent)
	if err != nil {
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
		return
	}
	s.fleet().RelayChange(relayID, req.Reset, names, absent, req.Left)
	if len(names) > 0 {
		// Jobs queued for these nodes while their relay was away. With no
		// stream yet the send fails and the job stays queued, and the
		// stream's opening looks again.
		s.goBackground(func() { s.deliverQueuedVia(names) })
	}
	s.info("relay fleet changed",
		"relay", relayID, "joined", len(names), "absent", len(absent), "left", len(req.Left), "reset", req.Reset)
	transport.WriteJSON(w, http.StatusOK, map[string]any{"subordinates": len(names)})
}

// relayReturn reports whether a return arriving on a relay's
// certificate is for a node that relay proxies for.
//
// A relay may post a return for its own subordinates and for nobody
// else. Without this check a relay could file a return for any node in
// the estate, which is a job that looks like it succeeded.
//
// A node the upstream holds absent for that relay counts too (Fleet.lost).
// The relay spooled its return while its upstream was away, and the node
// has disconnected from the relay since; the relay still speaks for it,
// and says so (5.808.3). Refusing it held up every return spooled behind it:
// on loopback, 2,000 returns from nodes that had gone, the first refused and
// the rest waiting for the relay to reconnect (DIVERGENCE 5.808.6).
func (s *Server) relayMayReturn(relayID, nodeID string) bool {
	if relayID == nodeID {
		return true
	}
	via, ok := s.fleet().HeldBy(nodeID)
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
	// With the nodes of a relay that is down: they match, and the job
	// reports them absent (DIVERGENCE 5.808).
	for _, relayed := range []map[string]string{s.fleet().Relayed(), s.fleet().Lost()} {
		for node := range relayed {
			if seen[node] {
				continue
			}
			seen[node] = true
			out = append(out, node)
		}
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
		if s.fleet().Targetable(id) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, nil
}
