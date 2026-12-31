package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/transport"
)

// subscribe is the long-lived stream of SPEC 6.2: the hub writes NDJSON
// to the node until one of them goes away.
func (s *Server) subscribe(w http.ResponseWriter, r *http.Request, nodeID string) {
	// SPEC 6.5's connection cap, asked before the body is read so that a
	// node the hub will not hold is not first allowed to hand it a
	// megabyte of grains. Asked again, and decided, where the stream is
	// attached; see Fleet.full.
	max := s.maxNodeConnections()
	if s.fleet().full(nodeID, max) {
		s.refuseOverCap(w, nodeID, max)
		return
	}

	var req transport.SubscribeRequest
	if err := transport.ReadJSON(w, r, transport.MaxGrainsPayload, &req); err != nil {
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
		return
	}
	// The body may say who it is; the certificate decides. A
	// disagreement is not resolved in either direction, because a node
	// that believes it is called something else is a real problem and
	// silently overruling it hides it.
	if req.NodeID != "" && req.NodeID != nodeID {
		transport.WriteError(w, http.StatusForbidden, transport.CodeRefused,
			fmt.Errorf("the certificate says %s and the request says %s", nodeID, req.NodeID))
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		transport.WriteError(w, http.StatusInternalServerError, transport.CodeInternal,
			errors.New("this connection cannot stream"))
		return
	}

	now := s.now()
	// The grains a node reports are what targeting on a grain reads,
	// and they are recorded before the stream opens: a job dispatched
	// in the same second as a node connects should not miss it. Recorded
	// in memory and written afterwards (Report), so that the node is not
	// held out of the fleet while the disk takes the write: on UFS, with
	// 20,000 nodes connecting for the first time, a job sent when all were
	// connected missed over 200 of them (DIVERGENCE 5.797).
	if len(req.Grains) > 0 || req.Version != "" {
		// A report that carries a version and no grains does not erase the
		// ones the hub holds. The node sends nil when it cannot encode its
		// grains (`grainsJSON` logs and returns nothing), and this wrote
		// that over the cache: every target on a grain then matched nothing
		// for that node until its next refresh, which is the silent miss
		// SPEC 8.3 says must be annotated and not hidden. The grains it did
		// report earlier keep their own age, so `grain_stale_after` still
		// says how old they are: the time recorded is when they were
		// reported, not when the node last connected. DIVERGENCE 5.523.
		grains, seen := req.Grains, now
		if len(grains) == 0 {
			if old, err := s.nodes().Get(nodeID); err == nil {
				grains, seen = old.Grains, old.LastSeen
			}
		}
		// Report, as Record does it, not Put: a node reconnecting with the
		// grains it already reported writes nothing (DIVERGENCE 5.770).
		recorded := s.nodes().Report(&NodeData{
			NodeID:   nodeID,
			Grains:   grains,
			Version:  req.Version,
			LastSeen: seen,
		})
		go func() {
			if r := <-recorded; r.err != nil && !errors.Is(r.err, errNoNodeCache) {
				s.warn("could not record what a node reported", "node_id", nodeID, "error", r.err.Error())
			}
		}()
	}

	// A relay presents itself upstream as a single client and names the
	// nodes behind it. SPEC 5.3.
	relayDepth := 0
	if req.Relay {
		var err error
		if relayDepth, err = s.acceptRelay(nodeID, req); err != nil {
			transport.WriteError(w, http.StatusForbidden, transport.CodeRefused, err)
			return
		}
	}

	st, ok := s.fleet().attachLimited(nodeID, now, max)
	if !ok {
		// Lost the last slot to a node that passed the check above at
		// the same moment. Its grains are recorded, which is harmless:
		// they are what it reported, and it is enrolled. A relay's
		// routes are not applied without a stream (Fleet.Relay holds
		// them as pending, for relayAnnounceGrace), so a relay refused
		// here routes nothing.
		s.refuseOverCap(w, nodeID, max)
		return
	}

	s.m().nodeConnects.Inc()
	// Why a stream ended is the useful half: a node that went away and
	// one the hub cut off are different incidents, and a stream that
	// ended because the write failed is a third.
	reason := "client_gone"

	s.info("node connected", "node_id", nodeID, "version", req.Version, "grains_bytes", len(req.Grains))
	s.emit(tagNodeStart(nodeID), nodeID, map[string]any{"version": req.Version})
	s.emit("halostat/presence/change", nodeID, map[string]any{
		"connected": s.fleet().ConnectedCount(), "joined": nodeID,
	})
	defer func() {
		// Detached first, so that the count below is the fleet without
		// this node; it was taken before, and a node leaving an estate of
		// one reported one connected.
		current := s.fleet().detach(st)
		s.m().nodeDisconnects.With(reason).Inc()
		if !current {
			// A second connection from this identity replaced this one,
			// which is how a reconnecting node, or relay, arrives while the
			// hub has not yet noticed the old peer is gone. This handler
			// returning is then the old stream ending and nothing else: the
			// node has not stopped, and the routes a relay registered are
			// the new connection's, which `dropRelay` removes by relay name
			// and cannot tell from this one's. Both used to run, so a relay
			// that reconnected had its subordinates forgotten until it next
			// sent an update, and a reactor on `node/<id>/stop` was told
			// about a node that was connected. DIVERGENCE 5.506.
			s.info("a node's earlier connection ended; it has reconnected", "node_id", nodeID)
			return
		}
		if req.Relay {
			s.fleet().dropRelay(nodeID)
		}
		s.info("node disconnected", "node_id", nodeID)
		s.emit(tagNodeStop(nodeID), nodeID, nil)
		s.emit("halostat/presence/change", nodeID, map[string]any{
			"connected": s.fleet().ConnectedCount(), "left": nodeID,
		})
	}()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(transport.HeaderPingInterval, s.pingInterval().String())
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	// Anything this node missed while it was away, per SPEC 9.5's
	// `queue` policy. After the stream is open, so a delivery has
	// somewhere to go.
	s.goBackground(func() { s.deliverQueued(nodeID) })
	if req.Relay {
		// And for the nodes behind a relay, routed when its stream
		// attached (DIVERGENCE 5.808).
		s.goBackground(func() {
			var behind []string
			for node, via := range s.fleet().Relayed() {
				if via == nodeID {
					behind = append(behind, node)
				}
			}
			s.deliverQueuedVia(behind)
		})
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	write := func(msg transport.Message) error {
		if err := enc.Encode(msg); err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}

	// A relay is told how deep it is before anything else, so that its own
	// hub knows where it sits before a relay behind it asks (DIVERGENCE
	// 5.780).
	if req.Relay {
		if err := write(transport.Message{T: transport.MsgRelayDepth, Depth: relayDepth}); err != nil {
			reason = "write_failed"
			return
		}
	}

	ticker := time.NewTicker(s.pingInterval())
	defer ticker.Stop()
	var seq int64

	for {
		select {
		case <-r.Context().Done():
			return
		case <-st.done:
			reason = "hub_closed"
			return
		case msg := <-st.out:
			if err := write(*msg); err != nil {
				reason = "write_failed"
				return
			}
			if msg.Final {
				reason = "final_message"
				return
			}
		case <-ticker.C:
			seq++
			// A ping is how a node tells a quiet hub from a dead one,
			// and how the hub learns the connection is gone: a write
			// to a vanished peer is what fails.
			if err := write(transport.Message{T: transport.MsgPing, Seq: seq}); err != nil {
				reason = "ping_failed"
				return
			}
		}
	}
}

func (s *Server) fleet() *Fleet {
	// A caller that set one keeps it. The first cut replaced it
	// unconditionally, so the field's own documentation — "a caller may
	// set one to share it" — was false the moment anything touched the
	// fleet, and a relay holding a reference to the shared one watched
	// a fleet nothing connected to.
	s.fleetOnce.Do(func() {
		if s.Fleet == nil {
			s.Fleet = newFleet()
		}
	})
	return s.Fleet
}

// Revoke withdraws a node's enrollment and acts on it at once: the
// serial reaches the handshake denylist, and the node is told on its
// own stream that it should stop, per SPEC 7.4.
func (s *Server) Revoke(nodeID, reason string) error {
	_, err := s.revokeBy("", "", nodeID, reason)
	return err
}

// revokeBy is Revoke for a caller who is somebody: the `key.revoke` runner
// has a principal, and the event it publishes says who. It answers with the
// record, which the runner returns. onBehalfOf is the operator a delegated
// caller acts for (actingFor), and empty for a direct one.
//
// The runner used to call the key store itself. That withdrew the
// enrollment and published nothing, and left the node's stream open until
// the reconcile loop's next pass (two seconds, and never on a hub run
// without it); `Revoke` above, which does both, had no caller. DIVERGENCE
// 5.511.
func (s *Server) revokeBy(principal, onBehalfOf, nodeID, reason string) (*keystore.Record, error) {
	rec, err := s.Authority.Revoke(nodeID, reason)
	if err != nil {
		return nil, err
	}
	s.announceKey(principal, onBehalfOf, nodeID, "revoke", map[string]any{"reason": reason})
	s.fleet().Disconnect(nodeID, reason)
	s.info("enrollment revoked", "node_id", nodeID, "reason", reason, "principal", principal, "on_behalf_of", onBehalfOf)
	return rec, nil
}

// announceKey publishes a key lifecycle action as `halostat/key/<node>/<action>`,
// naming the principal when there is one. The handbook describes this
// namespace as the audit trail of acceptances and revocations; until the
// key runners called this, only a renewal and the unused `Revoke` ever wrote
// to it.
//
// onBehalfOf is the operator a delegated caller acts for. Through the API
// the principal is the API's certificate, and an audit trail that names
// `cert:CN=api` for every key an operator accepted or revoked there names
// nobody; it is written as `on_behalf_of` beside the principal, as a job's
// and an orchestration's record carry it (issue 649).
func (s *Server) announceKey(principal, onBehalfOf, nodeID, action string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	if principal != "" {
		data["principal"] = principal
	}
	if onBehalfOf != "" {
		data["on_behalf_of"] = onBehalfOf
	}
	s.keyWatch.note(nodeID, action)
	s.emit(tagKey(nodeID, action), nodeID, data)
}

// keyWatch is what the reconcile loop last saw of each node's key record, so
// that it can say what changed since.
//
// `halostat-hub keys accept|reject|revoke|delete` run at a terminal is another
// process, which changes the store and publishes nothing: the bus, which
// SPEC 17.1 says carries `halostat/key/<id>/...`, had no record of a key being
// accepted or revoked that way, and a reaction on `halostat/key/*/revoke` never
// fired for it. The store is the channel between the two processes (see
// Reconcile), so the loop that reads it announces what it finds changed
// (DIVERGENCE 5.536).
//
// The runners record what they announce here, so a change this process made
// and published is not published again when the loop reads it back.
type keyWatch struct {
	mu     sync.Mutex
	state  map[string]keystore.State
	primed bool
}

// note records the state a published action leaves a key in.
func (w *keyWatch) note(nodeID, action string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.primed {
		return
	}
	switch action {
	case "accept":
		w.state[nodeID] = keystore.Accepted
	case "reject":
		w.state[nodeID] = keystore.Rejected
	case "revoke":
		w.state[nodeID] = keystore.Revoked
	case "delete":
		delete(w.state, nodeID)
	}
}

// keyChange is one key whose state is not the one last seen.
type keyChange struct {
	NodeID, Action, Reason string
}

// diff answers with what changed since the last call, and remembers the new
// state. The first call only learns: a hub that starts announcing every key it
// has ever held would be announcing history.
//
// A record that appears with no earlier state is a node that enrolled, and
// is not announced here: enrolment is the hub's own path and has its own
// events. Only a change to a key already known is a decision somebody made.
func (w *keyWatch) diff(records []*keystore.Record) []keyChange {
	w.mu.Lock()
	defer w.mu.Unlock()
	current := make(map[string]keystore.State, len(records))
	reason := map[string]string{}
	for _, rec := range records {
		current[rec.NodeID] = rec.State
		reason[rec.NodeID] = rec.Reason
	}
	if !w.primed {
		w.state, w.primed = current, true
		return nil
	}
	var out []keyChange
	for id, st := range current {
		old, had := w.state[id]
		if !had || old == st {
			continue
		}
		switch st {
		case keystore.Accepted:
			out = append(out, keyChange{id, "accept", ""})
		case keystore.Rejected:
			out = append(out, keyChange{id, "reject", reason[id]})
		case keystore.Revoked:
			out = append(out, keyChange{id, "revoke", reason[id]})
		}
	}
	for id := range w.state {
		if _, still := current[id]; !still {
			out = append(out, keyChange{id, "delete", ""})
		}
	}
	w.state = current
	sort.Slice(out, func(i, j int) bool {
		if out[i].NodeID != out[j].NodeID {
			return out[i].NodeID < out[j].NodeID
		}
		return out[i].Action < out[j].Action
	})
	return out
}

// Reconcile keeps the running hub's handshake denylist in step with the
// key store on disk.
//
// `halostat-hub keys revoke` is a separate process from `halostat-hub
// serve`, and the denylist SPEC 7.4 asks for lives in the serving
// process's memory. Rather than an IPC channel for one message, the
// store is the channel: the record on disk is the decision, and the
// server follows it within one interval. When both happen in the same
// process -- an operator API, or a test -- Revoke above is immediate
// and this loop finds nothing to do.
func (s *Server) Reconcile(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.reconcileOnce(); err != nil {
				s.warn("reading the key store", "error", err.Error())
			}
		}
	}
}

func (s *Server) reconcileOnce() error {
	records, err := s.Authority.Store.List()
	if err != nil {
		return err
	}
	deleted, err := s.Authority.Store.ListDeleted()
	if err != nil {
		return err
	}
	s.reconcileCAs(records)
	// What was decided in another process, announced as the runners announce
	// theirs. After the stream-ending work below would be as good; before it
	// is what keeps the event ahead of the node's own `stop`.
	for _, c := range s.keyWatch.diff(records) {
		data := map[string]any{"via": "terminal"}
		if c.Reason != "" {
			data["reason"] = c.Reason
		}
		s.announceKey("", "", c.NodeID, c.Action, data)
	}
	revoker := s.Authority.Revoker
	now := s.now()
	// A certificate whose record was deleted, by whichever process. The
	// node is told only while no accepted record has taken its name: one
	// that has enrolled again is holding a different certificate, and its
	// stream is not the one to end.
	accepted := map[string]bool{}
	for _, rec := range records {
		if rec.State == keystore.Accepted {
			accepted[rec.NodeID] = true
		}
	}
	for _, d := range deleted {
		if !d.Live(now) {
			continue
		}
		if revoker != nil {
			revoker.Revoke(d.Serial, d.Reason)
		}
		// What the hub kept for the node goes too, whichever process
		// deleted the record: `halostat-hub keys delete` at a terminal never
		// reaches the runner. Not for a name that has enrolled again, whose
		// record is somebody else's now. DIVERGENCE 5.521.
		if !accepted[d.NodeID] {
			s.forgetNode(d.NodeID)
		}
		if !accepted[d.NodeID] && s.fleet().Disconnect(d.NodeID, d.Reason) {
			s.info("a node's record was deleted elsewhere; the node has been told",
				"node_id", d.NodeID, "reason", d.Reason)
		}
	}
	for _, rec := range records {
		// A serial a renewal replaced, whichever process renewed it.
		// The one that did denylisted it in its own memory, which is
		// not this hub's when the renewal came from the command line
		// or from before a restart (issue 321, M-05).
		if revoker != nil {
			for _, sup := range rec.Superseded {
				if sup.Live(now) {
					revoker.Revoke(sup.Serial, keystore.ReasonSuperseded)
				}
			}
		}
		if rec.Serial == "" {
			continue
		}
		switch rec.State {
		case keystore.Revoked:
			if revoker != nil {
				for _, c := range rec.Current() {
					revoker.Revoke(c.Serial, reasonOr(rec.Reason))
				}
			}
			if s.fleet().Disconnect(rec.NodeID, reasonOr(rec.Reason)) {
				s.info("enrollment revoked elsewhere; the node has been told",
					"node_id", rec.NodeID, "reason", reasonOr(rec.Reason))
			}
		case keystore.Accepted:
			// A record that was revoked and then accepted again -- a
			// rebuilt machine, say -- must come off the denylist, or
			// it enrols successfully and then cannot connect. Decided
			// again under the store's lock, not from this snapshot,
			// which a revoke made since would contradict. Only for a
			// serial that is denied, which is rare, so that a tick does
			// not take the lock once a node. DIVERGENCE 5.948.
			if revoker == nil {
				continue
			}
			for _, c := range rec.Current() {
				if _, denied := revoker.Revoked(c.Serial); !denied {
					continue
				}
				if err := s.Authority.AllowAccepted(rec.NodeID, c.Serial); err != nil {
					s.warn("could not decide whether an accepted node's serial comes off the denylist",
						"node_id", rec.NodeID, "error", err.Error())
				}
			}
		}
	}
	return nil
}

func reasonOr(reason string) string {
	if reason == "" {
		return "enrollment revoked"
	}
	return reason
}

// forgetNode drops what the hub keeps for a node whose key record has been
// deleted: the mine it published and the grains it reported.
//
// Deleting the record left both. The mine is served to other nodes, so a
// decommissioned host stayed in the backend list a load balancer's state
// built from `mine.get`, until somebody knew to run `cache.clear_mine`; and a
// node cache entry for a name nothing can connect as is clutter that a grain
// survey reads. Revocation is not deletion and does not call this: a revoked
// record can be accepted again, and the node has not been removed from the
// estate. A name that enrols again publishes and reports afresh. DIVERGENCE
// 5.521.
func (s *Server) forgetNode(nodeID string) {
	if err := s.mine().Delete(nodeID, ""); err != nil && !errors.Is(err, errNoMineStore) {
		s.warn("could not clear a deleted node's mine", "node_id", nodeID, "error", err.Error())
	}
	if err := s.nodes().Delete(nodeID); err != nil && !errors.Is(err, errNoNodeCache) {
		s.warn("could not clear a deleted node's cached grains", "node_id", nodeID, "error", err.Error())
	}
}
