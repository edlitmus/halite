package hub

import (
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/transport"
)

// Fleet is the set of nodes with a live subscribe stream.
//
// One stream per node: a second connection from the same identity
// replaces the first, because a node that reconnected after a network
// partition would otherwise leave a stream nobody is reading behind,
// and jobs would be delivered into it.
type Fleet struct {
	mu      sync.Mutex
	streams map[string]*stream
	// via maps a subordinate node to the relay whose stream reaches
	// it. SPEC 5.3: a relay presents itself upstream as a single
	// client, so a job for a node behind one is written to the relay's
	// stream and the relay dispatches it onward.
	via map[string]string
	// lost holds the nodes a relay reached when its stream ended, by that
	// relay. They are not routes: nothing is sent through them, nothing
	// counts them connected, and RelayFor does not answer for them. They
	// are kept so that a job sent during the relay's outage matches them
	// and reports them absent, as it does a node connected directly that
	// has gone, whose accepted key keeps it targetable. Forgetting them
	// made a ping during a leaf relay's restart report "75,000 matched, 0
	// absent" with 25,000 nodes missing (DIVERGENCE 5.808).
	//
	// A relay that is up puts nodes here too: the ones it names as absent
	// (its own nodes that have gone, with their keys still accepted there,
	// and the nodes of its relays that have gone), and the ones a reset of
	// its list no longer names. Both were forgotten, which made 5.808 hold
	// only while the relay itself had no stream: on AWS a middle relay that
	// came back reset its list to nothing, its leaves not yet back, and a
	// leaf relay's middle said the leaf's 25,000 nodes had left, and each
	// time the ping matched without reporting the missing nodes absent
	// (DIVERGENCE 5.808.2, 5.808.3).
	//
	// An entry ends when a relay names the node as reachable, when the
	// relay it is held for says the node left, or when the hub restarts.
	// `left` is now a relay saying the node is gone from it, its key no
	// longer accepted there, and not that it disconnected. A node the
	// relay let go while it had no session here, or that a relay restarted
	// without, cannot be told apart from one still coming back, so it
	// stays here, absent from every job, until the hub restarts; that is
	// the same as a directly connected node whose machine was thrown away
	// with its key still accepted, and it is the loud failure rather than
	// the quiet one.
	lost map[string]string
	// restored is what the hub knew of its relays' nodes when it last
	// stopped, read back at start (Server.restoreRelayRoutes). Each entry
	// is targetable and absent, as a lost one is, until its relay names
	// it, names it absent or says it left, or its time runs out. A route
	// or a lost entry for the same node is newer, and wins.
	//
	// It is not put in lost because a lost entry outlives a relay's reset
	// (5.808.2), and nothing here is current: a node that left its relay
	// while the hub was down would be absent from every job for good. The
	// deadline is what ends that one.
	restored map[string]restoredRoute
	// pending holds the subordinates a relay announced while it had no
	// stream here, until it has one or they are too old to believe. See
	// Relay.
	pending map[string]pendingRelay
	// now is the clock; tests move it.
	now func() time.Time
}

// pendingRelay is one relay's announcement waiting for its stream.
type pendingRelay struct {
	subordinates []string
	// absent is the nodes it named as absent (see Fleet.lost).
	absent []string
	at     time.Time
}

// restoredRoute is one relayed node remembered from before the hub started.
type restoredRoute struct {
	relay string
	until time.Time
}

// relayAnnounceGrace is how long an announcement from a relay with no stream
// waits for one. The relay announces concurrently with opening its stream, so
// the two arrive within moments of each other; past this the announcement is
// from a relay that has gone, and the routes it names reach nothing. The number
// is chosen, not measured.
const relayAnnounceGrace = 30 * time.Second

// stream is one node's outbound queue.
type stream struct {
	nodeID string
	// out holds pointers, not messages. A buffered channel allocates its
	// whole buffer when it is made, and transport.Message is 312 bytes,
	// so a queue of queueDepth messages cost every connected node 19 KiB
	// whether anything was ever queued or not: 381 MiB held by a hub at
	// 20,000 nodes, 44% of its idle heap in a profile. Of pointers it is
	// 512 bytes. The message a pointer names is allocated per send, which
	// is garbage the size of one message per node per job.
	//
	// It also shrank the subscribe goroutine's stack: with values, each
	// receive and write copied 312 bytes, and stacks at 20,000 nodes fell
	// from 841 to 564 MiB with the same 60,010 goroutines. That part is
	// inferred from the totals, not profiled. DIVERGENCE 5.661.
	out chan *transport.Message
	// done is closed when the stream is replaced or shut down, so a
	// handler blocked on a write wakes up.
	done chan struct{}
	once sync.Once
	// since is when the node connected, for `keys list` and the
	// operator's question "is it up".
	since time.Time
}

func (st *stream) close() {
	st.once.Do(func() { close(st.done) })
}

// queueDepth is how far a node may fall behind before the hub stops
// pretending it is keeping up. A slow node must not hold the hub's
// memory, and a dropped job is visible in the return; a hub that grows
// without bound is not visible until it is fatal.
const queueDepth = 64

func newFleet() *Fleet {
	return &Fleet{
		streams:  map[string]*stream{},
		via:      map[string]string{},
		lost:     map[string]string{},
		restored: map[string]restoredRoute{},
		pending:  map[string]pendingRelay{},
		now:      time.Now,
	}
}

// Restore holds each node as absent for its relay until the relay speaks
// for it or until passes (see Fleet.restored).
func (f *Fleet) Restore(routes map[string]string, until time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.restored == nil {
		f.restored = map[string]restoredRoute{}
	}
	for node, relay := range routes {
		f.restored[node] = restoredRoute{relay: relay, until: until}
	}
}

// restoredRelay answers with the relay a node is held for from before the
// start, if nothing newer speaks for it. The caller holds the lock.
func (f *Fleet) restoredRelay(node string) (string, bool) {
	r, ok := f.restored[node]
	if !ok {
		return "", false
	}
	if !f.now().Before(r.until) {
		delete(f.restored, node)
		return "", false
	}
	if _, direct := f.streams[node]; direct {
		return "", false
	}
	if _, routed := f.via[node]; routed {
		return "", false
	}
	if _, lost := f.lost[node]; lost {
		return "", false
	}
	return r.relay, true
}

// LiveFleet is this hub's fleet, created if nothing has needed it yet.
//
// The Fleet field is created lazily on the first connection, so a
// caller that reads it before any node has arrived — a relay, which
// reports its subordinates upstream at connection time — reads nil.
func (s *Server) LiveFleet() *Fleet { return s.fleet() }

// NewFleet answers with an empty one.
//
// Exported so a caller that needs the fleet before the hub has served
// anything — a relay, which reports its subordinates upstream at
// connection time — can create it and hand the same one to the server.
func NewFleet() *Fleet { return newFleet() }

func (f *Fleet) attach(nodeID string, now time.Time) *stream {
	st, _ := f.attachLimited(nodeID, now, 0)
	return st
}

// attachLimited is attach, refused -- nil and false -- when the fleet
// already holds max streams and nodeID is not one of them. A max of
// zero or below is no limit. See DefaultMaxNodeConnections.
func (f *Fleet) attachLimited(nodeID string, now time.Time, max int) (*stream, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if max > 0 && f.fullLocked(nodeID, max) {
		return nil, false
	}
	st := &stream{
		nodeID: nodeID,
		out:    make(chan *transport.Message, queueDepth),
		done:   make(chan struct{}),
		since:  now,
	}
	if old, ok := f.streams[nodeID]; ok {
		old.close()
	}
	f.streams[nodeID] = st
	f.forgetRelayedLocked(nodeID)
	// A relay's announcement that arrived before this stream does, which is
	// the order the protocol allows, is applied now -- if it is still fresh.
	if p, ok := f.pending[nodeID]; ok {
		delete(f.pending, nodeID)
		if f.now().Sub(p.at) <= relayAnnounceGrace {
			f.route(nodeID, p.subordinates, p.absent)
		}
	}
	return st, true
}

// ForgetRelayed drops whatever route a relay holds to a node: a
// subordinate it named, one held absent for it, and one restored from
// before the start. A node that connects or enrolls here directly is
// spoken for by its own key from then on.
//
// A relay's claim was checked against the key store only when it was
// made (relayMayNotClaim). A relay that named X before X enrolled kept
// the route afterwards: it filed returns for X that X never ran, took
// X's jobs while X was offline, and kept a revoked X targetable
// (finding 44 of the 2026-12-10 audit, DIVERGENCE 5.916). Dropping the
// route where the hub learns of X is cheaper than asking the key store
// on every send, which a dispatch to 25,000 relayed nodes would do
// 25,000 times under the fleet's one lock.
func (f *Fleet) ForgetRelayed(nodeID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgetRelayedLocked(nodeID)
}

func (f *Fleet) forgetRelayedLocked(nodeID string) {
	delete(f.via, nodeID)
	delete(f.lost, nodeID)
	delete(f.restored, nodeID)
}

// detach removes a stream, unless it has already been replaced by a
// newer one from the same node, and says which: true when this stream was the
// node's current one and the node is now gone, false when a newer connection
// holds the name and the node has not left.
func (f *Fleet) detach(st *stream) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.streams[st.nodeID]
	current := ok && cur == st
	if current {
		delete(f.streams, st.nodeID)
	}
	st.close()
	return current
}

// Relay records that a set of nodes is reachable through one
// connection.
//
// Replaced wholesale for that relay rather than merged, because a
// subordinate that has gone must stop being dispatched to: an update
// that only added would keep sending jobs to a node the relay can no
// longer reach, and report it unresponsive rather than absent.
func (f *Fleet) Relay(relayID string, subordinates []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pending == nil {
		f.pending = map[string]pendingRelay{}
	}
	if _, live := f.streams[relayID]; !live {
		// No stream to reach them through. The relay announces
		// concurrently with opening one, so this can be the first of the
		// two to arrive, and refusing it would leave the relay waiting for
		// its next attempt. But one that arrives after the stream has gone
		// is from a relay that is not here, and the routes it names were
		// kept for ever: `targetableNodes` listed them and `Connected`
		// hid them (DIVERGENCE 5.533). So it waits, apart from the routes
		// a job can use, for the stream to come.
		f.pending[relayID] = pendingRelay{
			subordinates: append([]string(nil), subordinates...),
			at:           f.now(),
		}
		return
	}
	delete(f.pending, relayID)
	f.route(relayID, subordinates, nil)
}

// RelayChange applies one RelayUpdate: with reset, the relay's nodes
// become add, and absent (see Fleet.lost); without, add joins them,
// absent become absent and left leaves them.
//
// Relay replaced the whole set on every call, which made every update
// carry every node, and an update of 25,000 nodes was refused for its size
// (DIVERGENCE 5.777). An update is now a change. A relay starts each
// upstream session with a reset, so a node it lost while the upstream was
// away is not kept.
//
// With no stream yet the change waits, as Relay's does, and is folded into
// what is already waiting: a relay sends a session's first update
// concurrently with opening the stream, and its later parts can arrive
// before the stream does too.
func (f *Fleet) RelayChange(relayID string, reset bool, add, absent, left []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pending == nil {
		f.pending = map[string]pendingRelay{}
	}
	if _, live := f.streams[relayID]; !live {
		var held, heldAbsent []string
		if p, ok := f.pending[relayID]; ok && !reset {
			held, heldAbsent = p.subordinates, p.absent
		}
		// A node is in one list or the other: the later update says which.
		f.pending[relayID] = pendingRelay{
			subordinates: changed(held, add, append(slices.Clone(absent), left...)),
			absent:       changed(heldAbsent, absent, append(slices.Clone(add), left...)),
			at:           f.now(),
		}
		return
	}
	// Anything that waited for the stream was applied when it attached.
	delete(f.pending, relayID)
	if reset {
		f.route(relayID, add, absent)
		return
	}
	for _, node := range absent {
		f.markAbsent(relayID, node)
	}
	for _, node := range left {
		if f.via[node] == relayID {
			delete(f.via, node)
		}
		if f.lost[node] == relayID {
			delete(f.lost, node)
		}
		if f.restored[node].relay == relayID {
			delete(f.restored, node)
		}
	}
	for _, node := range add {
		// The rule route applies: a node connected directly is not
		// claimed by a relay naming it.
		if _, direct := f.streams[node]; direct {
			continue
		}
		f.via[node] = relayID
		delete(f.lost, node)
	}
}

// changed is held with add joined and left taken away.
func changed(held, add, left []string) []string {
	gone := make(map[string]bool, len(left))
	for _, n := range left {
		gone[n] = true
	}
	seen := make(map[string]bool, len(held)+len(add))
	out := make([]string, 0, len(held)+len(add))
	for _, list := range [][]string{held, add} {
		for _, n := range list {
			if !gone[n] && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

// route replaces a relay's subordinates, and names the ones it holds
// absent. The caller holds the lock.
//
// A node the relay held before and does not name now is kept as absent
// rather than forgotten (see Fleet.lost). This used to forget it, and also
// what was remembered while the relay was away, on the reasoning that a
// reset is the whole of what the relay has. It is the whole of what the
// relay has *now*: on AWS a middle relay that restarted reset its list to
// nothing three seconds after it came back, before any of its leaf relays
// had, and the ping sent then matched 50,000 with none absent while 50,000
// were behind it (DIVERGENCE 5.808.2).
func (f *Fleet) route(relayID string, subordinates, absent []string) {
	for node, via := range f.via {
		if via == relayID {
			delete(f.via, node)
			f.lost[node] = relayID
		}
	}
	for _, node := range absent {
		f.markAbsent(relayID, node)
	}
	for _, node := range subordinates {
		// A relay may not claim a node that is connected directly.
		// Otherwise a relay could take over delivery for any node in
		// the estate by naming it, which is a job going somewhere the
		// operator did not intend.
		if _, direct := f.streams[node]; direct {
			continue
		}
		f.via[node] = relayID
		delete(f.lost, node)
	}
}

// markAbsent holds a node a relay names as absent (see Fleet.lost). The
// caller holds the lock. A node connected directly is not claimed, as
// route does not claim one; nor is a node another relay reaches now,
// which is where it is.
func (f *Fleet) markAbsent(relayID, node string) {
	if _, direct := f.streams[node]; direct {
		return
	}
	if via, ok := f.via[node]; ok && via != relayID {
		return
	}
	delete(f.via, node)
	f.lost[node] = relayID
}

// HeldBy answers with the relay that speaks for a node: the one it is
// reached through, or the one it is held absent for (see Fleet.lost).
func (f *Fleet) HeldBy(nodeID string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if via, ok := f.via[nodeID]; ok {
		return via, true
	}
	if via, ok := f.lost[nodeID]; ok {
		return via, true
	}
	return f.restoredRelay(nodeID)
}

// RelayFor answers with the relay a node is reached through, if any.
func (f *Fleet) RelayFor(nodeID string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	via, ok := f.via[nodeID]
	return via, ok
}

// dropRelay ends the routes of a relay that has gone, and remembers the
// nodes they reached as lost (see Fleet.lost) so that a job sent before
// the relay returns reports them absent instead of not matching them.
func (f *Fleet) dropRelay(relayID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.pending, relayID)
	for node, via := range f.via {
		if via == relayID {
			delete(f.via, node)
			f.lost[node] = relayID
		}
	}
}

// Send offers a message to one node. It reports false if the node is
// not connected or is too far behind to take it.
func (f *Fleet) Send(nodeID string, msg transport.Message) bool {
	f.mu.Lock()
	st, ok := f.streams[nodeID]
	if !ok {
		// Not connected directly. A relay may still reach it, and the
		// message goes down the relay's stream naming the node it is
		// for.
		if via, relayed := f.via[nodeID]; relayed {
			st, ok = f.streams[via]
			msg.Node = nodeID
		}
	}
	f.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case st.out <- &msg:
		return true
	case <-st.done:
		return false
	default:
		return false
	}
}

// SendDirect is Send to a node connected to this hub itself, and never
// down a relay's stream: a relayed node's certificate is its relay's
// CA's, so a message about this hub's CAs is not for it.
func (f *Fleet) SendDirect(nodeID string, msg transport.Message) bool {
	f.mu.Lock()
	st, ok := f.streams[nodeID]
	f.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case st.out <- &msg:
		return true
	case <-st.done:
		return false
	default:
		return false
	}
}

// SendMany offers one message to many nodes and says which took it and
// which did not, in the order given.
//
// **A relay gets one message for all of its nodes, not one each.** A
// relay is one stream, and a stream's queue holds queueDepth messages:
// sending a job to N of a relay's nodes as N messages filled it at 64,
// and every message after that was refused and its node counted absent.
// A job to 100 nodes behind one relay reached 65 of them, every time;
// one to 25,000 would have reached 65 (DIVERGENCE 5.771). So a relay's
// nodes go down its stream in a message that names them all
// (transport.Message.Nodes), which the relay fans out to its own
// streams, and a node connected directly is sent its message as before.
//
// A relay's list is split across as many messages as it takes for each
// to fit under transport.MaxSubscribeLine, the line the relay's reader
// accepts. Each part takes one place in the relay's queue, and a part the
// queue refuses refuses every node it names, which is what the hub would
// say of those nodes if each had been sent alone.
func (f *Fleet) SendMany(nodes []string, msg transport.Message) (sent, refused []string) {
	type batch struct {
		st    *stream
		nodes []string
	}
	var direct []string
	relays := map[string]*batch{}
	var order []string
	f.mu.Lock()
	for _, id := range nodes {
		if _, ok := f.streams[id]; ok {
			direct = append(direct, id)
			continue
		}
		via, relayed := f.via[id]
		st, live := f.streams[via]
		if !relayed || !live {
			refused = append(refused, id)
			continue
		}
		b, ok := relays[via]
		if !ok {
			b = &batch{st: st}
			relays[via] = b
			order = append(order, via)
		}
		b.nodes = append(b.nodes, id)
	}
	f.mu.Unlock()

	msg.Node, msg.Nodes = "", nil
	for _, id := range direct {
		if f.Send(id, msg) {
			sent = append(sent, id)
		} else {
			refused = append(refused, id)
		}
	}
	for _, via := range order {
		b := relays[via]
		for _, part := range relayParts(msg, b.nodes) {
			m := msg
			if len(part) == 1 {
				// One node is said the way it always was, so a relay
				// from before Nodes existed still understands it.
				m.Node = part[0]
			} else {
				m.Nodes = part
			}
			if offer(b.st, &m) {
				sent = append(sent, part...)
			} else {
				refused = append(refused, part...)
			}
		}
	}
	return sent, refused
}

// offer puts a message on a stream's queue without waiting, as Send does.
func offer(st *stream, msg *transport.Message) bool {
	select {
	case st.out <- msg:
		return true
	case <-st.done:
		return false
	default:
		return false
	}
}

// relayParts splits a relay's nodes into lists that each fit, with msg,
// on one line of the relay's stream. The size is estimated from the
// encoded message and each name's encoded length plus its separator,
// with a margin for the field's own key; a name is never split, and a
// message too large to carry even one name is sent with one, which the
// relay then refuses as it would have refused the message alone.
func relayParts(msg transport.Message, nodes []string) [][]string {
	base, err := json.Marshal(msg)
	if err != nil {
		return [][]string{nodes}
	}
	const margin = 64
	budget := transport.MaxSubscribeLine - len(base) - margin
	var parts [][]string
	var cur []string
	size := 0
	for _, id := range nodes {
		n := len(id) + 3 // the quotes and the comma
		if len(cur) > 0 && size+n > budget {
			parts = append(parts, cur)
			cur, size = nil, 0
		}
		cur = append(cur, id)
		size += n
	}
	if len(cur) > 0 {
		parts = append(parts, cur)
	}
	return parts
}

// Broadcast offers a message to every connected node and reports how
// many took it.
func (f *Fleet) Broadcast(msg transport.Message) int {
	f.mu.Lock()
	ids := make([]string, 0, len(f.streams))
	for id := range f.streams {
		ids = append(ids, id)
	}
	f.mu.Unlock()
	n := 0
	for _, id := range ids {
		if f.Send(id, msg) {
			n++
		}
	}
	return n
}

// Disconnect ends a node's stream, after trying to tell it why.
func (f *Fleet) Disconnect(nodeID, reason string) bool {
	return f.end(nodeID, transport.Message{T: transport.MsgRevoke, Reason: reason, Final: true})
}

// Reload ends a node's stream and asks it to come back.
//
// Renewal uses this: the node is holding a certificate the hub has just
// superseded, and the stream it opened with that certificate would
// otherwise outlive it. Ending the stream makes the node reconnect,
// which makes it read the certificate it has just been issued.
func (f *Fleet) Reload(nodeID, reason string) bool {
	return f.end(nodeID, transport.Message{T: transport.MsgReload, Reason: reason, Final: true})
}

func (f *Fleet) end(nodeID string, msg transport.Message) bool {
	f.mu.Lock()
	st, ok := f.streams[nodeID]
	f.mu.Unlock()
	if !ok {
		return false
	}
	// Best effort: a node that is not reading gets closed on anyway,
	// and if it was revoked its next handshake is refused regardless.
	select {
	case st.out <- &msg:
		// Give the writer a moment to put the line on the wire before
		// the stream is torn down under it.
		time.Sleep(10 * time.Millisecond)
	default:
	}
	st.close()
	return true
}

// Relayed is every node reachable through a relay, with the relay.
func (f *Fleet) Relayed() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]string, len(f.via))
	for node, via := range f.via {
		out[node] = via
	}
	return out
}

// Lost is every node held as absent for a relay, with that relay: the nodes
// of a relay whose stream has ended, and the ones a relay that is up names
// as absent. Targetable, and absent from every job until a relay names them
// as reachable (see Fleet.lost).
func (f *Fleet) Lost() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]string, len(f.lost)+len(f.restored))
	for node, via := range f.lost {
		out[node] = via
	}
	for node := range f.restored {
		if via, ok := f.restoredRelay(node); ok {
			out[node] = via
		}
	}
	return out
}

// Targetable reports whether a node not accepted here is one a job may
// match: routed through a relay, or held as absent for one (see Fleet.lost).
func (f *Fleet) Targetable(nodeID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.via[nodeID]; ok {
		return true
	}
	if _, ok := f.lost[nodeID]; ok {
		return true
	}
	_, ok := f.restoredRelay(nodeID)
	return ok
}

// Connected is every node a job can reach: directly connected ones, and
// the subordinates of connected relays.
//
// A relayed node is connected in the sense that matters — a job for it
// will be delivered — and reporting it otherwise would make
// `manage.up` on a relayed estate answer with the relays alone.
//
// It copies the whole fleet under the fleet's one lock, which is what a
// caller that wants the map needs and what a caller that wants one answer
// should not pay for: ConnectedCount and Absent say what a dispatch and a
// presence event ask, and DIVERGENCE 5.761 has what the copy cost.
func (f *Fleet) Connected() map[string]time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]time.Time, len(f.streams)+len(f.via))
	for id, st := range f.streams {
		out[id] = st.since
	}
	for node, via := range f.via {
		if st, ok := f.streams[via]; ok {
			// Since the relay connected: the hub does not know when
			// the subordinate did, and inventing a time would be worse
			// than the relay's own.
			out[node] = st.since
		}
	}
	return out
}

// ConnectedCount is len(Connected()), counted without building the map.
//
// A presence event is emitted for every node that joins and leaves, and
// each took the whole fleet's entries under the fleet's lock to read one
// number, so connecting n nodes copied n*n entries.
func (f *Fleet) ConnectedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := len(f.streams)
	for node, via := range f.via {
		if _, direct := f.streams[node]; direct {
			continue
		}
		if _, up := f.streams[via]; up {
			n++
		}
	}
	return n
}

// Absent is the ids a job could not be delivered to now: the ones
// Connected does not list. Nil when every one is reachable.
//
// A dispatch asked Connected for the whole fleet to look up the handful it
// matched, and held the fleet's lock while it copied, so every reactor
// worker queued behind every other.
func (f *Fleet) Absent(ids []string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var absent []string
	for _, id := range ids {
		if _, direct := f.streams[id]; direct {
			continue
		}
		if via, relayed := f.via[id]; relayed {
			if _, up := f.streams[via]; up {
				continue
			}
		}
		absent = append(absent, id)
	}
	return absent
}
