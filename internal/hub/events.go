package hub

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/ratelimit"
	"github.com/halostat/halostat/internal/transport"
	"github.com/halostat/halostat/internal/value"
)

// emit puts an event on the bus.
//
// A hub with no bus drops it, deliberately and quietly: the bus is
// optional configuration, and a hub that failed a job because it could
// not record that the job started would be worse than one that does not
// record it.
func (s *Server) emit(tag string, node string, data map[string]any) {
	s.emitCorrelated(tag, node, "", data)
}

// emitCorrelated is the same with the causality chain named.
//
// A chain is how "what did this cause" gets an answer, and how a
// reactor tells a loop from a busy estate: an event, the job a reaction
// dispatched for it, and the events that job produced all carry the
// same identifier. SPEC 17.1 and 16.3.
func (s *Server) emitCorrelated(tag, node, correlation string, data map[string]any) {
	s.publish(tag, node, correlation, data)
}

// publish is emitCorrelated that says where the event landed, for a caller
// that must report it, and that fails when the append does.
//
// Everything the hub puts on the bus goes through here: the count, the
// forward to a relay's upstream, the compatibility spelling. The `event.send`
// runner appended to the bus itself and did none of them (DIVERGENCE 5.512).
func (s *Server) publish(tag, node, correlation string, data map[string]any) (string, error) {
	if s.Events == nil {
		s.m().eventsDropped.With("no_bus").Inc()
		return "", errNoBus
	}
	e := &eventbus.Event{Tag: tag, Node: node, Stamp: s.now(), Data: data, Correlation: correlation}
	offset, err := s.Events.Append(e)
	if err != nil {
		s.warn("could not record an event", "tag", tag, "error", err.Error())
		s.m().eventsDropped.With("append_failed").Inc()
		return "", err
	}
	s.m().eventsPublished.With(tagPrefix(tag)).Inc()
	s.forward(e)
	s.emitSaltCompat(e)
	return offset, nil
}

var errNoBus = errors.New("this hub keeps no event bus")

// emitSaltCompat writes the `salt/...` spelling as well, for SPEC
// 17.1's `event_tag_compat`: a transition period where an existing
// consumer cannot be changed at the same time as the estate.
func (s *Server) emitSaltCompat(e *eventbus.Event) {
	if !s.EventTagCompat {
		return
	}
	salt := eventbus.SaltTag(e.Tag)
	if salt == "" || salt == e.Tag {
		return
	}
	copied := *e
	copied.Tag = salt
	if _, err := s.Events.Append(&copied); err != nil {
		s.warn("could not record a compatibility event", "tag", salt, "error", err.Error())
	}
}

// The tags of SPEC 17.1 this build fires.
func tagJobNew(jid string) string         { return "halostat/job/" + jid + "/new" }
func tagJobRet(jid, node string) string   { return "halostat/job/" + jid + "/ret/" + node }
func tagNodeStart(node string) string     { return "halostat/node/" + node + "/start" }
func tagNodeStop(node string) string      { return "halostat/node/" + node + "/stop" }
func tagEnroll(node, state string) string { return "halostat/node/" + node + "/enroll/" + state }
func tagKey(node, action string) string   { return "halostat/key/" + node + "/" + action }
func tagRunNew(jid string) string         { return "halostat/run/" + jid + "/new" }
func tagRunRet(jid string) string         { return "halostat/run/" + jid + "/ret" }
func tagOrchNew(jid string) string        { return "halostat/run/" + jid + "/orch/new" }
func tagOrchRet(jid string) string        { return "halostat/run/" + jid + "/orch/ret" }
func tagOrchStep(jid, step string) string { return "halostat/run/" + jid + "/orch/step/" + step }
func tagState(jid, node, result string) string {
	return "halostat/state/" + jid + "/" + node + "/" + result
}

// tagEvidenceConflict is under the node's own namespace because it is
// about that node, and that namespace is one the node can also write
// to: `halostat-node event send evidence/conflict` lands on this same tag.
// So the event is a prompt to look, never the finding itself. The
// finding is the conflict line in the hub's anchor file, which only the
// hub writes.
func tagEvidenceConflict(node string) string {
	return "halostat/node/" + node + "/evidence/conflict"
}

// events is POST /v1/event: a node putting something on the hub's bus,
// which is `event.send` on the node.
//
// The tag is namespaced under the node so that a node cannot forge an
// event that looks like the hub's own. SPEC 18.3 makes the point about
// the reactor: a node that can fire the right event can otherwise cause
// fleet-wide execution, and Salt's reactor runs with full master // lexicon:allow
// privilege.
func (s *Server) events(w http.ResponseWriter, r *http.Request, nodeID string) {
	var req transport.EventRequest
	if err := transport.ReadJSON(w, r, transport.MaxGrainsPayload, &req); err != nil {
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
		return
	}
	if s.Events == nil {
		transport.WriteError(w, http.StatusServiceUnavailable, transport.CodeInternal,
			errors.New("this hub keeps no event bus"))
		return
	}
	tag, err := nodeEventTag(nodeID, req.Tag)
	if err != nil {
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
		return
	}
	if !s.allowNodeEvent(nodeID, len(req.Tag)+len(req.Data)) {
		// Counted rather than logged, as the evidence anchor's limit is:
		// a node over its budget is posting fast, and a line for each
		// refusal would be the flood moved into the hub's log.
		s.m().eventsDropped.With("node_rate").Inc()
		transport.WriteError(w, http.StatusTooManyRequests, transport.CodeRateLimited,
			fmt.Errorf("this node has posted more event data than node_event_rate allows (%.0f bytes a second, %d at once)",
				s.nodeEventRate(), s.nodeEventBurst()))
		return
	}
	var data map[string]any
	if len(req.Data) > 0 {
		// UseNumber and then the model, for the reason SPEC 6.4 gives:
		// the standard decoder turns every number into a float64, and
		// a node reporting a 64-bit identifier would have it changed
		// on the way onto the log.
		dec := json.NewDecoder(bytes.NewReader(req.Data))
		dec.UseNumber()
		if err := dec.Decode(&data); err != nil {
			transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed,
				fmt.Errorf("the event data is not readable: %w", err))
			return
		}
		for k, v := range data {
			data[k] = value.FromJSON(v)
		}
	}
	fromNode := &eventbus.Event{
		Tag:         tag,
		Node:        nodeID,
		Stamp:       s.now(),
		Correlation: nodeCorrelation(nodeID, req.Correlation),
		Data:        data,
	}
	offset, err := s.Events.Append(fromNode)
	if err != nil {
		s.m().eventsDropped.With("append_failed").Inc()
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
		return
	}
	s.m().eventsPublished.With(tagPrefix(tag)).Inc()
	s.forward(fromNode)
	s.countBeaconEvent(tag, data)
	s.info("event from a node", "node_id", nodeID, "tag", tag)
	transport.WriteJSON(w, http.StatusAccepted, transport.EventResponse{Tag: tag, Offset: offset})
}

// nodeEventTag namespaces what a node sends.
//
// A node may write under its own id and nowhere else. Anything it asks
// for is placed there: a node that sends `deploy/finished` gets
// `halostat/node/web1.example/deploy/finished`, and one that sends
// `halostat/job/…/ret/…` gets its own copy of that string under its own
// prefix rather than a forgery of the hub's.
//
// A beacon event goes under `halostat/beacon/<node_id>/...` instead,
// which is the tag SPEC 17.1 names for one. The node id still comes
// from the certificate and not from the request, so this is a second
// namespace a node may write in rather than a way out of the first.
func nodeEventTag(nodeID, asked string) (string, error) {
	if asked == "" {
		return "", errors.New("an event needs a tag")
	}
	rest := trimTagPrefix(asked)
	prefix := "halostat/node/" + nodeID + "/"
	if after, ok := strings.CutPrefix(rest, beaconTagPrefix); ok && after != "" {
		prefix, rest = "halostat/beacon/"+nodeID+"/", after
	}
	tag := prefix + rest
	if err := eventbus.ValidTag(tag); err != nil {
		return "", err
	}
	return tag, nil
}

// beaconTagPrefix is what a node marks a beacon event with, so the hub
// can put it where SPEC 17.1 says it goes.
const beaconTagPrefix = "beacon/"

// trimTagPrefix removes a leading slash and a `halostat/` the sender
// added, so that a tag is not doubled up.
func trimTagPrefix(tag string) string {
	for len(tag) > 0 && tag[0] == '/' {
		tag = tag[1:]
	}
	const root = "halostat/"
	if len(tag) > len(root) && tag[:len(root)] == root {
		tag = tag[len(root):]
	}
	return tag
}

// streamable is the event as one line of the stream: the event itself,
// or, when it is longer than a reader takes, a stand-in that says so.
//
// A reader of this stream -- `halostat-hub events`, and halostat-api, which
// relays it to SSE and WebSocket clients -- reads a line at a time with
// a bufio.Scanner bounded at MaxSubscribeLine. One longer event ended
// the stream with ErrTooLong, and a reader resuming from the last offset
// it saw resumed into the same event, so the stream stopped there until
// the bus pruned it, thirty days later by default. A node can post 1 MiB
// of event data, which is a line of 1,048,714 bytes once the hub's
// fields are added (issue 321, M-11).
//
// The stand-in keeps the tag, node, stamp, correlation, schema and
// offset, so a reader can see what it missed and resume past it, and
// says how long the event was. The bus keeps the event whole, and
// reactors, which read the bus rather than this stream, see all of it.
func (s *Server) streamable(e eventbus.Event) any {
	n, err := wireLineLen(e)
	if err == nil && n <= transport.MaxSubscribeLine {
		return e
	}
	s.warn("an event is too long for the event stream and was sent as a stand-in",
		"tag", e.Tag, "offset", e.Offset, "bytes", n)
	return eventbus.Event{
		Tag:         e.Tag,
		Stamp:       e.Stamp,
		Node:        e.Node,
		Correlation: e.Correlation,
		Schema:      e.Schema,
		Offset:      e.Offset,
		Data: map[string]any{
			"_oversized": true,
			"_bytes":     n,
			"_limit":     transport.MaxSubscribeLine,
		},
	}
}

// DefaultNodeEventRate and DefaultNodeEventBurst are the bytes of event
// data one node may post a second, sustained, and at once, unless
// `node_event_rate` and `node_event_burst` say otherwise.
//
// The bus is bounded by size, 4 GiB by default, and pruned oldest first,
// and nothing bounded what one node could put on it: an enrolled node
// posting 1 MiB events as fast as the hub took them pushed the bus past
// its cap and the next prune erased the oldest history, for every node
// (issue 321, M-13). 64 KiB a second is a node emitting a beacon event a
// few times a second with room to spare; 8 MiB at once is a burst of
// eight of the largest events a node may post, and a node reconnecting
// and catching up. At the default rate, filling a 4 GiB bus takes one
// node about 18 hours, and a thousand nodes about a minute: a fleet-wide
// flood is still possible, and it is an operator's estate doing it.
const (
	DefaultNodeEventRate  = 64 << 10
	DefaultNodeEventBurst = 8 << 20
)

func (s *Server) nodeEventRate() float64 {
	if s.NodeEventRate > 0 {
		return s.NodeEventRate
	}
	return DefaultNodeEventRate
}

func (s *Server) nodeEventBurst() int {
	if s.NodeEventBurst > 0 {
		return s.NodeEventBurst
	}
	return DefaultNodeEventBurst
}

// allowNodeEvent takes n bytes from the node's bucket.
func (s *Server) allowNodeEvent(nodeID string, n int) bool {
	s.eventBucketsMu.Lock()
	defer s.eventBucketsMu.Unlock()
	if s.eventBuckets == nil {
		s.eventBuckets = map[string]*ratelimit.Bucket{}
	}
	b := s.eventBuckets[nodeID]
	if b == nil {
		b = &ratelimit.Bucket{}
		s.eventBuckets[nodeID] = b
	}
	return b.TakeN(s.now(), s.nodeEventRate(), s.nodeEventBurst(), n)
}

// heartbeat is how long a followed stream may be silent before a blank
// line is sent.
func (s *Server) heartbeat() time.Duration {
	if s.streamHeartbeat > 0 {
		return s.streamHeartbeat
	}
	return 25 * time.Second
}

// eventStream is GET /v1/events: an operator following the bus.
//
// NDJSON, one object per line, unterminated — the same shape as the
// subscribe stream, so a consumer that can read one can read the other.
func (s *Server) eventStream(w http.ResponseWriter, r *http.Request, principal string) {
	if s.Events == nil {
		transport.WriteError(w, http.StatusServiceUnavailable, transport.CodeInternal,
			errors.New("this hub keeps no event bus"))
		return
	}
	// The stream is event.listen, and is held to it as the runner is.
	// It was open to every operator certificate, and handed over every
	// event: a caller bound to `web*`, or holding no event grant at all,
	// read every node's events and the arguments of every job and runner
	// call, which event.replay and the API's stream withhold from the
	// same principal (finding 43 of the 2026-12-10 audit, DIVERGENCE
	// 5.910).
	decision := s.authorizeFor(policyRequestFor(principal, "event.listen", "", "", nil, nil, true), nil)
	if !decision.Allowed {
		s.warn("event stream refused by policy", "principal", principal, "reason", decision.Reason)
		transport.WriteError(w, http.StatusForbidden, transport.CodeRefused,
			fmt.Errorf("the event stream is event.listen, and %s", decision.Reason))
		return
	}
	visible := (&RunnerContext{
		Server:    s,
		Principal: principal,
		Scope:     s.Policy.RunnerScope(principal, "event.listen"),
	}).visibleEvents

	query := r.URL.Query()
	tags := query["tag"]
	from := query.Get("from")
	if from == "" {
		from = eventbus.Latest
	}
	limit := 200
	if v := query.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	follow := query.Get("follow") == "true"

	segment, at, err := s.Events.Resolve(from)
	if err != nil {
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
		return
	}
	// Before the success header, because after it there is nowhere left
	// to put an error: the stream is a 200 and a body, and a reader that
	// got fewer events than it asked for cannot tell that from a quiet
	// hub. SPEC 17.2 names this error; DIVERGENCE 4.12 records the
	// version of this handler that returned silently instead.
	//
	// 410 rather than 400: the offset was well formed and was one this
	// bus issued. What is gone is the data behind it, which is what a
	// Gone says and a Bad Request does not.
	if err := s.Events.Lag(from); err != nil {
		var lag *eventbus.LagError
		if errors.As(err, &lag) {
			s.m().eventsDropped.With("subscriber_lag").Inc()
			s.warn("a subscriber asked to resume from a pruned offset",
				"offset", lag.From, "segments_pruned", lag.Segments,
				"oldest", lag.Oldest)
			transport.WriteError(w, http.StatusGone, transport.CodeSubscriberLag,
				fmt.Errorf("%w. Resume from %s to lose the least, or from `earliest` "+
					"for whatever the bus still holds", lag, lag.Oldest))
			return
		}
		transport.WriteError(w, http.StatusInternalServerError, transport.CodeInternal, err)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok && follow {
		transport.WriteError(w, http.StatusInternalServerError, transport.CodeInternal,
			errors.New("this connection cannot stream"))
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	start := fmt.Sprintf("%08d:%d", segment, at)
	w.Header().Set(transport.HeaderEventStart, start)
	w.WriteHeader(http.StatusOK)

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	next := start
	// wait is the bus's promise to say when something is appended. It
	// is asked for before the read, so that a record appended between
	// the read and the select still wakes this stream, and it is kept
	// across heartbeats until it fires, because each Wait registers a
	// channel the bus holds until the next append.
	//
	// It was asked for after the read, every time round. So an event
	// appended in between waited for the heartbeat, up to 25 seconds,
	// though the comment here said the registration came first; and an
	// idle stream added a channel to the bus every 25 seconds that only
	// an append would free.
	var wait <-chan struct{}
	// A followed stream ends when the certificate that opened it does.
	// The handshake is the only place the hub judged it, so a stream
	// opened a minute before its certificate expired went on for as long
	// as the connection lasted: a former operator, or a stolen key used
	// once in time, read the bus indefinitely (finding 79 of the
	// 2026-12-10 audit, DIVERGENCE 5.919).
	var lapsed <-chan time.Time
	if follow && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		timer := time.NewTimer(r.TLS.PeerCertificates[0].NotAfter.Sub(time.Now()))
		defer timer.Stop()
		lapsed = timer.C
	}
	for {
		if follow && wait == nil {
			wait = s.Events.Wait()
		}
		events, after, err := s.Events.Read(next, tags, limit)
		if err != nil {
			return
		}
		next = after
		for _, e := range visible(events) {
			if err := enc.Encode(s.streamable(e)); err != nil {
				return
			}
			s.observeSubscriberLag(e.Stamp)
		}
		if flusher != nil {
			flusher.Flush()
		}
		if !follow {
			return
		}
		if s.streamAfterRead != nil {
			s.streamAfterRead()
		}
		// Woken by an append rather than polling a file that is not
		// changing.
		select {
		case <-r.Context().Done():
			return
		case <-lapsed:
			s.info("event stream ended: the caller's certificate expired", "principal", principal)
			return
		case <-wait:
			wait = nil
		case <-time.After(s.heartbeat()):
			// And when the CA that issued it is retired, which is
			// judged per request (5.863) and this is one long request.
			if s.Authority != nil && s.fromRetiredCA(r) {
				s.info("event stream ended: the caller's CA was retired", "principal", principal)
				return
			}
			// A comment line keeps a proxy from closing an idle
			// stream, and tells a reader the hub is still there.
			if _, err := w.Write([]byte("\n")); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

// forward hands an event to a relay, which sends on the ones its tag
// globs name.
//
// In the background: an event is recorded whether or not it is
// forwarded, and a slow upstream must not slow down the bus that every
// reactor reads from.
func (s *Server) forward(e *eventbus.Event) {
	if s.OnEvent == nil {
		return
	}
	copied := *e
	s.goBackground(func() { s.OnEvent(&copied) })
}

// nodeCorrelation namespaces the chain a node names under the node, as its
// tag is: <node>:<chain>, and a chain already in the node's own namespace
// is kept, so that a loop through one node is still one chain to count.
//
// Taken as given, a node could name a chain it did not start -- a hub or
// webhook event's offset -- and post into it until it went over
// max_causality_depth, after which that chain's legitimate reactions were
// dropped as a loop; and it chose which reactor worker its events went to
// (finding 113 of the 2026-12-10 audit, DIVERGENCE 5.951).
func nodeCorrelation(nodeID, correlation string) string {
	if correlation == "" || strings.HasPrefix(correlation, nodeID+":") {
		return correlation
	}
	return nodeID + ":" + correlation
}
