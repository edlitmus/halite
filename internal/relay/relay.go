// Package relay proxies between hubs.
//
// SPEC 5.3 replaces Salt's syndic, which is the least reliable
// component in a large estate. The four differences it names are the
// whole design:
//
//   - a durable spool, so an upstream outage does not lose returns;
//   - event forwarding that is explicit and filterable by tag glob,
//     rather than all-or-nothing;
//   - pillar forwarded upstream by default, so pillar has one source
//     of truth;
//   - a depth limit, because unbounded nesting is how syndic estates
//     become undebuggable.
package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/hub"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/metrics"
	"github.com/halostat/halostat/internal/transport"
)

// Options configure a relay.
type Options struct {
	// Server is the local hub the subordinate nodes connect to.
	Server *hub.Server
	// Upstream is the client this relay presents itself with.
	Upstream *transport.Client
	// ID is this relay's own node identity, which is what the upstream
	// sees as the single connected client.
	ID string
	// Depth is how many relays this one is already behind, until its
	// upstream says otherwise: the upstream's relay-depth message, the
	// first on every stream, replaces it. Nothing sets it today; it was
	// the only source of the figure, so every relay subscribed at 0
	// (DIVERGENCE 5.780).
	Depth int
	// SpoolDir holds returns the upstream could not take.
	SpoolDir string
	// SpoolMax bounds it.
	SpoolMax int64
	// EventTags are the globs whose events are forwarded upstream.
	// Empty forwards nothing, which is the safe default: SPEC 5.3
	// makes forwarding explicit precisely because the syndic's
	// all-or-nothing is what floods a hub.
	EventTags []string
	// Retry is how long to wait before reconnecting upstream.
	Retry time.Duration
	// DrainEvery is how often a connected relay with returns still
	// spooled tries to send them again. Zero is drainEvery's default.
	DrainEvery time.Duration
	// Now is the clock, for the tests.
	Now func() time.Time
	// Log receives what the relay wants an operator to know.
	Log func(level, msg string, kv ...any)
	// Renew is told when the upstream asks this relay to renew its
	// upstream certificate (transport.MsgRenew), with the key algorithm
	// asked for. May be nil, and must not block.
	Renew func(keyAlgorithm string)
}

func (o *Options) log(level, msg string, kv ...any) {
	if o.Log != nil {
		o.Log(level, msg, kv...)
	}
}

func (o *Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// drainEvery is DrainEvery, or 30 seconds.
//
// A drain ran once per upstream session, after its first sync, and stopped
// at a return the upstream refused, keeping it to try again: but nothing
// tried again until the relay reconnected. On loopback, 2,000 returns of
// nodes that had disconnected sat behind the first for as long as the relay
// stayed connected, eight minutes before the run was stopped (DIVERGENCE
// 5.808.6). Thirty seconds, so that the five refusals a return survives
// (maxSpoolAttempts) give the upstream a couple of minutes to learn who this
// relay proxies for. The number is chosen, not measured.
func (o *Options) drainEvery() time.Duration {
	if o.DrainEvery <= 0 {
		return 30 * time.Second
	}
	return o.DrainEvery
}

func (o *Options) retry() time.Duration {
	if o.Retry <= 0 {
		return 10 * time.Second
	}
	return o.Retry
}

// Relay is a running relay.
type Relay struct {
	opts  Options
	spool *Spool
	// depth is how many relays this one is behind: Options.Depth until the
	// upstream says, and what it said after that.
	depth atomic.Int64

	mu sync.Mutex
	// reported is what the upstream has acknowledged: each node it was
	// told of, with the time that node's stream here began, so a node that
	// reconnected (and may carry new grains) is told again, or the zero
	// time for a node it was told is absent (absentNodes). synced says
	// the current session's first update, the reset, was acknowledged.
	// Both change only under syncMu, after the upstream answered.
	reported map[string]time.Time
	synced   bool
	// syncMu makes one sync at a time: the session's first and the
	// watcher's.
	syncMu sync.Mutex
	// The fleet, the node cache and the upstream, as sync reads and
	// writes them. Nil is the real one; the tests set them.
	connectedFn   func() map[string]time.Time
	absentFn      func() ([]string, error)
	subordinateFn func(id string) transport.Subordinate
	sendFn        func(ctx context.Context, u transport.RelayUpdate) error
	// progressEvery is syncProgressEvery's interval; zero is its default.
	progressEvery time.Duration
	// returnFn posts one return upstream; nil is Options.Upstream.
	returnFn func(ctx context.Context, ret *job.Return) error
	// drainMu makes one drain at a time. Two at once read the same oldest
	// entry and both sent it (DIVERGENCE 5.808.6).
	drainMu sync.Mutex
	// pending counts returns being posted upstream or waiting for one of
	// the client's request slots to do it; pendingMax bounds it, zero
	// meaning maxPendingReturns. See Return.
	pending    atomic.Int64
	pendingMax int64
	// toSpool is the returns waiting to be written to the spool, and who
	// is writing them. See spoolReturn.
	toSpool struct {
		sync.Mutex
		items   []queuedReturn
		bytes   int64
		writing bool
	}
	// kick asks the session's drain to run now rather than at its next
	// tick, after Return spooled a return with the upstream connected.
	// Nil, as in the tests that build a Relay directly, never fires.
	kick chan struct{}
	// perReturn holds back repeats of the warnings Return writes once per
	// return. See logPerReturn.
	perReturn struct {
		sync.Mutex
		last map[string]time.Time
		held map[string]int
	}
	// connected records that the upstream stream is open, which is
	// what decides whether a return is posted or spooled.
	connected bool
	// attempts counts refusals per spooled entry, so a return the
	// upstream will never accept is dropped rather than blocking every
	// return behind it for ever.
	attempts map[string]int

	// origin is whether each job ID is one this relay forwarded, kept so
	// that a return is checked without reading the job's record. It was
	// read for every return, and a forwarded job's record names every node
	// it went to: through a relay of 25,000 nodes, one ping decoded a list
	// of 25,000 names 25,000 times, which was 77% of the relay's CPU and
	// held returns at p95 10.5 to 11.7 s (DIVERGENCE 5.778). The answer
	// never changes for a job ID, so it is kept until the job expires.
	// originMu is held across a miss's read, so a burst of returns for a
	// job not yet here makes one read, not one each.
	originMu sync.Mutex
	origin   map[job.ID]originEntry
	// getJobFn reads a job's record; nil is the hub's job store. A test
	// sets it to count the reads.
	getJobFn func(job.ID) (*job.Job, error)

	// Nil until Register is called, and every counter here is nil-safe,
	// so a relay running without metrics needs no branches.
	returnsUp *metrics.Counter
	eventsUp  *metrics.Counter
}

// originEntry is what forwarded keeps for a job ID: whether this relay
// forwarded it, and when the job expires, after which it is forgotten.
type originEntry struct {
	forwarded bool
	until     time.Time
}

// maxOrigins bounds what forwarded keeps. Entries go when their job
// expires; past this many unexpired ones, all are forgotten, and each job
// still returning costs one read of its record again.
const maxOrigins = 4096

// maxSpoolAttempts is how many refusals a spooled return survives.
const maxSpoolAttempts = 5

// attempt records one refusal and answers with the running count.
func (r *Relay) attempt(name string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.attempts == nil {
		r.attempts = map[string]int{}
	}
	r.attempts[name]++
	return r.attempts[name]
}

// forget drops the count for an entry that has left the spool.
func (r *Relay) forget(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.attempts, name)
}

// New checks the configuration and answers with a relay.
func New(opts Options) (*Relay, error) {
	if opts.Server == nil {
		return nil, fmt.Errorf("a relay needs a local hub")
	}
	if opts.Upstream == nil {
		return nil, fmt.Errorf("a relay needs an upstream; set --upstream")
	}
	if opts.ID == "" {
		return nil, fmt.Errorf("a relay needs its own node identity")
	}
	if opts.Depth >= transport.MaxRelayDepth {
		return nil, fmt.Errorf("this relay would be %d deep and SPEC 5.3 caps it at %d",
			opts.Depth+1, transport.MaxRelayDepth)
	}
	spool, err := OpenSpool(opts.SpoolDir, opts.SpoolMax)
	if err != nil {
		return nil, err
	}
	r := &Relay{opts: opts, spool: spool, reported: map[string]time.Time{},
		origin: map[job.ID]originEntry{}, kick: make(chan struct{}, 1)}
	r.depth.Store(int64(opts.Depth))
	// This relay's own hub does not know how deep it sits until the
	// upstream has said, and refuses a relay behind it until then rather
	// than guess (hub.SetBehindRelays).
	opts.Server.SetBehindRelays(hub.BehindUnknown)
	return r, nil
}

// Run holds the upstream connection open, reconnecting.
func (r *Relay) Run(ctx context.Context) error {
	for {
		if err := r.session(ctx); err != nil && ctx.Err() == nil {
			r.opts.log("warn", "the upstream connection ended", "error", err.Error())
		}
		if ctx.Err() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(r.opts.retry()):
		}
	}
}

// session is one upstream connection.
func (r *Relay) session(ctx context.Context) error {
	// Whatever the upstream held from an earlier session is not trusted:
	// this session's first update starts the list again.
	r.syncMu.Lock()
	r.mu.Lock()
	r.synced = false
	r.reported = map[string]time.Time{}
	r.mu.Unlock()
	r.syncMu.Unlock()
	r.opts.log("info", "connecting upstream",
		"relay", r.opts.ID, "subordinates", len(r.connectedNodes()), "depth", r.depth.Load()+1)

	r.setConnected(true)
	defer r.setConnected(false)

	// This session's own context, ended when it ends, for everything it
	// starts. They ran on the relay's, and stopped only when they next
	// found the relay not connected; a session that failed at once left its
	// sync retrying, which found the next session connected and went on, so
	// once one connected two drains ran together, read the same entries, and
	// sent each return twice: 1,993 of 2,000 on loopback, which the upstream
	// took once each and so hid (DIVERGENCE 5.808.6).
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Anything spooled while the upstream was away goes first, so the
	// returns arrive in the order they happened — but only once the
	// upstream has been told who this relay proxies for.
	//
	// Draining concurrently with the subscription lost every spooled
	// return on reconnect: the upstream checks that a relay filing a
	// return owns the node it names, and until it has recorded the
	// subordinates it owns none of them, so it refused the whole spool
	// as an impersonation attempt.
	//
	// The first sync is retried until it is whole, rather than tried once:
	// the nodes are sent in parts, and one that fails leaves the rest
	// still to tell (DIVERGENCE 5.777).
	go r.syncThenDrain(sctx)
	// And the fleet is watched, so a subordinate that connects while
	// this session is open is reported rather than waiting for the
	// next reconnection.
	go r.watchFleet(sctx)

	// No subordinates in the request: it is one line, read under
	// MaxSubscribeLine, and a relay that reconnected holding 25,000 nodes
	// could not have opened its stream. The sync above tells them.
	return r.opts.Upstream.Subscribe(sctx, transport.SubscribeRequest{
		NodeID: r.opts.ID, Relay: true, Depth: int(r.depth.Load()),
	}, r.handle)
}

// syncThenDrain is a session's first sync, retried until it is whole, then
// its drain, and then the drain again every drainEvery for as long as the
// session lasts: a return the upstream refused, or one spooled because a
// post failed while the session was open, is otherwise not tried again
// until the relay reconnects (DIVERGENCE 5.808.6). ctx is the session's.
func (r *Relay) syncThenDrain(ctx context.Context) {
	for {
		err := r.sync(ctx)
		if err == nil {
			break
		}
		r.opts.log("warn", "the upstream could not be told who this relay proxies for; "+
			"the spool waits until it has been", "error", err.Error())
		select {
		case <-ctx.Done():
			return
		case <-time.After(r.opts.retry()):
		}
	}
	r.drain(ctx)
	tick := time.NewTicker(r.opts.drainEvery())
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			r.drain(ctx)
		case <-r.kick:
			r.drain(ctx)
		}
	}
}

// handle acts on one message from the upstream.
func (r *Relay) handle(msg transport.Message) error {
	switch msg.T {
	case transport.MsgPing:
		return nil
	case transport.MsgJob:
		return r.dispatch(msg)
	case transport.MsgRelayDepth:
		r.learnDepth(msg.Depth)
		return nil
	case transport.MsgRenew:
		// For this relay's own upstream certificate. The nodes behind it
		// hold this relay's CA's certificates, which the upstream's
		// rotation does not touch, so nothing passes down; and the
		// upstream sends it to directly connected nodes only, so one
		// naming a node is not for here at all.
		if msg.Node == "" && len(msg.Nodes) == 0 && r.opts.Renew != nil {
			r.opts.Renew(msg.KeyAlgorithm)
		}
		return nil
	}
	if passesDown(msg.T) {
		return r.forwardDown(msg)
	}
	return nil
}

// learnDepth records how many relays the upstream says this one is
// behind, and tells this relay's own hub it sits one deeper, so a relay
// that connects to it is refused past relay_max_depth (DIVERGENCE 5.780).
//
// The hub keeps the figure when the upstream goes away. It is where this
// relay sat when last connected, and forgetting it would refuse every
// relay behind this one for as long as the upstream was down, which is
// when they most need somewhere to reconnect to.
func (r *Relay) learnDepth(depth int) {
	if old := r.depth.Swap(int64(depth)); old != int64(depth) {
		r.opts.log("info", "the upstream says how deep this relay is",
			"relay", r.opts.ID, "depth", depth+1)
	}
	r.opts.Server.SetBehindRelays(depth + 1)
}

// passesDown reports whether a message from the upstream goes on to the
// named subordinate, or to all of them when the upstream named none.
//
// Quiesce and drain are not part of the protocol (DIVERGENCE 5.699.1),
// and still pass. The relay does not act on them, and the node does:
// it warns, by name, that it did nothing. Dropped here, a node behind a
// relay would say nothing at all, and the operator who asked for a
// quiesce would be looking at the wrong machine for the reason.
func passesDown(kind string) bool {
	switch kind {
	case transport.MsgEvent, transport.MsgRevoke, transport.MsgReload,
		transport.MsgQuiesce, transport.MsgDrain, transport.MsgKill:
		return true
	}
	return false
}

// dispatch runs an upstream job against this relay's own fleet.
//
// The upstream names the nodes a job is for: one in msg.Node, or several
// in msg.Nodes, which is how a hub sends a relay a job for many of its
// nodes in one message (DIVERGENCE 5.771). The job is recorded once for
// all of them and then fanned out with SendMany, so a relay behind this
// one is sent one message too.
func (r *Relay) dispatch(msg transport.Message) error {
	nodes := targets(msg)
	if len(nodes) == 0 {
		return nil
	}
	// The relay does not re-target: the upstream already decided which
	// nodes this is for, and matching again here against a fleet the
	// upstream cannot see would let the two disagree about who ran it.
	r.record(msg, nodes)
	_, refused := r.fleet().SendMany(nodes, msg)
	for _, node := range refused {
		// The subordinate is gone. Answered immediately rather than
		// left to time out, because the upstream's respondent list has
		// this node on it and a job that waits five minutes for a
		// machine the relay knows is absent is five minutes wasted.
		r.Return(&job.Return{
			JID: job.ID(msg.JID), NodeID: node, Fun: msg.Fun,
			Success: false, RetCode: 1,
			Return: json.RawMessage(fmt.Sprintf("%q",
				"this node is not connected to the relay that proxies for it")),
			Schema:    job.ReturnSchema,
			StartTime: r.opts.now().UTC().Format(time.RFC3339Nano),
		})
	}
	return nil
}

// targets is the subordinates a message from the upstream names: Nodes
// when it names several, Node when it names one.
func targets(msg transport.Message) []string {
	if len(msg.Nodes) > 0 {
		return msg.Nodes
	}
	if msg.Node != "" {
		return []string{msg.Node}
	}
	return nil
}

// forwardDown sends a control message to a subordinate.
func (r *Relay) forwardDown(msg transport.Message) error {
	if nodes := targets(msg); len(nodes) > 0 {
		r.record(msg, nodes)
		r.fleet().SendMany(nodes, msg)
		return nil
	}
	r.record(msg, r.names())
	r.fleet().Broadcast(msg)
	return nil
}

// record files a forwarded job in the relay's own cache before it goes
// down, adding nodes to the record it already holds for the job.
//
// **Added, not replaced.** It used to Put a record naming only the nodes
// of the message in hand, and the upstream sent a message for every node,
// so each node's message replaced the last one's record: by the time the
// returns came back the record named one node, and a return from any
// other was refused as "a return arrived from a node the job was not sent
// to". Through one relay at 100 nodes, 9 or 10 of 65 returns were refused
// on each of two pings (DIVERGENCE 5.772). A job now arrives in one
// message per relay, but a batched job (SPEC 9.3) still arrives a slice
// at a time, and each slice must not erase the last.
//
// Without this the return comes back to a hub that never dispatched the
// job: the relay refuses it as an unknown jid, the node logs that its
// return was refused, and the operator upstream waits out the timeout
// on a job that in fact ran and succeeded. The relay has to be a hub
// for its own subordinates, which means holding the job record even
// though it did not create it.
func (r *Relay) record(msg transport.Message, nodes []string) {
	if msg.T != transport.MsgJob || msg.JID == "" || r.opts.Server.Jobs == nil {
		return
	}
	expires, err := time.Parse(time.RFC3339, msg.Expires)
	if err != nil {
		// The node enforces the deadline from the message it receives,
		// so a stamp the relay cannot read costs nothing but the
		// relay's own view of when the record may be pruned.
		expires = r.opts.now().Add(time.Hour)
	}
	jobs := r.opts.Server.Jobs
	if _, err := jobs.Update(job.ID(msg.JID), func(cur *job.Job) error {
		have := make(map[string]bool, len(cur.Nodes))
		for _, n := range cur.Nodes {
			have[n] = true
		}
		for _, n := range nodes {
			if !have[n] {
				cur.Nodes = append(cur.Nodes, n)
				have[n] = true
			}
		}
		return nil
	}); err == nil {
		return
	} else if !errors.Is(err, job.ErrNoJob) {
		r.opts.log("warn", "a forwarded job could not be recorded; its returns will be refused",
			"jid", msg.JID, "error", err.Error())
		return
	}
	forwarded := &job.Job{
		JID: job.ID(msg.JID), Fun: msg.Fun, Arg: msg.Arg, Kwarg: msg.Kwarg,
		Env: msg.Env, Nonce: msg.Nonce, Expires: expires, Created: r.opts.now(),
		Submitter: r.submitter(), Nodes: append([]string(nil), nodes...),
	}
	if err := jobs.Put(forwarded); err != nil {
		r.opts.log("warn", "a forwarded job could not be recorded; its returns will be refused",
			"jid", msg.JID, "error", err.Error())
		return
	}
	r.remember(forwarded.JID, true, expires)
}

// names is every subordinate currently connected.
func (r *Relay) names() []string {
	connected := r.fleet().Connected()
	out := make([]string, 0, len(connected))
	for id := range connected {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Return posts a subordinate's return upstream, spooling it when the
// upstream cannot take it.
//
// SPEC 5.3's first improvement over the syndic, and the one an estate
// notices: an upstream outage does not lose returns. A relay that
// dropped them would make every job during an outage look like a fleet
// that did not answer.
func (r *Relay) Return(ret *job.Return) {
	if !r.forwarded(ret.JID) {
		return
	}
	encoded, err := json.Marshal(ret)
	if err != nil {
		r.opts.log("warn", "a return could not be encoded",
			"jid", string(ret.JID), "node_id", ret.NodeID, "error", err.Error())
		return
	}
	if r.isConnected() {
		if r.pending.Add(1) <= r.maxPending() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			err := r.postReturn(ctx, ret)
			cancel()
			r.pending.Add(-1)
			if err == nil {
				r.returnsUp.With("sent").Inc()
				return
			}
			r.logPerReturn("a return could not be forwarded upstream; spooling it",
				"jid", string(ret.JID), "node_id", ret.NodeID, "error", err.Error())
		} else {
			r.pending.Add(-1)
		}
		defer r.kickDrain()
	}
	r.spoolReturn(encoded, ret)
}

// queuedReturn is one return waiting for the spool's writer.
type queuedReturn struct {
	body []byte
	at   time.Time
	jid  job.ID
	node string
}

// spoolReturn writes a return to the spool, or queues it for whoever is
// writing already.
//
// Every return a relay files is forwarded from a goroutine of its own
// (hub.Server.returned), and each one that had to be spooled waited in
// Spool.Put for the spool's lock, with the file write inside it. On r720 a
// million returns arrived with the upstream down; the spool took them at
// about 10,000 a second, and they came several times faster. 743,311
// goroutines waited there at once, the relay reached 22 GB, and they had
// all been answered: the node had its acknowledgement, and these were only
// the relay's copies on their way to disk (DIVERGENCE 5.808.18). 5.808.10
// bounded the returns waiting for the upstream and sent the rest "to the
// spool"; getting into the spool was the part with no bound.
//
// Now the return is queued as bytes, about 500 for a test.ping against a
// goroutine's stack, and its goroutine ends. The first to find nobody
// writing writes, until the queue is empty, as the return log's group
// commit does (DIVERGENCE 5.769). That writer is still the hub's
// background work, so a hub stopping waits for it as it waited for each of
// the goroutines before, and a graceful stop spools everything queued.
//
// The queue holds no more than the spool would take: a return that would
// not fit beside what is spooled and queued is refused here, as Put would
// refuse it, rather than held in memory to be refused later. So what a
// relay keeps for its spool is bounded by relay_spool_max_size, in memory
// as on disk.
//
// One writer rather than several. Writes in parallel would run more files
// at once into the one directory, each a blocking system call and so a
// thread; the burst that needed this had hundreds of thousands. Whether a
// few would be faster than one was not measured.
func (r *Relay) spoolReturn(body []byte, ret *job.Return) {
	q := &r.toSpool
	q.Lock()
	if !r.spool.Fits(q.bytes + int64(len(body))) {
		q.Unlock()
		r.spool.Refuse()
		r.returnsUp.With("dropped").Inc()
		r.logPerReturn("a return could not be spooled",
			"jid", string(ret.JID), "node_id", ret.NodeID,
			"error", "the relay spool is full")
		return
	}
	q.items = append(q.items, queuedReturn{body: body, at: r.opts.now(), jid: ret.JID, node: ret.NodeID})
	q.bytes += int64(len(body))
	if q.writing {
		q.Unlock()
		return
	}
	q.writing = true
	q.Unlock()
	r.writeSpoolQueue()
}

// writeSpoolQueue writes what is queued for the spool, oldest first, until
// the queue is empty. See spoolReturn.
func (r *Relay) writeSpoolQueue() {
	q := &r.toSpool
	for {
		q.Lock()
		batch := q.items
		q.items = nil
		if len(batch) == 0 {
			q.writing = false
			q.Unlock()
			return
		}
		q.Unlock()
		for _, it := range batch {
			err := r.spool.Put(it.body, it.at)
			q.Lock()
			q.bytes -= int64(len(it.body))
			q.Unlock()
			if err != nil {
				r.returnsUp.With("dropped").Inc()
				r.logPerReturn("a return could not be spooled",
					"jid", string(it.jid), "node_id", it.node, "error", err.Error())
				continue
			}
			r.returnsUp.With("spooled").Inc()
		}
	}
}

// maxPendingReturns is how many returns a relay lets wait to be posted
// upstream before it spools the rest.
//
// Each return a subordinate files is posted from a goroutine of its own
// (hub.Server.returned), and every post waits up to 30 seconds for one of
// the client's 63 request slots. Nothing bounded how many waited. On r720,
// 150 pings in 50 s through a relay of 25,000 nodes, 3.75 million returns,
// left 426,620 goroutines waiting to post or to log that they could not,
// 644,553 in all; the relay wrote nothing for its last three minutes and
// never told its restarted upstream about a single node (DIVERGENCE
// 5.808.10). A return past the bound goes to the spool, which is on disk
// and drained one at a time, and the session's drain is asked to run.
//
// One full relay's worth, DefaultMaxNodeConnections: the returns of one job
// to every node a relay can hold may all wait, so the ordinary case -- a
// job, its returns arriving within a second, posted 63 at a time -- is
// untouched; it is the second and later jobs still in flight that spill.
// Spooling everything that found no slot free at once was the obvious
// alternative and is wrong: a ping to 25,000 nodes would have spooled most
// of its returns, and a drain sends one at a time.
const maxPendingReturns = hub.DefaultMaxNodeConnections

func (r *Relay) maxPending() int64 {
	if r.pendingMax > 0 {
		return r.pendingMax
	}
	return maxPendingReturns
}

// perReturnLogEvery is how often each of Return's warnings is written.
//
// Return wrote one warning for every return it could not post, and every
// log line takes the logger's one lock. Under 3.75 million returns on r720
// that lock was the queue: 426,620 goroutines waited on it, and with them
// the relay's own watchFleet and drain, which log through the same logger,
// so the relay never told its restarted upstream about a node (DIVERGENCE
// 5.808.10). An operator needs to know returns are being spooled, and why;
// they do not need it 3.75 million times. Every return is still counted, in
// halostat_relay_returns_forwarded_total, which is where the number belongs. Ten
// seconds is chosen, not measured.
const perReturnLogEvery = 10 * time.Second

// logPerReturn writes one of Return's per-return warnings, unless the same
// message was written less than perReturnLogEvery ago, in which case it is
// counted; the next one written says how many were held back since the last.
// The first of a burst is written at once, so its cause is not delayed.
func (r *Relay) logPerReturn(msg string, kv ...any) {
	now := r.opts.now()
	r.perReturn.Lock()
	if r.perReturn.last == nil {
		r.perReturn.last = map[string]time.Time{}
		r.perReturn.held = map[string]int{}
	}
	if last, ok := r.perReturn.last[msg]; ok && now.Sub(last) < perReturnLogEvery {
		r.perReturn.held[msg]++
		r.perReturn.Unlock()
		return
	}
	held := r.perReturn.held[msg]
	r.perReturn.last[msg] = now
	r.perReturn.held[msg] = 0
	r.perReturn.Unlock()
	r.opts.log("warn", msg, append(kv, "not_logged_since_last", held)...)
}

// kickDrain asks the session's drain to run, without waiting.
func (r *Relay) kickDrain() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// drainInFlight is how many spooled returns a drain has on their way upstream
// at once.
//
// It was one. The upstream acknowledges a return only once it is durable,
// and it makes returns durable in groups: one sync for whatever arrived
// while the last was being written (DIVERGENCE 5.769). A drain that waits
// for each return before sending the next never lets a group form, so every
// return paid a sync of its own. On r720 (FreeBSD, ZFS) a million spooled
// returns drained at about 400 a second, 2,491 s in all, and the same
// 20,000 drained at about 500 a second with the upstream's state on ZFS and
// at more than 1,600 with it on a tmpfs, where a sync costs nothing
// (DIVERGENCE 5.808.17).
//
// Half the client's request slots (transport.ShortRequestLimit, 63), so
// that the returns this relay's nodes are still sending, which go upstream
// through the same slots, are not queued behind the backlog. A variable for
// a test.
var drainInFlight = 32

// drain sends what is spooled, oldest first, until the spool is empty, a
// return cannot be sent, or the upstream refuses one it has refused fewer
// than maxSpoolAttempts times.
//
// The spool is listed once and walked in order, and listed again when the
// walk is done for what arrived meanwhile. It was listed for every return,
// twice: Next to find the oldest, and Count for the log line. With 25,000
// spooled that was 25.8 ms a return on a Mac before anything was sent, and
// on AWS a relay drained 25,000 at 26 to 38 a second, faster as the spool
// shrank (DIVERGENCE 5.808.2, 5.808.5).
//
// One drain at a time: another drain already running is left to it.
func (r *Relay) drain(ctx context.Context) {
	if !r.drainMu.TryLock() {
		return
	}
	defer r.drainMu.Unlock()
	for {
		names, err := r.spool.List()
		if err != nil || len(names) == 0 {
			return
		}
		if !r.drainNames(ctx, names) {
			return
		}
	}
}

// drainNames sends the returns names, oldest first, with up to
// drainInFlight of them on their way at once. It answers whether the drain
// should list the spool again: false once one return could not be sent or
// was refused, or the session ended.
//
// The order a return is handed out is still its age, but the upstream may
// record the returns of one window in another order. Nothing reads meaning
// into that: a return stands alone, and two returns of one node to one job
// do not exist. Oldest first still matters across the spool -- an outage's
// first returns are the ones somebody is waiting longest for -- and that is
// kept.
//
// A failure stops the handing out, not the returns already on their way.
// Each of those ends as it would have alone: removed once the upstream
// has it, kept if not. So a stop loses nothing and sends nothing twice, and
// at most drainInFlight sends meet an upstream that has gone, where one
// did, before the drain waits for its next turn.
func (r *Relay) drainNames(ctx context.Context, names []string) bool {
	var stop atomic.Bool
	var wg sync.WaitGroup
	slots := make(chan struct{}, drainInFlight)
	for i, name := range names {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil || stop.Load() {
			break
		}
		wg.Add(1)
		go func(name string, remaining int) {
			defer wg.Done()
			defer func() { <-slots }()
			if !r.drainOne(ctx, name, remaining) {
				stop.Store(true)
			}
		}(name, len(names)-i-1)
	}
	wg.Wait()
	return !stop.Load() && ctx.Err() == nil
}

// drainOne sends one spooled return, and answers false when the drain
// should stop: the return could not be read or sent, or the upstream
// refused it and may yet take it.
func (r *Relay) drainOne(ctx context.Context, name string, remaining int) bool {
	entry, err := r.spool.Read(name)
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil {
		r.opts.log("warn", "a spooled return could not be read; keeping it",
			"file", name, "error", err.Error())
		return false
	}
	var ret job.Return
	if err := json.Unmarshal(entry.Body, &ret); err != nil {
		// Not a return. Removed rather than retried for ever: it
		// will never become one.
		r.opts.log("warn", "a spooled entry is not a return; discarding it", "file", entry.Name)
		_ = r.spool.Remove(entry)
		return true
	}
	sendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	err = r.postReturn(sendCtx, &ret)
	cancel()
	var refused *transport.RefusedError
	if errors.As(err, &refused) {
		// A refusal is dropped only after several attempts, never
		// on the first. Leaving it at the head of the spool for
		// ever would block every later return behind it, but
		// dropping it at once discards a return the upstream
		// refused only because it had not yet caught up with who
		// this relay proxies for.
		n := r.attempt(entry.Name)
		if n < maxSpoolAttempts {
			r.opts.log("warn", "the upstream refused a spooled return; keeping it",
				"jid", string(ret.JID), "node_id", ret.NodeID,
				"attempt", n, "error", refused.Error())
			return false
		}
		r.returnsUp.With("discarded").Inc()
		r.opts.log("warn", "the upstream refused a spooled return too often; discarding it",
			"jid", string(ret.JID), "node_id", ret.NodeID,
			"attempts", n, "error", refused.Error())
		r.forget(entry.Name)
		_ = r.spool.Remove(entry)
		return true
	}
	if err != nil {
		// Stopped at the first failure, so the upstream is not
		// hammered while it is down. Up to drainInFlight sends can
		// fail together when it goes, so the warning is written
		// once per perReturnLogEvery with the rest counted, as
		// Return's own are.
		r.logPerReturn("a spooled return could not be sent; keeping it",
			"jid", string(ret.JID), "remaining", remaining+1, "error", err.Error())
		return false
	}
	r.returnsUp.With("drained").Inc()
	r.opts.log("info", "drained a spooled return",
		"jid", string(ret.JID), "node_id", ret.NodeID, "remaining", remaining)
	r.forget(entry.Name)
	_ = r.spool.Remove(entry)
	return true
}

// postReturn sends one return upstream.
func (r *Relay) postReturn(ctx context.Context, ret *job.Return) error {
	if r.returnFn != nil {
		return r.returnFn(ctx, ret)
	}
	return r.opts.Upstream.Return(ctx, ret)
}

// ForwardEvent sends one local event upstream if its tag matches.
//
// SPEC 5.3's second improvement: explicit and filterable, rather than
// the syndic's all-or-nothing. An estate with a busy segment behind a
// relay should be able to forward the job returns and leave the beacon
// chatter local.
func (r *Relay) ForwardEvent(e *eventbus.Event) {
	if !r.wants(e.Tag) {
		return
	}
	if !r.isConnected() {
		// Not spooled. A return is a job's answer and its loss is a
		// job that looks unanswered; an event is a record, and
		// spooling every event of an outage would fill the disk with
		// the thing that was already lost. The gap is visible in the
		// upstream's own bus, which has offsets.
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := r.opts.Upstream.SendEvent(ctx, transport.EventRequest{
		Tag: e.Tag, Data: encodeEventData(e), Correlation: e.Correlation,
	}); err != nil {
		r.opts.log("warn", "an event could not be forwarded upstream",
			"tag", e.Tag, "error", err.Error())
		return
	}
	r.eventsUp.Inc()
}

func encodeEventData(e *eventbus.Event) json.RawMessage {
	if len(e.Data) == 0 {
		return nil
	}
	encoded, err := json.Marshal(e.Data)
	if err != nil {
		return nil
	}
	return encoded
}

// wants reports whether an event tag is forwarded.
func (r *Relay) wants(tag string) bool {
	for _, glob := range r.opts.EventTags {
		if eventbus.MatchTag(glob, tag) {
			return true
		}
	}
	return false
}

// connectedNodes is this relay's own nodes, each with the time its
// stream began, the relay itself left out.
func (r *Relay) connectedNodes() map[string]time.Time {
	var connected map[string]time.Time
	if r.connectedFn != nil {
		connected = r.connectedFn()
	} else {
		connected = r.fleet().Connected()
	}
	delete(connected, r.opts.ID)
	return connected
}

// absentNodes is the nodes this relay still counts and cannot reach now,
// the ones in connected left out: its own whose keys are accepted here and
// that have no stream, and the nodes of its own relays that have gone,
// which its fleet holds as lost.
//
// They are what a hub counts absent when it holds them itself, and the
// upstream is told so it can do the same. They were not told at all: a node
// that disconnected was sent as `left`, the upstream forgot it, and a job
// matched without it. On AWS, with a leaf relay of 25,000 stopped, its
// middle relay sent `left` for all 25,001 and pings matched 75,000 with
// none absent (DIVERGENCE 5.808.2).
func (r *Relay) absentNodes(connected map[string]time.Time) (map[string]bool, error) {
	var ids []string
	if r.absentFn != nil {
		var err error
		if ids, err = r.absentFn(); err != nil {
			return nil, err
		}
	} else {
		for id := range r.fleet().Lost() {
			ids = append(ids, id)
		}
		if srv := r.opts.Server; srv != nil && srv.Authority != nil && srv.Authority.Store != nil {
			accepted, err := srv.Authority.Store.Accepted(r.opts.now())
			if err != nil {
				// Not a sync without them: every node told absent before
				// would be sent as left, and forgotten upstream.
				return nil, fmt.Errorf("listing the nodes accepted here: %w", err)
			}
			ids = append(ids, accepted...)
		}
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id == r.opts.ID {
			continue
		}
		if _, up := connected[id]; up {
			continue
		}
		out[id] = true
	}
	return out, nil
}

// subordinate is one node as the upstream should see it.
func (r *Relay) subordinate(id string) transport.Subordinate {
	if r.subordinateFn != nil {
		return r.subordinateFn(id)
	}
	sub := transport.Subordinate{NodeID: id}
	if data, err := r.opts.Server.NodeData(id); err == nil && data != nil {
		sub.Grains, sub.Version = data.Grains, data.Version
	}
	return sub
}

func (r *Relay) send(ctx context.Context, u transport.RelayUpdate) error {
	if r.sendFn != nil {
		return r.sendFn(ctx, u)
	}
	sendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return r.opts.Upstream.RelayUpdate(sendCtx, u)
}

// sync tells the upstream what changed in this relay's fleet since it last
// acknowledged anything: the nodes that joined or reconnected, with their
// grains, the nodes that became absent (absentNodes), and the nodes that
// left, which are the ones that are neither: gone from here altogether.
// The first sync of a session is a reset and names every node.
//
// It used to send the whole fleet, every node with its grains, on every
// change, in one request the upstream read under 1 MiB: at 25,000 nodes
// behind a relay every update was refused, and the upstream matched none
// of them (DIVERGENCE 5.777). And it recorded the fleet as reported
// before the send, so a refused update was never sent again. Now each
// part is at most transport.RelayUpdatePart, and a node is recorded only
// once the part naming it was acknowledged; a part that fails is the next
// sync's to send. A part is also at most transport.RelayUpdateNodes nodes,
// because the upstream writes each node's record before it answers.
func (r *Relay) sync(ctx context.Context) error {
	r.syncMu.Lock()
	defer r.syncMu.Unlock()

	connected := r.connectedNodes()
	absent, err := r.absentNodes(connected)
	if err != nil {
		return err
	}
	r.mu.Lock()
	reset := !r.synced
	var joined, gone, left []string
	for id, since := range connected {
		if at, ok := r.reported[id]; reset || !ok || !at.Equal(since) {
			joined = append(joined, id)
		}
	}
	for id := range absent {
		if at, ok := r.reported[id]; reset || !ok || !at.IsZero() {
			gone = append(gone, id)
		}
	}
	if !reset {
		for id := range r.reported {
			if _, ok := connected[id]; !ok && !absent[id] {
				left = append(left, id)
			}
		}
	}
	r.mu.Unlock()
	if !reset && len(joined) == 0 && len(gone) == 0 && len(left) == 0 {
		return nil
	}
	// In order, so that the parts are the same for the same fleet and a
	// test can say which node is in which.
	sort.Strings(joined)
	sort.Strings(gone)
	sort.Strings(left)

	parts := 0
	began := time.Now()
	progress := r.reportSyncProgress(reset, len(joined)+len(gone)+len(left), began)
	defer progress.stop()
	flush := func(u transport.RelayUpdate, since map[string]time.Time) error {
		if err := r.send(ctx, u); err != nil {
			return fmt.Errorf("part %d of the fleet update (%d joined, %d absent, %d left): %w",
				parts+1, len(u.Subordinates), len(u.Absent), len(u.Left), err)
		}
		parts++
		progress.parts.Add(1)
		progress.nodes.Add(int64(len(u.Subordinates) + len(u.Absent) + len(u.Left)))
		r.mu.Lock()
		if r.reported == nil {
			r.reported = map[string]time.Time{}
		}
		if u.Reset {
			r.synced = true
		}
		for id, at := range since {
			r.reported[id] = at
		}
		for _, id := range u.Absent {
			r.reported[id] = time.Time{}
		}
		for _, id := range u.Left {
			delete(r.reported, id)
		}
		r.mu.Unlock()
		return nil
	}

	u := transport.RelayUpdate{Reset: reset}
	since := map[string]time.Time{}
	size := 0
	// add puts n bytes into the current part, sending it first if they
	// would take it past either bound, its size or its count of nodes. A
	// part always takes at least one entry, so a node whose grains alone
	// are near the bound still goes.
	add := func(n int) error {
		if size > 0 && (size+n > transport.RelayUpdatePart || len(u.Subordinates) >= transport.RelayUpdateNodes) {
			if err := flush(u, since); err != nil {
				return err
			}
			u, since, size = transport.RelayUpdate{}, map[string]time.Time{}, 0
		}
		size += n
		return nil
	}
	for _, id := range left {
		if err := add(len(id) + 3); err != nil {
			return err
		}
		u.Left = append(u.Left, id)
	}
	for _, id := range gone {
		if err := add(len(id) + 3); err != nil {
			return err
		}
		u.Absent = append(u.Absent, id)
	}
	for _, id := range joined {
		sub := r.subordinate(id)
		encoded, err := json.Marshal(sub)
		if err != nil {
			return err
		}
		if err := add(len(encoded) + 1); err != nil {
			return err
		}
		u.Subordinates = append(u.Subordinates, sub)
		since[id] = connected[id]
	}
	// The last part, or the only one; a reset with no node is still sent,
	// because it empties what the upstream held.
	if err := flush(u, since); err != nil {
		return err
	}
	progress.stop()
	r.opts.log("info", "told the upstream the fleet changed",
		"joined", len(joined), "absent", len(gone), "left", len(left), "reset", reset, "parts", parts,
		"took", time.Since(began).Round(time.Millisecond).String())
	return nil
}

// syncProgress is what one sync has had acknowledged so far, for
// reportSyncProgress's line.
type syncProgress struct {
	parts, nodes atomic.Int64
	done         chan struct{}
	exited       chan struct{}
	once         sync.Once
}

// stop ends the progress line and waits for it, so no "still telling" line
// follows the one saying the sync finished. It may be called twice.
func (p *syncProgress) stop() {
	p.once.Do(func() { close(p.done) })
	<-p.exited
}

// syncProgressEvery is how often a sync still running says so.
//
// A relay logged its sync only when the sync finished. In RL9 a middle relay
// reset at one 1,000-node part every 8.3 seconds, so for minutes the relay
// logged nothing at all, and its spool waited behind the sync with nothing
// to say why: it looked dead, and the only way to tell it was not was to
// read the upstream's log (DIVERGENCE 5.808.13). The upstream side of that
// slow sync was fixed in 5.808.12; this is for the next one, whatever makes
// it slow. Ten seconds, because a sync that finishes inside that says
// nothing more than it did, and the 25 parts of a 25,000-node reset take
// about a second when the upstream is well. The number is chosen, not
// measured.
func (r *Relay) syncProgressEvery() time.Duration {
	if r.progressEvery > 0 {
		return r.progressEvery
	}
	return 10 * time.Second
}

// reportSyncProgress logs, every syncProgressEvery until stopped, how much of
// a sync of total entries the upstream has acknowledged, and which part it is
// waiting for. It is a ticker rather than a line per part because the case
// that needs it most is a part that does not come back: a send waits up to
// 30 seconds, and a line logged when a part is acknowledged says nothing
// while one is not.
func (r *Relay) reportSyncProgress(reset bool, total int, began time.Time) *syncProgress {
	p := &syncProgress{done: make(chan struct{}), exited: make(chan struct{})}
	go func() {
		defer close(p.exited)
		tick := time.NewTicker(r.syncProgressEvery())
		defer tick.Stop()
		for {
			select {
			case <-p.done:
				return
			case <-tick.C:
				parts, sent := p.parts.Load(), p.nodes.Load()
				if parts > 0 && sent >= int64(total) {
					// Every part is acknowledged and the sync is
					// finishing: there is no part to wait for, and the
					// line saying so is about to be logged.
					continue
				}
				r.opts.log("info", "still telling the upstream the fleet changed; "+
					"returns wait until it has been told",
					"reset", reset, "parts", parts, "sent", sent, "of", total,
					"waiting_for_part", parts+1, "elapsed", time.Since(began).Round(time.Second).String())
			}
		}
	}()
	return p
}

// watchFleet tells the upstream when the subordinate set changes, once
// the session's first sync has been acknowledged; until then that sync is
// the session's own to finish.
func (r *Relay) watchFleet(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !r.isConnected() {
				return
			}
			r.mu.Lock()
			synced := r.synced
			r.mu.Unlock()
			if !synced {
				continue
			}
			if err := r.sync(ctx); err != nil {
				r.opts.log("warn", "the upstream could not be told the fleet changed; "+
					"what it was not told is sent at the next check", "error", err.Error())
			}
		}
	}
}

func (r *Relay) setConnected(v bool) {
	r.mu.Lock()
	r.connected = v
	r.mu.Unlock()
}

func (r *Relay) isConnected() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.connected
}

// Spooled reports how many returns are waiting, for
// `sys.list_extensions`-style introspection and for a metric.
func (r *Relay) Spooled() int { return r.spool.Count() }

// fleet is the relay's own subordinates, through the accessor rather
// than the field: the hub creates it lazily on the first connection,
// and the relay reads it before any node has arrived.
func (r *Relay) fleet() *hub.Fleet { return r.opts.Server.LiveFleet() }

// forwarded reports whether a jid is one the upstream dispatched and
// this relay passed down.
//
// A job submitted to the relay directly is the relay's own business:
// the upstream has no record of it, so a return for it comes back
// refused as an unknown jid — and before this check that refusal sat at
// the head of the spool for ever. The marker is the submitter that
// record wrote, so no separate index has to be kept correct.
//
// The answer is kept per job ID (origin), so the record is read at most
// once per job: when the relay restarted after forwarding it, or for a job
// submitted here. A job whose record cannot be read is not kept, since it
// may be recorded yet.
func (r *Relay) forwarded(jid job.ID) bool {
	if r.opts.Server.Jobs == nil {
		return false
	}
	r.originMu.Lock()
	defer r.originMu.Unlock()
	if e, ok := r.origin[jid]; ok && r.opts.now().Before(e.until) {
		return e.forwarded
	}
	get := r.opts.Server.Jobs.Get
	if r.getJobFn != nil {
		get = r.getJobFn
	}
	j, err := get(jid)
	if err != nil {
		return false
	}
	fwd := j.Submitter == r.submitter()
	r.keep(jid, fwd, j.Expires)
	return fwd
}

// remember keeps a job ID's origin, as forwarded would find it.
func (r *Relay) remember(jid job.ID, fwd bool, until time.Time) {
	r.originMu.Lock()
	defer r.originMu.Unlock()
	r.keep(jid, fwd, until)
}

// keep is remember with originMu held. A job with no expiry is kept for an
// hour, as record assumes for a stamp it cannot read.
func (r *Relay) keep(jid job.ID, fwd bool, until time.Time) {
	now := r.opts.now()
	if r.origin == nil {
		r.origin = map[job.ID]originEntry{}
	}
	if until.IsZero() {
		until = now.Add(time.Hour)
	}
	if len(r.origin) >= maxOrigins {
		for id, e := range r.origin {
			if !now.Before(e.until) {
				delete(r.origin, id)
			}
		}
		if len(r.origin) >= maxOrigins {
			r.origin = map[job.ID]originEntry{}
		}
	}
	r.origin[jid] = originEntry{forwarded: fwd, until: until}
}

// submitter is the marker record writes on a job that came from
// upstream.
func (r *Relay) submitter() string { return "relay:" + r.opts.ID }
