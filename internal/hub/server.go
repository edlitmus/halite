// Package hub is the control plane of SPEC section 6: the endpoints a
// node talks to, over the mutual-TLS transport.
//
// The rule the whole package follows is that a node's identity comes
// from the certificate the TLS layer verified and never from the
// request body. A body says what a node wants; the certificate says who
// is asking.
package hub

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/log"
	"github.com/halostat/halostat/internal/metrics"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/ratelimit"
	"github.com/halostat/halostat/internal/target"
	"github.com/halostat/halostat/internal/tracing"
	"github.com/halostat/halostat/internal/transport"
	"github.com/halostat/halostat/internal/version"
)

// Server holds what the endpoints need.
type Server struct {
	// QueueMaxTTL is queue_max_ttl, the longest a queued job may wait;
	// zero is DefaultQueueMaxTTL.
	QueueMaxTTL time.Duration
	// EnrollReadTimeout bounds reading an enrollment request; zero is
	// transport.HandshakeTimeout.
	EnrollReadTimeout time.Duration
	// EnrollSourceRate and EnrollSourceBurst bound how fast one address
	// may make enrollment requests that are charged, a second and at
	// once; zero is the default. See enrollLimit.
	EnrollSourceRate  float64
	EnrollSourceBurst int
	enrollLimitOnce   sync.Once
	enrollLimit       *enrollLimit
	// enrollStep, when set, runs at two points in an enrollment whose
	// token TokenAdmits passed: "admitted", after TokenAdmits has said
	// how many uses are left and before hold is asked, and "held", after
	// hold and before the key store sees the request. They are the two
	// windows DIVERGENCE 5.672 is about, and this lets a test stop one
	// request in either while others go past it, rather than hoping a
	// storm finds them -- as Store.between does for 5.323. Nil in
	// production.
	enrollStep func(step string)

	// NodeEventRate and NodeEventBurst bound the event data one node may
	// post, in bytes a second and bytes at once; zero is the default.
	NodeEventRate  float64
	NodeEventBurst int
	eventBucketsMu sync.Mutex
	eventBuckets   map[string]*ratelimit.Bucket

	// MaxNodeConnections is `max_node_connections`: how many subscribe
	// streams the hub holds at once; zero is the default. See
	// DefaultMaxNodeConnections.
	MaxNodeConnections int
	connLimitLog       connLimitLog

	// RelaySubordinates is `relay_subordinates`: for each relay's node
	// id, the globs of the node ids it may claim. A relay with no entry
	// claims none. See relayMayNotClaim.
	RelaySubordinates map[string][]string

	// RelayRoutesFile is where a graceful stop writes which relay holds
	// which node, for the next start to read (restoreRelayRoutes). Empty
	// keeps nothing.
	RelayRoutesFile string

	// pillarCompiles counts compilePillar calls, for the tests that hold
	// a targeting path to compiling a node's pillar once rather than
	// once per question asked about it.
	pillarCompiles atomic.Int64

	Authority *keystore.Authority
	// OnCAChange is told when the reconcile loop finds the hub's CAs have
	// changed -- a phase of `keys rotate-ca` (SPEC 7.5) -- so that what is
	// built from them outside this package, the hub's own serving
	// certificate, follows. May be nil.
	OnCAChange func(*pki.CASet)
	// conns is every connection Serve holds, for closing the ones a
	// retired CA admitted (retiredca.go).
	conns conns
	Log   *log.Logger
	// Now is the clock, for the tests.
	Now func() time.Time
	// Context bounds work the hub starts on its own -- a batch in
	// flight -- so that stopping the hub stops it. Serve sets it.
	Context context.Context
	// PingInterval is how often an idle subscribe stream says
	// something, so that a node can tell a quiet hub from a dead one.
	PingInterval time.Duration

	// Fleet is the set of nodes with a live stream. It is created on
	// first use; a caller may set one to share it.
	Fleet     *Fleet
	fleetOnce sync.Once

	// Jobs is the job cache of SPEC 9.4. Without one the hub still
	// dispatches, and nothing can be looked up afterwards, so `serve`
	// always provides it.
	Jobs *job.Cache
	// Nodes is the node data cache of SPEC 8.3, which is what targeting
	// on a grain reads.
	Nodes     *NodeCache
	nodesOnce sync.Once
	// Nodegroups is the configured nodegroup table.
	Nodegroups target.Nodegroups

	// Files is the state tree this hub serves, or nil for a hub that
	// serves none. SPEC section 13.
	Files *fileserver.Roots
	// HashType is the digest the file server publishes, sha256 by
	// default.
	HashType string
	// digests keeps each served file's digest while the file is
	// unchanged, so that a fetch does not re-read and re-hash it
	// (DIVERGENCE 5.785).
	digests fileserver.DigestCache
	// listings answers a repeated file listing from memory for a moment;
	// see listingCacheFor.
	listings listingCache
	// reservedWarned is the last `_halite/` problem logged per
	// environment, so a refusal is said once rather than per file.
	reservedWarned sync.Map
	// Pillar is what this hub needs to compile a node's pillar, or nil
	// for a hub that compiles none.
	Pillar *PillarOptions
	// Events is the bus of SPEC 17, or nil for a hub that keeps none.
	Events *eventbus.Bus
	// EventTagCompat additionally emits every event under its `salt/`
	// equivalent, per SPEC 17.1.
	EventTagCompat bool
	// Mine is what nodes have published, per SPEC 19.5. Nil for a hub
	// that keeps none, which says so rather than answering with an
	// empty set that looks like a fleet with nothing to say.
	Mine     *MineStore
	mineOnce sync.Once

	// Anchors is SPEC 25.7's record of the evidence heads nodes report.
	// Nil for a hub that keeps none, which answers a report with 503
	// rather than a receipt for something it did not write down.
	Anchors *AnchorStore

	// Reactors is the configured reactor of SPEC 18.1. The engine that
	// consumes them is started by `serve`; the list is here so that
	// `reactor.test` and `reactor.list` can read it without one.
	Reactors []ReactorEntry

	// Orch keeps the orchestration records of SPEC 19.1. Nil for a hub
	// that keeps none, which reports that rather than losing a run
	// quietly.
	Orch     *OrchStore
	orchOnce sync.Once

	// Runners is the runner registry of SPEC 19.2, built on first use.
	Runners     *Runners
	runnersOnce sync.Once

	// Policy is the RBAC of SPEC 23.5. A nil policy authorizes
	// nothing, which is what deny by default means when the file is
	// missing as well as when it is empty.
	Policy *policy.Policy

	// UpdateFileServer refreshes a fetching backend — gitfs — and
	// answers with what each remote resolved to. Nil on a hub serving
	// only `roots`, which has nothing to fetch.
	UpdateFileServer func(ctx context.Context) (any, error)

	// OnReturn is called with every fresh return this hub files.
	//
	// It exists for a relay: a hub serving a segment records the
	// return locally and forwards it upstream, and forwarding from
	// here rather than from the handler means a return reaches the
	// upstream by exactly the path it reached the local job cache.
	OnReturn func(ret *job.Return)

	// OnEvent is called with every event this hub appends, for a relay
	// to forward the ones its tag globs name.
	OnEvent func(e *eventbus.Event)

	// AcceptRelays permits a relay to connect. Off by default: an
	// estate that has not decided to run relays should not acquire one
	// because somebody set a flag on a hub in a branch office.
	AcceptRelays bool
	// MaxRelayDepth caps how many relays a connection may be behind.
	// Zero takes SPEC 5.3's default of two.
	MaxRelayDepth int
	// behindRelays is how many relays this hub is behind: zero for a hub
	// nobody relays for, set by the relay that runs on it otherwise, and
	// BehindUnknown until that relay's upstream has said. See
	// SetBehindRelays.
	behindRelays atomic.Int64

	// Metrics is the registry this hub exposes at /v1/metrics. A hub
	// without one is instrumented and records nothing, which is what
	// every test wants and what SPEC 26.2 allows an operator to choose.
	Metrics *metrics.Registry

	// Tracer is SPEC 26.3's, or nil where tracing is off -- which is
	// the default, and which is a nil pointer rather than a disabled
	// object, so an untraced hub allocates nothing per dispatch.
	Tracer *tracing.Tracer

	jobClock     job.Clock
	jobClockOnce sync.Once
	// background counts the work the hub starts outside a request --
	// queued delivery to a node that has just connected. Serve waits
	// for it, because a hub that reports it has stopped while a
	// goroutine is still writing a job record has not stopped.
	background sync.WaitGroup
	// requests counts the handlers running, for the same reason.
	requests inflight

	// metrics is the declared families, nil on a hub with no registry.
	metrics   *hubMetrics
	metricsMu sync.Mutex
	// owed is, per job this process dispatched, who it has not yet
	// heard from: what `halostat_jobs_missing_returns` is the sum of.
	// See owedReturns.
	owed owedReturns

	// batching is the jobs this process has a delivery loop running for,
	// so that a resume of one does not start a second loop (runBatches).
	batching sync.Map
	// queued is, per node, the jobs spooled for it: a hint to find them
	// by, not the record of them. See queueIndex.
	queued queueIndex

	// streamHeartbeat, when set, replaces the 25 seconds a followed
	// event stream may be silent before a blank line is sent, and
	// streamAfterRead runs between such a stream's read and its wait,
	// which is the window a record can be appended in. Both are for
	// tests; a field rather than a package variable so that one test's
	// setting is not read by another test's stream still closing.
	streamHeartbeat time.Duration
	streamAfterRead func()
	// fileAfterOpen runs after a served file is opened and before it is
	// hashed, which is where a file replaced under the hub changes what it
	// serves. Tests only.
	fileAfterOpen func()
	// signedMu serialises the identifier check and the record of a signed
	// submission; signedAfterIdentify runs between them, for tests.
	signedMu            sync.Mutex
	signedAfterIdentify func()
	// settleAfterMissing runs in settleExpired between reading who is
	// missing and writing the settled state, which is the window a late
	// return can land in. Tests only; DIVERGENCE 5.715.
	settleAfterMissing func()
	// keyWatch is what the reconcile loop last saw of each key record.
	keyWatch keyWatch
	// caRenew is which nodes the reconcile loop has asked to renew for a
	// CA rotation, and when.
	caRenew caRenew
}

// goBackground runs work that outlives the request that started it,
// under the hub's own accounting.
//
// A bare `go` here is how a job record gets written after the hub is
// gone: nothing waits for it, so nothing can know it finished.
func (s *Server) goBackground(work func()) {
	s.background.Add(1)
	go func() {
		defer s.background.Done()
		work()
	}()
}

// clock assigns job identifiers that do not collide.
//
// The clock is adopted once. This used to be a bare `if
// s.jobClock.Now == nil && s.Now != nil` assignment, and every caller
// of this function is a request handler — dispatch, orch, the reactor,
// the runner — so two concurrent submissions on a hub with `Now` set
// both wrote the field while `Clock.Next` read it under its own mutex.
// That is an unsynchronised write racing a read.
//
// It never fired in production, because `Now` is nil there and the
// branch is dead. It became reachable when the hub's tests started
// setting the clock before Serve rather than during, which is the fix
// for a different race on the same field, and a dead branch that comes
// alive is worth closing rather than leaving to the next person to
// find. `nodesOnce` immediately below does the same thing for the same
// reason.
//
// Adopting once also settles what the clock *is*: a hub takes the clock
// it was given at first use and keeps it, rather than picking one up
// later because a field changed underneath it.
func (s *Server) clock() *job.Clock {
	s.jobClockOnce.Do(func() {
		if s.Now != nil {
			s.jobClock.Now = s.Now
		}
	})
	return &s.jobClock
}

// nodes is the node data cache, or an empty one held in a temporary
// directory-free form: a hub with no cache still targets on node ID.
func (s *Server) nodes() *NodeCache {
	s.nodesOnce.Do(func() {
		if s.Nodes == nil {
			s.Nodes = &NodeCache{}
		}
	})
	return s.Nodes
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) pingInterval() time.Duration {
	if s.PingInterval > 0 {
		return s.PingInterval
	}
	return 30 * time.Second
}

func (s *Server) info(msg string, kv ...any) {
	if s.Log != nil {
		s.Log.Info(msg, kv...)
	}
}

func (s *Server) warn(msg string, kv ...any) {
	if s.Log != nil {
		s.Log.Warn(msg, kv...)
	}
}

// Handler routes SPEC 6.2's endpoints.
//
// Everything except health and enroll requires a client certificate:
// health because a load balancer holds none, and enroll because getting
// one is what it is for. anonymous_test reads this function and fails
// on a third route mounted without s.authenticated or s.operator.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+transport.PathHealth, s.health)
	mux.HandleFunc("POST "+transport.PathEnroll, s.enroll)
	mux.HandleFunc("POST "+transport.PathEnrollRenew, s.authenticated(s.renew))
	mux.HandleFunc("POST "+transport.PathSubscribe, s.authenticated(s.subscribe))
	mux.HandleFunc("POST "+transport.PathReturn, s.authenticated(s.returned))
	mux.HandleFunc("POST "+transport.PathJobs, s.operator(s.submit))
	mux.HandleFunc("POST "+transport.PathRunners, s.operator(s.runnerCall))
	mux.HandleFunc("GET "+transport.PathJob+"{jid}", s.operator(s.jobStatus))
	mux.HandleFunc("POST "+transport.PathJob+"{jid}/resume", s.operator(s.resume))
	mux.HandleFunc("POST "+transport.PathJob+"{jid}/kill", s.operator(s.kill))
	mux.HandleFunc("PUT "+transport.PathGrains, s.authenticated(s.grainsPush))
	mux.HandleFunc("POST "+transport.PathRelay, s.authenticated(s.relayUpdate))
	mux.HandleFunc("GET "+transport.PathFiles+"{path...}", s.authenticated(s.files))
	mux.HandleFunc("POST "+transport.PathPillar, s.authenticated(s.pillarFor))
	mux.HandleFunc("POST "+transport.PathEvent, s.authenticated(s.events))
	mux.HandleFunc("PUT "+transport.PathMine, s.authenticated(s.minePublish))
	mux.HandleFunc("POST "+transport.PathMineGet, s.authenticated(s.mineFetch))
	mux.HandleFunc("POST "+transport.PathEvidenceAnchor, s.authenticated(s.evidenceAnchor))
	mux.HandleFunc("GET "+transport.PathEvents, s.operator(s.eventStream))
	mux.HandleFunc("GET "+transport.PathMetrics, s.operator(s.metricsExposition))
	mux.HandleFunc("GET "+transport.PathWhoami, s.operator(s.whoami))
	// An unrouted path under /v1/ is a version skew or a scan, and
	// either way the answer is the same shape as every other failure.
	mux.HandleFunc("/", s.notFound)
	// Counted, so that stopping the hub can wait for what it is in the
	// middle of answering, and measured, so that an operator can see
	// which of its endpoints is slow.
	return s.requests.track(s.measured(mux))
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	transport.WriteError(w, http.StatusNotFound, transport.CodeMalformed,
		fmt.Errorf("%s %s is not an endpoint this hub serves", r.Method, r.URL.Path))
}

// health is one of the two endpoints reachable without a client
// certificate, enroll being the other, and it returns a fixed string
// with no state, per SPEC 6.2. It says
// the version because a load balancer's health check is the one request
// that is guaranteed to be made, and "which build is behind this
// address" is otherwise a question that needs a login.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "halostat-hub %s ok\n", version.String())
}

// whoami answers an operator with its principal. It needs no grant:
// what it says is what the caller's own certificate already says, and
// what it proves is that the hub accepted that certificate, which is
// everything s.operator checks (DIVERGENCE 5.804.18).
func (s *Server) whoami(w http.ResponseWriter, r *http.Request, principal string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, principal)
}

// authenticated refuses a request that arrives without a verified
// client certificate, with a revoked one, or with one from a CA the hub
// no longer trusts (retiredca.go).
//
// The revocation check is here as well as in the handshake because a
// connection outlives the handshake that opened it. A revoked node in
// the lab reconnected, reused its established HTTP/2 connection, and
// was served: the transport never saw a second ClientHello to refuse.
func (s *Server) authenticated(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		peer, err := transport.PeerCert(r)
		if err != nil {
			transport.WriteError(w, http.StatusUnauthorized, transport.CodeRefused, err)
			return
		}
		nodeID, err := pki.NodeIDFromCert(peer)
		if err != nil {
			transport.WriteError(w, http.StatusUnauthorized, transport.CodeRefused, err)
			return
		}
		if s.fromRetiredCA(r) {
			s.warn("a node is still connected on a certificate from a retired CA", "node_id", nodeID)
			transport.WriteError(w, http.StatusForbidden, transport.CodeRefused, errRetiredCA)
			return
		}
		if revoker := s.Authority.Revoker; revoker != nil {
			if reason, revoked := revoker.Revoked(pki.SerialString(peer)); revoked {
				s.warn("a revoked node is still connected", "node_id", nodeID, "reason", reason)
				transport.WriteError(w, http.StatusForbidden, transport.CodeRefused,
					fmt.Errorf("this node's enrollment is revoked: %s", reason))
				return
			}
		}
		next(w, r, nodeID)
	}
}

// operator refuses a request that does not arrive on an operator
// certificate, or arrives on a revoked one or one from a CA the hub no
// longer trusts (retiredca.go).
//
// A node's certificate authenticates a node and nothing else: SPEC 9.1
// has the hub authorize a submission against RBAC, and the first half
// of that is knowing that the peer is an operator at all. A node that
// could submit a job would be one compromised host driving the fleet.
func (s *Server) operator(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		peer, err := transport.PeerCert(r)
		if err != nil {
			transport.WriteError(w, http.StatusUnauthorized, transport.CodeRefused, err)
			return
		}
		name, err := pki.OperatorFromCert(peer)
		if err != nil {
			transport.WriteError(w, http.StatusForbidden, transport.CodeRefused, err)
			return
		}
		if s.fromRetiredCA(r) {
			s.warn("an operator is still connected on a certificate from a retired CA", "operator", name)
			transport.WriteError(w, http.StatusForbidden, transport.CodeRefused, errRetiredCA)
			return
		}
		if revoker := s.Authority.Revoker; revoker != nil {
			if reason, revoked := revoker.Revoked(pki.SerialString(peer)); revoked {
				transport.WriteError(w, http.StatusForbidden, transport.CodeRefused,
					fmt.Errorf("this operator certificate is revoked: %s", reason))
				return
			}
		}
		next(w, r, pki.Principal(name))
	}
}

// atEnrollStep runs the test hook enrollStep, if one is set.
func (s *Server) atEnrollStep(step string) {
	if s.enrollStep != nil {
		s.enrollStep(step)
	}
}

// enroll is SPEC 7.3. The request arrives without a client certificate,
// because the whole purpose of it is to get one.
//
// It is the one route that reads an unauthenticated caller's input
// (health reads nothing; anonymous_test holds the list), so its body is
// bounded to what a CSR needs and its read to HandshakeTimeout. The
// listener sets only ReadHeaderTimeout, deliberately: a server-wide
// ReadTimeout would also cut /v1/subscribe, which is a long-lived
// request. So this request sets its own deadline, and a caller that
// sends headers and then trickles a body is cut off rather than held
// (issue 321, M-06).
func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	s.enrollLimitOnce.Do(func() { s.enrollLimit = newEnrollLimit() })
	source := enrollSource(r)
	rate := s.enrollSourceRate()
	// Counted rather than logged, as the event limit is, because a line
	// per refusal would move the flood into the hub's log.
	refuse := func(wait time.Duration) {
		s.countEnrollment("rate_limited")
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)))
		transport.WriteError(w, http.StatusTooManyRequests, transport.CodeRateLimited,
			fmt.Errorf("this address has made more enrollment requests than enroll_source_rate allows "+
				"(%d at once, then one every %s); try again in %s", s.enrollSourceBurst(),
				time.Duration(float64(time.Second)/rate).Round(time.Second), wait))
	}
	limited := func() bool {
		wait := s.enrollLimit.admit(source, s.now(), rate, s.enrollSourceBurst())
		if wait == 0 {
			return false
		}
		refuse(wait)
		return true
	}

	if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(s.enrollReadTimeout())); err != nil {
		// Said rather than dropped: this is how the bound was first found
		// doing nothing, because the metrics wrapper hid the connection.
		s.warn("enrollment has no read deadline", "error", err.Error())
	}
	// The body is read before the budget is asked, because whether this
	// request is charged at all depends on the token inside it; see
	// enrollLimit. A source over its budget used to cost the hub a TLS
	// handshake and nothing else, and now costs a body of at most
	// MaxEnrollBody, read within enrollReadTimeout -- the bounds 5.338
	// put on any one request -- plus, for a request carrying a token, a
	// hash and one file opened. It is the price of a token-mode bootstrap
	// not being refused for arriving all at once (DIVERGENCE 5.658).
	var req transport.EnrollRequest
	if err := transport.ReadJSON(w, r, transport.MaxEnrollBody, &req); err != nil {
		// Charged, as a malformed request always was, and a source over
		// its budget is told that rather than what was wrong with it.
		if !limited() {
			transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
		}
		return
	}
	kreq := keystore.Request{
		CSR:        []byte(req.CSR),
		PQCSR:      []byte(req.CSRMLDSA87),
		Token:      req.Token,
		RemoteAddr: r.RemoteAddr,
	}

	// A request whose token would spend, with a use of it free to hold,
	// is let through uncharged; every other request is charged on entry,
	// before the key store sees it, so that a burst from one address
	// cannot all pass the check before any of it is counted.
	exempt := false
	if tokenID, left, ok := s.Authority.TokenAdmits(kreq); ok {
		s.atEnrollStep("admitted")
		if s.enrollLimit.hold(tokenID, left) {
			exempt = true
			defer s.enrollLimit.unhold(tokenID)
			s.atEnrollStep("held")
		}
	}
	if !exempt && limited() {
		return
	}
	// An exempt request that is about to write a pending record has not
	// spent its token after all, and is charged before the record is
	// written, under the key store's lock, or told to wait and writes
	// nothing. hold does not make this unnecessary: it reads a count of
	// uses left that may be stale by the time it is asked, and a charged
	// request carrying the same token can spend a use a holder was
	// counting on. Charging once Enroll had returned left the record
	// written first, and a burst of these left more pending than the
	// limit allows (DIVERGENCE 5.672).
	charged := false
	var notAdmitted *enrollWait
	if exempt {
		kreq.Admit = func() error {
			if wait := s.enrollLimit.admit(source, s.now(), rate, s.enrollSourceBurst()); wait > 0 {
				notAdmitted = &enrollWait{wait}
				return notAdmitted
			}
			charged = true
			return nil
		}
	}

	res, err := s.Authority.Enroll(kreq)
	if res != nil && res.NodeID != "" {
		// The name has a record here now, in whatever state, and a relay
		// may not speak for it (Fleet.ForgetRelayed).
		s.fleet().ForgetRelayed(res.NodeID)
	}
	if notAdmitted != nil && errors.Is(err, notAdmitted) {
		refuse(notAdmitted.wait)
		return
	}

	// The two outcomes an honest fleet repeats are not metered: a
	// certificate issued, and a pending answer for a record that was
	// already there. A charged request is given its charge back for
	// those; an exempt one is charged for anything else -- a name held
	// by another key, say -- once it is known, unless Admit charged it
	// already, before the pending record it wrote. See enrollLimit.
	free := err == nil || (errors.Is(err, keystore.ErrPending) && res != nil && !res.Recorded)
	switch {
	case free && !exempt:
		s.enrollLimit.refund(source, s.now(), rate)
	case !free && exempt && !charged:
		s.enrollLimit.charge(source, s.now(), rate)
	}

	switch {
	case errors.Is(err, keystore.ErrPending):
		s.countEnrollment("pending")
		s.info("enrollment request is pending",
			"node_id", res.NodeID, "fingerprint", res.Fingerprint, "from", r.RemoteAddr)
		s.emit(tagEnroll(res.NodeID, string(keystore.Pending)), res.NodeID, map[string]any{
			"fingerprint": res.Fingerprint, "from": r.RemoteAddr,
		})
		transport.WriteJSON(w, http.StatusAccepted, transport.EnrollResponse{
			NodeID:      res.NodeID,
			State:       string(keystore.Pending),
			Fingerprint: res.Fingerprint,
			Message:     "waiting for an operator to accept this request",
		})
	case errors.Is(err, keystore.ErrRefused):
		// The detail goes in the hub's log, where an operator can see
		// it. The node is told that it was refused.
		s.countEnrollment("refused")
		s.warn("enrollment refused", "from", r.RemoteAddr, "error", err.Error())
		s.emit("halostat/error/enrollment", "", map[string]any{
			"from": r.RemoteAddr, "error": err.Error(),
		})
		transport.WriteError(w, http.StatusForbidden, transport.CodeRefused,
			errors.New("enrollment refused; the hub's log says why"))
	case errors.Is(err, keystore.ErrMalformed):
		// The caller's own bytes, described back to it: worth saying, and
		// nothing of the hub's in it.
		s.countEnrollment("failed")
		s.warn("enrollment failed", "from", r.RemoteAddr, "error", err.Error())
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
	case err != nil:
		// The hub's own failure. The text names key store paths and how
		// they failed, and this caller is unauthenticated, so it stays in
		// the log, as a refusal's detail does. A 500 rather than the 400
		// this was: the request may be fine, and a 4xx tells the node the
		// hub has refused it for good, which made `enroll --force` delete
		// the key it was enrolling (DIVERGENCE 5.400). Still charged to the
		// source: what failed is not known to be the hub's alone.
		s.countEnrollment("failed")
		s.warn("enrollment failed", "from", r.RemoteAddr, "error", err.Error())
		transport.WriteError(w, http.StatusInternalServerError, transport.CodeInternal,
			errors.New("the hub could not complete this enrollment request; its log says why"))
	default:
		s.countEnrollment("issued")
		if res.Superseded != "" {
			s.warn("a token's enrollment replaced a pending request by another key",
				"node_id", res.NodeID, "fingerprint", res.Fingerprint,
				"superseded", res.Superseded, "from", r.RemoteAddr)
		}
		s.info("enrollment issued",
			"node_id", res.NodeID, "fingerprint", res.Fingerprint, "from", r.RemoteAddr)
		s.emit(tagEnroll(res.NodeID, string(keystore.Accepted)), res.NodeID, map[string]any{
			"fingerprint": res.Fingerprint, "from": r.RemoteAddr,
		})
		transport.WriteJSON(w, http.StatusOK, transport.EnrollResponse{
			NodeID:      res.NodeID,
			State:       string(keystore.Accepted),
			Cert:        string(res.Cert),
			CertMLDSA87: string(res.PQCert),
			CA:          string(res.CABundle),
			Fingerprint: res.Fingerprint,
		})
	}
}

// enrollReadTimeout is how long an enrollment request may take to
// arrive; EnrollReadTimeout overrides it for a test.
func (s *Server) enrollReadTimeout() time.Duration {
	if s.EnrollReadTimeout > 0 {
		return s.EnrollReadTimeout
	}
	return transport.HandshakeTimeout
}

// renew is SPEC 7.4's automatic renewal: no operator, no token, because
// the node has already authenticated as itself on this very connection.
func (s *Server) renew(w http.ResponseWriter, r *http.Request, nodeID string) {
	var req transport.EnrollRequest
	if err := transport.ReadJSON(w, r, transport.MaxRequestBody, &req); err != nil {
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
		return
	}
	peer, err := transport.PeerCert(r)
	if err != nil {
		transport.WriteError(w, http.StatusUnauthorized, transport.CodeRefused, err)
		return
	}
	res, err := s.Authority.RenewPQ(peer, []byte(req.CSR), []byte(req.CSRMLDSA87))
	if err != nil {
		s.warn("renewal refused", "node_id", nodeID, "error", err.Error())
		status := http.StatusForbidden
		if !errors.Is(err, keystore.ErrRefused) {
			status = http.StatusBadRequest
		}
		transport.WriteError(w, status, transport.CodeRefused, err)
		return
	}
	s.info("certificate renewed", "node_id", res.NodeID, "fingerprint", res.Fingerprint)
	s.emit(tagKey(res.NodeID, "renew"), res.NodeID, map[string]any{"fingerprint": res.Fingerprint})
	// The stream this node is on was opened with the certificate that
	// has just been superseded. Ending it makes the node come back
	// holding the new one; leaving it open leaves a live stream
	// authenticated by a serial the hub has just revoked.
	s.fleet().Reload(res.NodeID, "certificate renewed")
	transport.WriteJSON(w, http.StatusOK, transport.EnrollResponse{
		NodeID:      res.NodeID,
		State:       string(keystore.Accepted),
		Cert:        string(res.Cert),
		CertMLDSA87: string(res.PQCert),
		CA:          string(res.CABundle),
		Fingerprint: res.Fingerprint,
	})
}
