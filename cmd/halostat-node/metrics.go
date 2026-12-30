package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/certreload"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/metrics"
	"github.com/halostat/halostat/internal/tracing"
	"github.com/halostat/halostat/internal/transport"
	"github.com/halostat/halostat/internal/treesign"
)

// nodeMetrics is what a node counts about itself.
//
// SPEC 6.1 has a node dial the hub and be dialled by nothing, and this
// is the one deliberate exception: an agent asked for `metrics_listen`
// serves `/v1/metrics` there and nothing else. Recorded as DIVERGENCE
// 1.11, because it is a listener on a machine the specification says
// has none.
//
// Off unless the address is set. A port on every managed machine is a
// decision an operator makes, not one that arrives with an upgrade.
//
// Only the agent serves it. A one-shot `halostat-node call` is a fresh
// process whose counters start at zero and whose lifetime is a second;
// there is nothing for a scraper to reach and nothing worth reaching.
type nodeMetrics struct {
	registry *metrics.Registry
	listen   string
	// The certificate settings are kept rather than loaded, because
	// every command line builds one of these and only the agent serves
	// anything: reading a certificate from disk for `halostat-node call`
	// would report a misconfigured endpoint on every command an
	// operator typed, and reading it at construction would report it
	// through whatever logger existed then.
	certFile, keyFile, clientCAFile string
	// pqCertFile and pqKeyFile are the ML-DSA-87 pair served beside it,
	// or empty (DIVERGENCE 5.804.7).
	pqCertFile, pqKeyFile string
	// clientCAs is metrics_client_ca as serverTLS loaded it, for the
	// check each request makes; nil when no client certificate is asked
	// for.
	clientCAs *certreload.Pool
	// info and warn are the agent's logger, for what the listener has to
	// say after it has started: a certificate replaced on disk and picked
	// up, or replaced with one it cannot load. Nil outside the agent.
	info, warn func(msg string, kv ...any)

	jobs         *metrics.Counter
	jobDuration  *metrics.Histogram
	jobsRefused  *metrics.Counter
	jobsAccepted *metrics.Counter
	returnsDrop  *metrics.Counter
	stateCompile *metrics.Histogram
	stateRun     *metrics.Histogram

	extCalls    *metrics.Counter
	extDuration *metrics.Histogram
	extTimeouts *metrics.Counter

	beaconEvents      *metrics.Counter
	beaconDropped     *metrics.Counter
	beaconRateLimited *metrics.Counter
	beaconFailures    *metrics.Counter

	hubRequests *metrics.Counter
	hubDuration *metrics.Histogram
	reconnects  *metrics.Counter
	connected   *metrics.Gauge

	scheduleRuns *metrics.Counter

	evidenceRecords    *metrics.Counter
	evidenceFailures   *metrics.Counter
	evidenceUnrecorded *metrics.Counter
	anchorProblems     *metrics.Counter

	treeRefusals *metrics.Counter
	treeIssued   *metrics.Gauge

	trustSkipped *metrics.Gauge
}

// newNodeMetrics reads the settings and declares the families.
//
// A node with no `metrics_listen` gets a struct whose registry is nil,
// and every metric on it is nil too. The metrics package makes each of
// those a no-op, so the call sites are unconditional and a node that
// exposes nothing pays for nothing.
//
// Nothing is read from disk here and nothing can fail. What the
// certificate settings name is checked when the agent comes to serve
// them, which is where the failure is worth a line and where there is a
// logger that has the node's identity on it.
func newNodeMetrics(cfg *config.Config) *nodeMetrics {
	m := &nodeMetrics{}
	if !cfg.Bool("metrics", true) {
		return m
	}
	m.listen = strings.TrimSpace(cfg.String("metrics_listen", ""))
	if m.listen == "" {
		return m
	}
	m.certFile = cfg.String("metrics_tls_cert", "")
	m.keyFile = cfg.String("metrics_tls_key", "")
	m.pqCertFile = cfg.String("metrics_tls_cert_mldsa87", "")
	m.pqKeyFile = cfg.String("metrics_tls_key_mldsa87", "")
	m.clientCAFile = cfg.String("metrics_client_ca", "")

	r := metrics.NewRegistry()
	m.registry = r
	r.BuildInfo("node")
	r.Process("node")

	m.jobs = r.Counter("halostat_node_jobs_total",
		"Jobs this node ran, by function and outcome.", "fun", "result")
	m.jobDuration = r.Histogram("halostat_node_job_duration_seconds",
		"Time this node spent on one job, by function.", nil, "fun")
	// Unlabelled on purpose, and the reason this family exists beside
	// halostat_node_jobs_total: that one is labelled by function, so on a
	// node that has just started its first series is born at 1 and
	// increase() cannot see it. An unlabelled counter is exported at 0
	// from the start. HalostatNodeEvidenceStopped reads this one
	// (DIVERGENCE 5.239).
	m.jobsAccepted = r.Counter("halostat_node_jobs_accepted_total",
		"Jobs this node accepted to run: past the replay guard and the signature check, "+
			"counted where the evidence record for the acceptance is written.")
	m.jobsRefused = r.Counter("halostat_node_jobs_refused_total",
		"Jobs this node would not run, by why. SPEC 6.3's structured refusals.", "reason")
	m.returnsDrop = r.Counter("halostat_node_returns_dropped_total",
		"Returns discarded because the queue to the hub was full.")

	m.stateCompile = r.Histogram("halostat_state_compile_duration_seconds",
		"Time to compile this node's high state into a low state.", nil)
	// The apply alone, not the whole job: the compile above is the
	// other half, and splitting them is the reason for recording this
	// here at all. The hub's family of the same name is end to end,
	// because a return carries one duration and nothing finer.
	m.stateRun = r.Histogram("halostat_state_run_duration_seconds",
		"Time to apply one compiled low state, not counting compiling it.", nil)

	m.extCalls = r.Counter("halostat_ext_invocations_total",
		"Extension calls, by extension and outcome.", "name", "result")
	m.extDuration = r.Histogram("halostat_ext_duration_seconds",
		"Time one extension call took.", nil, "name")
	m.extTimeouts = r.Counter("halostat_ext_timeouts_total",
		"Extension calls that ran out of time.", "name")

	m.beaconEvents = r.Counter("halostat_beacon_events_total",
		"Beacon events this node produced, by beacon.", "beacon")
	m.beaconDropped = r.Counter("halostat_beacon_dropped_total",
		"Beacon events the bounded queue discarded to make room, by beacon.", "beacon")
	m.beaconRateLimited = r.Counter("halostat_beacon_rate_limited_total",
		"Beacon events the rate limit refused, by beacon.", "beacon")
	m.beaconFailures = r.Counter("halostat_beacon_failures_total",
		"Beacon polls that failed, by beacon.", "beacon")

	m.hubRequests = r.Counter("halostat_node_hub_requests_total",
		"Requests this node made to its hub, by route and status. A zero status is a request that got none.",
		"route", "code")
	m.hubDuration = r.Histogram("halostat_node_hub_request_duration_seconds",
		"Time one request to the hub took, by route.", nil, "route")
	m.reconnects = r.Counter("halostat_node_hub_reconnects_total",
		"Times the subscribe stream was opened. The first connection counts.")
	m.connected = r.Gauge("halostat_node_connected",
		"1 while the subscribe stream to the hub is open.")

	m.scheduleRuns = r.Counter("halostat_node_schedule_runs_total",
		"Scheduled jobs this node started, by schedule entry.", "name")

	// SPEC 25.7's record, counted both ways round. The failures are the
	// alarm; the records are what makes a node that has stopped writing
	// them visible at all, since a chain that is not being written
	// produces no signal of its own.
	m.evidenceRecords = r.Counter("halostat_node_evidence_records_total",
		"Records appended to this node's evidence chain, by kind.", "kind")
	m.evidenceFailures = r.Counter("halostat_node_evidence_failures_total",
		"Evidence records that could not be written, which are jobs with no entry.")
	// The records a node with no open log did not try to write. Kept
	// apart from the failures above, which are writes that were tried:
	// a log that failed to open is reported once, and before this every
	// record after it went nowhere and was counted nowhere, so the gauge
	// halostat_node_evidence_log_open said the log was shut and nothing
	// said how much had been lost (DIVERGENCE 5.595). Unlabelled, so it
	// is exported at 0 from the start.
	m.evidenceUnrecorded = r.Counter("halostat_node_evidence_unrecorded_total",
		"Evidence records not written because this node's evidence log is not open: "+
			"each is a job or event with no entry in the record.")
	// Every report the hub would not anchor, or answered with a receipt
	// this node would not file, by why. The log says each kind once and
	// then drops to debug until the reports recover, so a conflict -- the
	// chain rewritten -- was an error line at its first report and
	// invisible after that (DIVERGENCE 5.596). The problems are declared
	// at 0 with the record kinds, on a node that keeps a record.
	m.anchorProblems = r.Counter("halostat_node_evidence_anchor_problems_total",
		"Reports of this node's evidence head that were not anchored, by problem.", "problem")

	// Issue 764's signed state content. The refusals count what
	// `require_state_signature: true` refused, or in `warn` would have.
	// The issued time is the one to alert on, for its age -- a node frozen
	// on an old revision -- and for its absence.
	m.treeRefusals = r.Counter("halostat_node_tree_refusals_total",
		"Signed state content this node refused, or under require_state_signature: warn would have, by reason.",
		"reason")
	m.treeIssued = r.Gauge("halostat_node_tree_revision_issued_timestamp_seconds",
		"When the signed manifest this node last accepted for an environment was issued.", "env")

	// Lines of a key list that were not a usable key and were skipped
	// rather than stopping the node (DIVERGENCE 5.792, 5.793). A gauge,
	// not a counter: it describes the configuration this process read,
	// and each setting is set again whenever it is read -- the extension
	// list at every sync -- so a counter would rise with the syncs and
	// say nothing more. Every setting is exported at 0 from the start, so
	// `> 0` is the whole alert.
	m.trustSkipped = r.Gauge("halostat_node_trust_keys_skipped",
		"Lines of a trusted-key setting that are not a usable key and were skipped, by setting.", "setting")
	for _, setting := range trustKeySettings {
		m.trustSkipped.With(setting).Set(0)
	}

	return m
}

// trustKeySettings are the node's lists of trusted public keys, each of
// which skips a line it cannot use instead of stopping the node.
var trustKeySettings = []string{"extension_trust_keys", "job_signer_keys", "state_signer_keys"}

// trustKeysSkipped records how many lines of one of those settings were
// skipped, the last time it was read.
func (m *nodeMetrics) trustKeysSkipped(setting string, n int) {
	if m.on() {
		m.trustSkipped.With(setting).Set(float64(n))
	}
}

// countTreeRefusal records one refusal of signed state content.
func (m *nodeMetrics) countTreeRefusal(reason treesign.Reason) {
	if m.on() {
		m.treeRefusals.With(string(reason)).Inc()
	}
}

// declareTreeRefusals exports every reason at 0, on a node that checks
// signed state content, so that increase() sees the first refusal.
func (m *nodeMetrics) declareTreeRefusals() {
	if !m.on() {
		return
	}
	for _, reason := range treesign.Reasons {
		m.treeRefusals.With(string(reason)).Add(0)
	}
}

// treeRevision records the revision accepted for an environment.
func (m *nodeMetrics) treeRevision(env string, issued time.Time) {
	if m.on() {
		m.treeIssued.With(env).Set(float64(issued.UnixNano()) / 1e9)
	}
}

// on reports whether anything is being recorded.
func (m *nodeMetrics) on() bool { return m != nil && m.registry != nil }

// countAccepted records a job that passed admission and is about to be
// recorded as accepted. A job refused later, because the queue is full,
// was still accepted first: the chain holds both records.
func (m *nodeMetrics) countAccepted() {
	if m.on() {
		m.jobsAccepted.Inc()
	}
}

// countJob records one finished job.
func (m *nodeMetrics) countJob(ret *job.Return, took time.Duration, fun string) {
	if !m.on() {
		return
	}
	result := "failed"
	if ret.Success {
		result = "succeeded"
	}
	m.jobs.With(fun, result).Inc()
	if took >= 0 {
		m.jobDuration.With(fun).Observe(took.Seconds())
	}
}

// countRefusal records a job the node would not run.
//
// The reason comes from the structured refusal rather than from the
// message, so `replayed` stays `replayed` when somebody rewords it.
func (m *nodeMetrics) countRefusal(err error) {
	if !m.on() {
		return
	}
	reason := "other"
	var refusal *job.Refusal
	if errors.As(err, &refusal) {
		reason = refusal.Reason
	}
	m.jobsRefused.With(reason).Inc()
}

// countDroppedReturn records a return the queue to the hub could not
// hold. It is a drop path, so SPEC 26.2 requires a counter behind it.
func (m *nodeMetrics) countDroppedReturn() {
	if m.on() {
		m.returnsDrop.Inc()
	}
}

func (m *nodeMetrics) countEvidenceRecord(kind string) {
	if m.on() {
		m.evidenceRecords.With(kind).Inc()
	}
}

// countLostSpans exposes the tracer's two drop paths as
// halostat_trace_spans_dropped_total, read from the tracer at scrape time
// (metrics.CounterFunc says why it is not a Counter fed by a hook).
//
// Declared whether or not tracing is on: t is nil when it is off, and a
// nil tracer reads 0 for both reasons. The family is the same on every
// node, so a rule over it does not have to know which nodes trace, and
// each series is at 0 before its first loss for increase() to see it.
func (m *nodeMetrics) countLostSpans(t *tracing.Tracer) {
	if !m.on() {
		return
	}
	m.registry.CounterFunc(tracing.LostMetric, tracing.LostMetricHelp, "reason", tracing.LostReasons,
		func(reason string) float64 { return float64(t.Lost(reason)) })
}

// declareEvidenceKinds exports the record counter at 0 for each kind.
// Called only for a node that keeps a record: on one that does not, the
// absence of the series is how an alert tells a choice from a failure.
func (m *nodeMetrics) declareEvidenceKinds(kinds []string) {
	if !m.on() {
		return
	}
	for _, kind := range kinds {
		m.evidenceRecords.With(kind)
	}
}

func (m *nodeMetrics) countEvidenceFailure() {
	if m.on() {
		m.evidenceFailures.Inc()
	}
}

func (m *nodeMetrics) countEvidenceUnrecorded() {
	if m.on() {
		m.evidenceUnrecorded.Inc()
	}
}

// declareAnchorProblems exports the anchor problem counter at 0 for each
// problem, beside declareEvidenceKinds and for the same reason: the first
// conflict is then an increase, not a series born at 1.
func (m *nodeMetrics) declareAnchorProblems(problems []string) {
	if !m.on() {
		return
	}
	for _, p := range problems {
		m.anchorProblems.With(p)
	}
}

func (m *nodeMetrics) countAnchorProblem(problem string) {
	if m.on() {
		m.anchorProblems.With(problem).Inc()
	}
}

// countConnect records an attempt to open the subscribe stream.
//
// The gauge goes up here rather than when the hub answers, because a
// node that is dialling is a node that believes it is connected; the
// disconnect that follows a refused dial puts it back.
func (m *nodeMetrics) countConnect() {
	if m.on() {
		m.reconnects.Inc()
		m.connected.Set(1)
	}
}

// countDisconnect records the stream ending, for whatever reason.
func (m *nodeMetrics) countDisconnect() {
	if m.on() {
		m.connected.Set(0)
	}
}

// countScheduleRun records a scheduled job starting.
func (m *nodeMetrics) countScheduleRun(name string) {
	if m.on() {
		m.scheduleRuns.With(name).Inc()
	}
}

// observeStateCompile records how long turning a tree into a low state
// took. SPEC 26.2's `halostat_state_compile_duration_seconds`.
func (m *nodeMetrics) observeStateCompile(took time.Duration) {
	if m.on() && took >= 0 {
		m.stateCompile.Observe(took.Seconds())
	}
}

// observeStateRun records how long applying one took.
func (m *nodeMetrics) observeStateRun(took time.Duration) {
	if m.on() && took >= 0 {
		m.stateRun.Observe(took.Seconds())
	}
}

// observeExtension is the hook the extension runtime calls.
func (m *nodeMetrics) observeExtension(name, result string, took time.Duration) {
	if !m.on() {
		return
	}
	m.extCalls.With(name, result).Inc()
	if took >= 0 {
		m.extDuration.With(name).Observe(took.Seconds())
	}
	if result == "timed_out" {
		m.extTimeouts.With(name).Inc()
	}
}

// observeBeacon is the hook the beacon engine calls.
func (m *nodeMetrics) observeBeacon(event, beaconName string, n int) {
	if !m.on() {
		return
	}
	switch event {
	case "fired":
		m.beaconEvents.With(beaconName).Add(float64(n))
	case "dropped":
		m.beaconDropped.With(beaconName).Add(float64(n))
	case "rate_limited":
		m.beaconRateLimited.With(beaconName).Add(float64(n))
	case "failed":
		m.beaconFailures.With(beaconName).Add(float64(n))
	}
}

// observeHubRequest is the hook transport.Client calls.
func (m *nodeMetrics) observeHubRequest(route string, status int, took time.Duration) {
	if !m.on() {
		return
	}
	m.hubRequests.With(route, strconv.Itoa(status)).Inc()
	if took >= 0 {
		m.hubDuration.With(route).Observe(took.Seconds())
	}
}

// gauge registers a value read at scrape time rather than stored.
func (m *nodeMetrics) gauge(name, help string, read func() float64) {
	if !m.on() {
		return
	}
	m.registry.GaugeFunc(name, help, read)
}

// requiresClientCert reports whether a scraper has to present one, for
// the line the agent logs when it starts: "serving metrics" and
// "serving metrics to anybody who can reach the port" are different
// facts, and only one of them is in the configuration file.
func (m *nodeMetrics) requiresClientCert() bool { return m.clientCAFile != "" }

// metricsTLS builds the listener's TLS configuration.
//
// There is no plaintext mode. A node's exposition says which functions
// ran, which extensions, and when a deployment went out, and that is
// the argument that put the hub's endpoint behind a certificate and the
// API's behind a token; a node's is not less telling because it is one
// machine.
//
// The node's own `node.crt` is deliberately not used. It is issued for
// client authentication and carries no DNS or IP name, so a scraper has
// nothing to verify it against and Go refuses it as a serving
// certificate. This is a certificate the operator supplies, the way
// `halostat-api` takes `tls_cert`.
func (m *nodeMetrics) serverTLS() (*tls.Config, error) {
	if m.certFile == "" || m.keyFile == "" {
		return nil, fmt.Errorf("metrics_listen is set to %q and metrics_tls_cert "+
			"and metrics_tls_key are not; there is no plaintext metrics endpoint",
			m.listen)
	}
	// Loaded once here, so that a certificate that cannot be used is
	// reported when the agent starts, as before; served through the
	// reloader, so that one replaced on disk afterwards is served from the
	// next connection on. DIVERGENCE 5.248.
	certs, err := certreload.New(m.certFile, m.keyFile, m.info, m.warn)
	if err != nil {
		return nil, fmt.Errorf("the metrics certificate: %w", err)
	}
	// Beside it, an ML-DSA-87 pair for a scraper that asks for that chain or
	// can verify no other, which is one under GODEBUG=tlsauth=pq: without it
	// such a scraper is refused at the handshake. Both settings or neither,
	// because one alone would serve P-384 only and say nothing.
	var pq *certreload.Reloader
	if m.pqCertFile != "" || m.pqKeyFile != "" {
		if m.pqCertFile == "" || m.pqKeyFile == "" {
			return nil, fmt.Errorf("metrics_tls_cert_mldsa87 and metrics_tls_key_mldsa87 " +
				"go together; set both, or neither")
		}
		if pq, err = certreload.NewPQ(m.pqCertFile, m.pqKeyFile, m.info, m.warn); err != nil {
			return nil, fmt.Errorf("the ML-DSA-87 metrics certificate: %w", err)
		}
	}
	// The key exchange groups are the transport's, as on the API
	// listener (SPEC 25.3, 27.4). This listener built its own
	// configuration and never applied them, so it negotiated
	// X25519MLKEM768 in a FIPS build, where SPEC 27.4 said P-256 or P-384,
	// and would not have followed any change to the list (DIVERGENCE
	// 5.783). A scraper with no post-quantum group gets P-384, which
	// every client measured for issue 937 offers.
	out := transport.ApprovedCurves(&tls.Config{
		GetCertificate: transport.GetLeaf(certs, pq),
		// 1.3 only, as everywhere else here: what talks to this is a
		// scraper, so there is nothing to be compatible with.
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
	})

	// No ALPN gate, unlike the hub's port. The whole point of this
	// endpoint is that an ordinary Prometheus can reach it, and the hub
	// is unscrapeable precisely because it has one.
	if m.clientCAFile == "" {
		return out, nil
	}
	// Read again when it changes, like the certificate above: the file
	// is typically this node's ca.crt, which a CA rotation rewrites
	// (SPEC 7.5), and it was read once, so a scraper issued from the new
	// CA was refused until the agent restarted (DIVERGENCE 5.787). Each
	// handshake gets the configuration with the pool as it is now.
	pool, err := certreload.NewPool(m.clientCAFile, m.info, m.warn)
	if err != nil {
		return nil, fmt.Errorf("the metrics client CA: %w", err)
	}
	m.clientCAs = pool
	out.ClientCAs = pool.Load()
	out.ClientAuth = tls.RequireAndVerifyClientCert
	out.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		cfg := out.Clone()
		cfg.GetConfigForClient = nil
		cfg.ClientCAs = pool.Load()
		return cfg, nil
	}
	return out, nil
}

// handler answers `/v1/metrics` and nothing else.
//
// Nothing else on purpose: this is a scrape target, not a second
// control surface on a managed machine. An unrouted path gets a 404
// rather than a description of what else might be here.
func (m *nodeMetrics) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/metrics", func(w http.ResponseWriter, r *http.Request) {
		var body strings.Builder
		if err := m.registry.Write(&body); err != nil {
			http.Error(w, "the exposition could not be written", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", metrics.ContentType)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body.String())
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "this node serves /v1/metrics and nothing else", http.StatusNotFound)
	})
	if m.clientCAs == nil {
		return mux
	}
	// The scraper's certificate is checked against metrics_client_ca as
	// it is now, on every request, and not only at the handshake. The
	// pool was consulted when a connection was made and never again, so
	// after `keys rotate-ca finish` took the old CA out of the node's
	// ca.crt, a scraper from it was served for as long as it kept its
	// connection alive. Prometheus 2.55 keeps its connection alive between
	// scrapes and was served for as long as nothing made it reconnect. The hub closes such connections (5.863); here a
	// check per request is enough, because this listener answers one
	// read-only path and holds no stream open between requests.
	// DIVERGENCE 5.863.1.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := m.stillTrusted(r); err != nil {
			if m.warn != nil {
				m.warn("refused a metrics scrape on an open connection", "remote", r.RemoteAddr, "error", err)
			}
			// The answer ends the connection: in the lab, the next
			// request opened a new one, over HTTP/1.1 and HTTP/2 alike,
			// and the handshake refused it.
			w.Header().Set("Connection", "close")
			http.Error(w, "this certificate is not trusted by metrics_client_ca", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// stillTrusted verifies the certificate a request's connection presented
// against metrics_client_ca as it is now, as the handshake did against it
// as it was then: the chain the scraper sent, a client-authentication
// use, and the current time, so a certificate that has expired since the
// handshake is refused too.
func (m *nodeMetrics) stillTrusted(r *http.Request) error {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return errors.New("the connection presented no certificate")
	}
	chain := r.TLS.PeerCertificates
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         m.clientCAs.Load(),
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err
}

// serve runs the endpoint until the context ends.
//
// The listener is opened here rather than at construction so that the
// address being in use is reported when the agent starts, next to
// everything else it says about itself, and reported rather than fatal:
// a node that will not run because a port is taken is a node no
// highstate can reach to free the port.
func (m *nodeMetrics) serve(ctx context.Context, onError func(error), started func(string)) {
	if !m.on() || m.listen == "" {
		return
	}
	serverTLS, err := m.serverTLS()
	if err != nil {
		if onError != nil {
			onError(err)
		}
		return
	}
	raw, err := net.Listen("tcp", m.listen)
	if err != nil {
		if onError != nil {
			onError(fmt.Errorf("the metrics endpoint could not listen on %s: %w", m.listen, err))
		}
		return
	}
	// The cap goes under TLS, not over it: http.Server reads a request's
	// certificate from the *tls.Conn it is handed, and stillTrusted then
	// refused every scrape as presenting none.
	ln := tls.NewListener(newLimitedListener(raw, metricsMaxConns), serverTLS)
	if started != nil {
		started(ln.Addr().String())
	}
	// Bounded in time and in number. The listener had a header timeout and
	// nothing else, so a peer that connected and then said nothing more,
	// or read nothing, held a descriptor in the root agent for as long as
	// it liked, and enough of them took the descriptors the hub stream,
	// file fetches and jobs need (finding 95 of the 2026-12-10 audit,
	// DIVERGENCE 5.936). A scrape is one small answer every few seconds.
	srv := &http.Server{
		Handler:           m.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && onError != nil {
		onError(fmt.Errorf("the metrics endpoint stopped: %w", err))
	}
}

// metricsMaxConns is how many connections the metrics listener holds at
// once. A scraper uses one; a few more cover a second scraper and a person
// with curl.
var metricsMaxConns = 16

// limitedListener accepts at most cap connections at a time, and waits
// for one to close before it accepts another: netutil.LimitListener,
// which is in a module this build does not take.
type limitedListener struct {
	net.Listener
	slots chan struct{}
}

func newLimitedListener(ln net.Listener, limit int) net.Listener {
	return &limitedListener{Listener: ln, slots: make(chan struct{}, limit)}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	l.slots <- struct{}{}
	conn, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitedConn{Conn: conn, release: func() { <-l.slots }}, nil
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
