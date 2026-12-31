package hub

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/nodeevidence"
	"github.com/halostat/halostat/internal/tracing"
	"github.com/halostat/halostat/internal/transport"

	"github.com/halostat/halostat/internal/metrics"
)

// hubMetrics is every family the hub exposes, declared in one place.
//
// SPEC 26.2 lists them by family, and the rule it states is the reason
// they are gathered here rather than declared where they are used:
// every bounded queue and every drop path has a counter, and a rule
// like that is checkable only if the whole set is visible at once.
type hubMetrics struct {
	nodeConnects    *metrics.Counter
	nodeDisconnects *metrics.Counter
	// nodeConnectRefused counts subscribes refused because the hub held
	// max_node_connections streams.
	nodeConnectRefused *metrics.Counter

	jobsDispatched  *metrics.Counter
	jobDuration     *metrics.Histogram
	jobReturns      *metrics.Counter
	jobsExpired     *metrics.Counter
	jobsOutstanding *metrics.Gauge

	stateStates  *metrics.Counter
	stateChanges *metrics.Counter

	pillarCompile *metrics.Histogram
	pillarFailure *metrics.Counter
	pillarExtFail *metrics.Counter

	fileRequests *metrics.Counter
	fileBytes    *metrics.Counter

	eventsPublished *metrics.Counter
	eventsDropped   *metrics.Counter
	// eventReturnerFailures counts a returner refusing an event. It is not an
	// event dropped: the shipper keeps its place and sends it again.
	eventReturnerFailures *metrics.Counter
	// returnsForeignSchema counts returns from a node newer than this
	// hub. Non-zero during an upgrade and zero afterwards; non-zero
	// afterwards is a node somebody forgot.
	returnsForeignSchema *metrics.Counter

	reactorDropped  *metrics.Counter
	reactorDuration *metrics.Histogram
	reactorFailures *metrics.Counter

	beaconEvents  *metrics.Counter
	beaconDropped *metrics.Counter

	authzDecisions *metrics.Counter

	requests        *metrics.Counter
	requestDuration *metrics.Histogram

	enrollments *metrics.Counter
	// evidenceAnchors counts SPEC 25.7 head reports by what the hub did
	// with them. A conflict is the one an operator alerts on.
	evidenceAnchors *metrics.Counter

	subscriberLag *metrics.Histogram

	gitfsFetch      *metrics.Histogram
	gitfsSignatures *metrics.Counter
	gitfsRefusals   *metrics.Counter

	orchRuns     *metrics.Counter
	stateCompile *metrics.Histogram
	stateRun     *metrics.Histogram
}

// setupMetrics declares the families. The caller holds metricsMu.
func (s *Server) setupMetrics() {
	r := s.Metrics
	if r == nil {
		// An empty set rather than nil, so this runs once rather than
		// on every observation a hub without a registry makes.
		s.metrics = &hubMetrics{}
		return
	}
	r.BuildInfo("hub")
	r.Process("hub")
	m := &hubMetrics{
		nodeConnects: r.Counter("halostat_hub_node_connect_total",
			"Node subscribe streams opened."),
		nodeDisconnects: r.Counter("halostat_hub_node_disconnect_total",
			"Node subscribe streams closed, by why they closed.", "reason"),
		nodeConnectRefused: r.Counter("halostat_hub_node_connect_refused_total",
			"Node subscribe streams refused because the hub held max_node_connections."),

		jobsDispatched: r.Counter("halostat_jobs_dispatched_total",
			"Jobs dispatched, by function.", "fun"),
		jobDuration: r.Histogram("halostat_job_duration_seconds",
			"Time from dispatch to a node's return.", nil, "fun"),
		jobReturns: r.Counter("halostat_job_returns_total",
			"Returns filed, by whether the node reported success.", "result"),
		// Counted where Settle closes a job whose window passed with a
		// node still unheard from -- never delivered, or delivered and
		// silent -- once per job. Not a kill, which is an operator's
		// decision rather than a window closing, and not a batch
		// stopped at its safe limit.
		jobsExpired: r.Counter("halostat_jobs_expired_total",
			"Jobs that reached their time to live with a node that had not answered."),
		// A gauge moved on dispatch, on return and when a job ends,
		// rather than a scan of the job cache at scrape time: a metrics
		// endpoint that reads every job record is a second load on a
		// hub that is already the one under investigation. What keeps
		// the three moves honest is owedReturns.
		jobsOutstanding: r.Gauge("halostat_jobs_missing_returns",
			"Nodes a dispatched job has not yet heard from."),

		stateStates: r.Counter("halostat_state_states_total",
			"Individual states reported by a node, by result.", "result"),
		stateChanges: r.Counter("halostat_state_changes_total",
			"States that reported a change."),

		pillarCompile: r.Histogram("halostat_pillar_compile_duration_seconds",
			"Time to compile one node's pillar on the hub.", nil),
		pillarFailure: r.Counter("halostat_pillar_failures_total",
			"Pillar compilations that failed."),
		pillarExtFail: r.Counter("halostat_pillar_ext_failures_total",
			"External pillar sources that failed, by source. Counted whether the "+
				"failure stopped the compilation or was ignored: an ignored one is "+
				"still a node whose pillar is missing what that source holds.", "source"),

		fileRequests: r.Counter("halostat_fileserver_requests_total",
			"File server requests, by backend and status code.", "backend", "code"),
		fileBytes: r.Counter("halostat_fileserver_bytes_total",
			"Bytes served from the file server."),

		eventsPublished: r.Counter("halostat_events_published_total",
			"Events appended to the bus, by the first two segments of the tag.", "tag_prefix"),
		eventsDropped: r.Counter("halostat_events_dropped_total",
			"Events that did not reach the bus.", "reason"),
		eventReturnerFailures: r.Counter("halostat_event_returner_failures_total",
			"Times the event returner could not ship an event. The event is not lost: "+
				"it is sent again, and a returner that stays down shows here for as long as it does."),

		returnsForeignSchema: r.Counter("halostat_returns_foreign_schema_total",
			"Returns whose schema this build does not know, which means a node is "+
				"newer than this hub."),

		reactorDropped: r.Counter("halostat_reactor_dropped_total",
			"Events dropped from a reactor worker's queue because it was full."),
		reactorDuration: r.Histogram("halostat_reactor_duration_seconds",
			"Time to run one reaction.", nil, "tag_prefix"),
		reactorFailures: r.Counter("halostat_reactor_failures_total",
			"Reactions that failed, by why.", "reason"),

		beaconEvents: r.Counter("halostat_beacon_events_total",
			"Beacon events received from nodes, by beacon.", "beacon"),
		// The other half of the pair SPEC 26.2 names. A node's beacon
		// queue is bounded and reports its overflow as an event, so
		// the hub can count what was lost without the node holding a
		// metric it has nowhere to expose.
		beaconDropped: r.Counter("halostat_beacon_dropped_total",
			"Beacon events a node's bounded queue discarded, by beacon.", "beacon"),

		authzDecisions: r.Counter("halostat_authz_decisions_total",
			"Authorization decisions, by outcome.", "result"),

		// The hub's own service metrics. The API has had these since
		// it was written and the hub had none, so "the API is slow"
		// could not be told from "the hub the API is waiting on is
		// slow" -- which is the first question asked and the one the
		// exposition could not answer.
		requests: r.Counter("halostat_hub_requests_total",
			"Requests the hub answered, by route and status code.", "route", "code"),
		requestDuration: r.Histogram("halostat_hub_request_duration_seconds",
			"Time to answer one request, by route.", nil, "route"),

		enrollments: r.Counter("halostat_hub_enrollments_total",
			"Enrollment requests, by what the hub did with one, or rate_limited for one turned away by enroll_source_rate before it was read.", "result"),
		evidenceAnchors: r.Counter("halostat_hub_evidence_anchors_total",
			"Evidence heads reported by nodes, by whether the hub accepted one, found it "+
				"contradicted an earlier one, refused it as over the node's rate, or failed "+
				"to record it.", "result"),

		subscriberLag: r.Histogram("halostat_event_subscriber_lag_seconds",
			"How old an event was when a subscriber was handed it.",
			[]float64{0.01, 0.05, 0.25, 1, 5, 30, 120, 600}),

		gitfsFetch: r.Histogram("halostat_gitfs_fetch_duration_seconds",
			"Time to fetch and materialise every git remote.", nil),
		gitfsSignatures: r.Counter("halostat_gitfs_signature_failures_total",
			"Refs not served because their signature did not verify."),
		gitfsRefusals: r.Counter("halostat_gitfs_refusals_total",
			"Refs not served, by why. Signature failures are counted here too.", "reason"),

		orchRuns: r.Counter("halostat_orch_runs_total",
			"Orchestrations run on the hub, by outcome.", "result"),
		stateCompile: r.Histogram("halostat_state_compile_duration_seconds",
			"Time to compile a state tree into a low state. On the hub this is orchestration.", nil),
		// End to end, because that is all a return carries: the node
		// reports one duration for the job, and compiling the tree
		// happened inside it. A node serving its own exposition splits
		// the two, and the same family there is the apply alone -- so
		// the hub's number is the larger by the compile time.
		stateRun: r.Histogram("halostat_state_run_duration_seconds",
			"Time a node spent on a state run end to end, from its return. Compiling the tree is inside it.", nil),
	}
	s.metrics = m
	// A labelled counter has no series until something increments it, so
	// the first conflict would appear already at 1, and Prometheus'
	// increase() over a series with no earlier sample is empty: the one
	// report the alert in docs/metrics.md exists for would not fire it.
	// Naming each result here exports it at 0 from the start.
	for _, result := range []string{nodeevidence.AnchorAccepted, nodeevidence.AnchorConflict,
		"rate_limited", "failed"} {
		m.evidenceAnchors.With(result)
	}
	// The same for every other series an alert in docs/metrics.md reads
	// with increase(); TestEveryAlertedHubSeriesStartsAtZero holds the
	// list to the rules. The events alert sums every reason, so each
	// reason is named; the orchestration alert reads one result.
	for _, reason := range []string{"no_bus", "append_failed", "subscriber_lag", "node_rate"} {
		m.eventsDropped.With(reason)
	}
	m.orchRuns.With("compile_failed")
	m.orchRuns.With("plan_refused")

	// SPEC 26.2's counter for the tracer's two drop paths. Read from the
	// tracer at scrape time rather than counted here: the tracer already
	// keeps both totals, and its shutdown line reads them too, so a copy
	// would be a second count that had to agree (metrics.CounterFunc).
	// s.Tracer is nil with tracing off and reads 0, so both series exist
	// on every hub and HalostatTraceSpansDropped sees the first loss.
	r.CounterFunc(tracing.LostMetric, tracing.LostMetricHelp, "reason", tracing.LostReasons,
		func(reason string) float64 { return float64(s.Tracer.Lost(reason)) })

	r.GaugeFunc("halostat_hub_nodes_connected",
		"Nodes with a live subscribe stream.", func() float64 {
			return float64(s.fleet().ConnectedCount())
		})
	r.GaugeFunc("halostat_hub_keys_accepted",
		"Nodes holding an issued certificate.", func() float64 {
			return float64(s.countKeys(keystore.Accepted))
		})
	r.GaugeFunc("halostat_hub_keys_pending",
		"Enrollment requests waiting for a decision.", func() float64 {
			return float64(s.countKeys(keystore.Pending))
		})
	// Certificates expire, and an estate discovers that all at once
	// when a batch issued on the same afternoon a year ago stops
	// authenticating. `keys_accepted` does not fall until the record
	// is removed, so it says nothing about this.
	r.GaugeFunc("halostat_hub_keys_expired",
		"Accepted nodes whose certificate has already expired.", func() float64 {
			return float64(s.countExpiring(0))
		})
	r.GaugeFunc("halostat_hub_keys_expiring",
		"Accepted nodes whose certificate expires within thirty days.", func() float64 {
			return float64(s.countExpiring(30 * 24 * time.Hour))
		})
	r.GaugeFunc("halostat_hub_soonest_certificate_expiry_seconds",
		"Seconds until the first node certificate expires. Zero when none is known.",
		func() float64 { return s.soonestNodeExpiry() })
	r.GaugeFunc("halostat_hub_ca_expiry_seconds",
		"Seconds until the enrollment CA expires. Every node's identity is signed by it.",
		func() float64 { return s.caExpiry() })
}

// countKeys counts the key store records in one state.
func (s *Server) countKeys(want keystore.State) int {
	n := 0
	for _, rec := range s.keyRecords() {
		if rec.State == want {
			n++
		}
	}
	return n
}

// countExpiring counts accepted records whose certificate runs out
// within the window. A zero window counts the ones already expired.
func (s *Server) countExpiring(within time.Duration) int {
	return countExpiring(s.keyRecords(), s.now(), within)
}

// soonestNodeExpiry is how long the estate has before the first node
// certificate runs out.
func (s *Server) soonestNodeExpiry() float64 {
	return soonestExpiry(s.keyRecords(), s.now())
}

// countExpiring is the arithmetic, apart from the store, so that the
// boundary between "expired" and "expiring" is testable without one.
//
// Already expired is not "expiring": it is counted by the other gauge,
// and adding it here would make a fixed problem look like a growing
// one.
func countExpiring(records []*keystore.Record, now time.Time, within time.Duration) int {
	n := 0
	for _, rec := range records {
		if rec.State != keystore.Accepted || rec.NotAfter.IsZero() {
			continue
		}
		expired := !rec.NotAfter.After(now)
		if within == 0 {
			if expired {
				n++
			}
			continue
		}
		if !expired && !rec.NotAfter.After(now.Add(within)) {
			n++
		}
	}
	return n
}

// soonestExpiry is when the first accepted certificate runs out, in
// seconds from now. Zero when there is none; negative when one has
// already gone, which is the honest answer rather than a floor at zero.
func soonestExpiry(records []*keystore.Record, now time.Time) float64 {
	soonest := time.Time{}
	for _, rec := range records {
		if rec.State != keystore.Accepted || rec.NotAfter.IsZero() {
			continue
		}
		if soonest.IsZero() || rec.NotAfter.Before(soonest) {
			soonest = rec.NotAfter
		}
	}
	if soonest.IsZero() {
		return 0
	}
	return soonest.Sub(now).Seconds()
}

// caExpiry is how long the enrollment CA has left. A CA that expires
// takes every node with it, and it is the one certificate nobody
// renews on a timer.
//
// The CA is the one the hub issues from. Through a rotation the other is
// either new, or on its way out, and the gauge is for the one the estate
// depends on next.
func (s *Server) caExpiry() float64 {
	if s.Authority == nil {
		return 0
	}
	set, err := s.Authority.CAs()
	if err != nil {
		return 0
	}
	return set.Issuer.Cert.NotAfter.Sub(s.now()).Seconds()
}

// keyRecords is the key store's contents, or nothing when it cannot be
// read. A gauge that cannot answer reports zero rather than stopping
// the scrape.
func (s *Server) keyRecords() []*keystore.Record {
	if s.Authority == nil || s.Authority.Store == nil {
		return nil
	}
	records, err := s.Authority.Store.List()
	if err != nil {
		return nil
	}
	return records
}

// m answers with the metrics, declaring them on first use.
//
// On first use rather than at construction because a Server is a struct
// an operator fills in field by field: tying the declaration to Handler
// or to Serve would mean a registry set afterwards was silently ignored
// for the life of the process, which is the kind of ordering trap that
// is discovered when the graph is empty during an incident.
//
// A hub with no registry gets an empty set, and every method on a nil
// metric does nothing, so no caller needs a check.
func (s *Server) m() *hubMetrics {
	s.metricsMu.Lock()
	defer s.metricsMu.Unlock()
	if s.metrics == nil {
		s.setupMetrics()
	}
	return s.metrics
}

// tagPrefix is the first two segments of an event tag.
//
// The whole tag would be a series per job, which is exactly the
// unbounded label the registry's own bound exists to survive; the first
// segment alone is always `halostat`. Two segments name the kind of thing
// that happened, which is the question a metric answers.
func tagPrefix(tag string) string {
	segments := 0
	for i := 0; i < len(tag); i++ {
		if tag[i] != '/' {
			continue
		}
		segments++
		if segments == 2 {
			return tag[:i]
		}
	}
	return tag
}

// observeSeconds records a duration, guarding against a negative one: a
// clock that moved backwards would otherwise be recorded as a job that
// took less than no time.
func observeSeconds(h *metrics.Histogram, d time.Duration) {
	if d < 0 {
		return
	}
	h.Observe(d.Seconds())
}

// countBeaconEvent records a beacon event by which beacon fired it.
//
// A node's beacon events arrive here as ordinary events, so the hub
// counts them without the node reporting a metric of its own. What it
// cannot see is an event the node's own queue dropped before sending;
// that is counted on the node, which has nowhere to expose it yet.
func (s *Server) countBeaconEvent(tag string, data map[string]any) {
	const prefix = "halostat/beacon/"
	if !strings.HasPrefix(tag, prefix) {
		return
	}
	// `halostat/beacon/<node_id>/<beacon>/...` — the beacon is the
	// segment after the node.
	rest := tag[len(prefix):]
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return
	}
	beacon := rest[slash+1:]
	suffix := ""
	if slash := strings.IndexByte(beacon, '/'); slash >= 0 {
		beacon, suffix = beacon[:slash], beacon[slash+1:]
	}
	if beacon == "" {
		return
	}
	beacon = metricBeacon(beacon)
	s.m().beaconEvents.With(beacon).Inc()
	if suffix == beaconOverflowSuffix {
		s.countBeaconDrops(beacon, data)
	}
}

// beaconOverflowSuffix is what a node tags the event it sends when its
// bounded beacon queue discarded something. SPEC 16.3 requires the loss
// be reported; this is the hub turning that report into a number.
const beaconOverflowSuffix = "overflow"

// countBeaconDrops reads the count out of an overflow event.
//
// The payload has been through JSON, so the number arrives as a float
// whatever the node sent. A payload that does not carry one is counted
// as a single drop rather than as none: the event exists only because
// something was lost.
func (s *Server) countBeaconDrops(beacon string, data map[string]any) {
	dropped := 1.0
	switch n := data["dropped"].(type) {
	case float64:
		dropped = n
	case int64:
		dropped = float64(n)
	case int:
		dropped = float64(n)
	case json.Number:
		if parsed, err := n.Float64(); err == nil {
			dropped = parsed
		}
	}
	if !(dropped > 0) {
		return
	}
	// The node reports what one push discarded, which is at most its
	// queue: a larger number is not a count, and a counter cannot be
	// brought back down from 1e308 (DIVERGENCE 5.965).
	dropped = min(dropped, maxBeaconDropsPerEvent)
	s.m().beaconDropped.With(beacon).Add(dropped)
}

// maxBeaconDropsPerEvent is the most one overflow event is believed to
// report, well above any beacon queue a node is configured with.
const maxBeaconDropsPerEvent = 10000

// metricBeacon is the beacon label for a name the node chose: a beacon
// name as one is written, or "other".
//
// The name is the segment of an event tag the node sends, so it is the
// node's text. Taken as given, a node could fill the label family with
// names, sending real beacons to the overflow label, or put any bytes in
// a label (finding 110 of the 2026-12-10 audit, DIVERGENCE 5.965). The
// shape is held as metricFun holds a function's.
func metricBeacon(name string) string {
	if len(name) > 64 {
		return "other"
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
		default:
			return "other"
		}
	}
	return name
}

// countDispatch records a job going out.
//
// The outstanding gauge counts nodes rather than jobs, because the
// question it answers is "how many machines have not answered", which
// is the one an operator asks during a partial outage.
//
// It must run before the first delivery, not after it. The gauge is now
// lowered only for a node the job is recorded as owing, so a node quick
// enough to answer between the send and this call would find nothing to
// answer against, and its count would be added afterwards and stay
// until the job expired. The old order got away with it only because an
// unguarded decrement went briefly negative and was put right.
func (s *Server) countDispatch(j *job.Job, nodes []string) {
	m := s.m()
	m.jobsDispatched.With(metricFun(j.Fun)).Inc()
	m.jobsOutstanding.Add(float64(s.owed.owe(j.JID, j.Expires, nodes)))
}

// countJobEnded takes a finished job's unanswered nodes off the gauge.
//
// Every way a job's life ends short of every return calls this: Settle
// when its window passes, `jobs kill`, and a batch stopped at its safe
// limit. Before it existed only a return lowered the gauge, so each of
// those left its count behind until the hub restarted, and the
// documented `HalostatJobsUnanswered` alert fired for ever after the first
// one -- an alert that is always firing is one nobody reads.
//
// It reports how many were still owed and whether this process had the
// job on its books at all, so Settle can count an expiry exactly once.
// Calling it twice for one job is harmless: the second finds nothing.
func (s *Server) countJobEnded(id job.ID) (int, bool) {
	owed, tracked := s.owed.close(id)
	if owed > 0 {
		s.m().jobsOutstanding.Add(-float64(owed))
	}
	return owed, tracked
}

// owedReturns is, for each job this process dispatched and has not
// closed, the nodes it is still waiting on.
//
// The gauge used to be a bare number: plus the matched count on
// dispatch, minus one for every fresh return. A bare number cannot be
// lowered correctly when a job ends, because "how many of this job's
// nodes are still unanswered" is not something it remembers, and it
// cannot refuse a decrement it never made the increment for. Three
// wrong numbers followed from that, all measured:
//
//   - a job that expired, was killed or stopped at its safe limit kept
//     its unanswered nodes on the gauge until the hub restarted;
//   - a node that answered after its job had been closed would have
//     been subtracted a second time, once any closing existed;
//   - a return for a job dispatched before a restart was subtracted
//     from a gauge that had never had it added, and the hub read -1.
//
// So each node is owed at most once and forgiven at most once, under
// one lock, and the gauge moves by exactly what this set changes by. It
// is in memory, like the gauge it backs: a hub that restarts owes
// nothing for jobs it did not dispatch, which is what the gauge has
// always said after a restart, and now its returns agree. A resumed
// batch puts its unanswered nodes back -- see Resume.
//
// The memory is one entry per job in flight. Entries leave when the
// last node answers or the job is closed, and Settle sweeps any whose
// window has passed even when the job is too old for its listing.
type owedReturns struct {
	mu   sync.Mutex
	jobs map[job.ID]*owedJob
}

type owedJob struct {
	expires time.Time
	nodes   map[string]bool
}

// owe records that a job is waiting on nodes, and reports how many of
// them were not already owed, which is what the gauge rises by.
func (o *owedReturns) owe(id job.ID, expires time.Time, nodes []string) int {
	if len(nodes) == 0 {
		return 0
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.jobs == nil {
		o.jobs = map[job.ID]*owedJob{}
	}
	entry := o.jobs[id]
	if entry == nil {
		entry = &owedJob{expires: expires, nodes: map[string]bool{}}
		o.jobs[id] = entry
	}
	added := 0
	for _, node := range nodes {
		if !entry.nodes[node] {
			entry.nodes[node] = true
			added++
		}
	}
	return added
}

// answered forgives one node, and reports whether it was owed: a
// second chunk, a retried return, a node the job never matched, or a
// job already closed are all no.
func (o *owedReturns) answered(id job.ID, node string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	entry := o.jobs[id]
	if entry == nil || !entry.nodes[node] {
		return false
	}
	delete(entry.nodes, node)
	if len(entry.nodes) == 0 {
		delete(o.jobs, id)
	}
	return true
}

// close forgets a job, reporting how many nodes it still owed and
// whether it was here at all.
func (o *owedReturns) close(id job.ID) (int, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	entry := o.jobs[id]
	if entry == nil {
		return 0, false
	}
	delete(o.jobs, id)
	return len(entry.nodes), true
}

// expired lists the jobs whose window has passed by now.
func (o *owedReturns) expired(now time.Time) []job.ID {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []job.ID
	for id, entry := range o.jobs {
		if !entry.expires.IsZero() && now.After(entry.expires) {
			out = append(out, id)
		}
	}
	return out
}

// countReturn records a return arriving, and the states inside it.
//
// A state run's individual results are in the return, so the hub counts
// them from what it already has rather than asking the node for a
// metric it would have to keep.
//
// `fun` is the function the job was submitted with, from the hub's own record,
// and not the one in the return: the return is a node's text, and a node that
// named a different function each time filled the label family and sent every
// real function to `__overflow__` (DIVERGENCE 5.532). A job the hub no longer
// has a record of is counted under "other".
func (s *Server) countReturn(ret *job.Return, fun string) {
	m := s.m()
	result := "failed"
	if ret.Success {
		result = "succeeded"
	}
	m.jobReturns.With(result).Inc()
	// Only for a node the job was still waiting on. A fresh return is
	// fresh per file, not per node, and the job may be one this process
	// never counted or has already closed; subtracting for any of those
	// is how the gauge went below zero. See owedReturns.
	if s.owed.answered(ret.JID, ret.NodeID) {
		m.jobsOutstanding.Add(-1)
	}
	if ret.DurationMS > 0 {
		took := time.Duration(ret.DurationMS) * time.Millisecond
		observeSeconds(m.jobDuration.With(metricFun(fun)), took)
		// SPEC 26.2's `halostat_state_run_duration_seconds`. The node
		// already reports how long it spent, so the hub separates state
		// runs out of the general job timing rather than asking for a
		// second number -- a highstate that is getting slower is not
		// visible in a distribution shared with `test.ping`.
		if strings.HasPrefix(fun, "state.") {
			observeSeconds(m.stateRun, took)
		}
	}
	s.countStates(ret)
}

// countStates reads the per-state results out of a state run's return.
//
// SPEC 26.2 asks for `halostat_state_states_total{result}` and
// `halostat_state_changes_total`, and the hub already holds the only
// thing that knows them: the return itself. Anything that is not a
// state run, or a return whose shape is not the one SPEC 11.8 defines,
// is left alone rather than guessed at.
func (s *Server) countStates(ret *job.Return) {
	if !strings.HasPrefix(ret.Fun, "state.") || len(ret.Return) == 0 {
		return
	}
	var states map[string]struct {
		Result  *bool          `json:"result"`
		Changes map[string]any `json:"changes"`
	}
	if err := json.Unmarshal(ret.Return, &states); err != nil {
		return
	}
	m := s.m()
	for _, st := range states {
		switch {
		case st.Result == nil:
			// SPEC 11.8's third value: a test run reports what would
			// change, and counting that as a failure would make every
			// `--test` look like an outage.
			m.stateStates.With("unchanged_test").Inc()
		case *st.Result:
			m.stateStates.With("succeeded").Inc()
		default:
			m.stateStates.With("failed").Inc()
		}
		if len(st.Changes) > 0 {
			m.stateChanges.Inc()
		}
	}
}

// measured counts and times every request the hub answers.
//
// A wrapper around the whole mux rather than per handler, so that a
// route added later is counted without anybody remembering to: an
// endpoint that is missing from the exposition looks like an endpoint
// nobody calls.
func (s *Server) measured(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := s.now()
		rec := &countingWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		m := s.m()
		route := hubRoute(r.URL.Path)
		// The mux names the pattern it matched on the request. The catch-all
		// that answers a path the hub does not serve is "/", and it is
		// reachable with no client certificate, so the path the caller typed
		// is not a route: one series per distinct path used up the family's
		// bound and sent every route first seen later to `__overflow__`.
		// DIVERGENCE 5.508.
		if r.Pattern == "/" {
			route = unmatchedRoute
		}
		m.requests.With(route, strconv.Itoa(rec.status)).Inc()
		if elapsed := s.now().Sub(started); elapsed >= 0 {
			m.requestDuration.With(route).Observe(elapsed.Seconds())
		}
	})
}

// unmatchedRoute is the route label of every request for a path the hub does
// not serve.
const unmatchedRoute = "(unmatched)"

// hubRoute names the route a path belongs to, with the variable part
// removed.
//
// A series per job identifier or per file served is the unbounded label
// the registry's own cap exists to survive, and on the file server it
// would be one series per file in the tree.
func hubRoute(path string) string {
	if rest, ok := strings.CutPrefix(path, transport.PathFiles); ok && rest != "" {
		return transport.PathFiles + "{path}"
	}
	if rest, ok := strings.CutPrefix(path, transport.PathJob); ok && rest != "" {
		// `/v1/jobs/{jid}/kill` and `/v1/jobs/{jid}` are different
		// routes; the identifier between them is not.
		if _, tail, found := strings.Cut(rest, "/"); found && tail != "" {
			return transport.PathJob + "{jid}/" + tail
		}
		return transport.PathJob + "{jid}"
	}
	return path
}

// countEnrollment records what happened to an enrollment request.
func (s *Server) countEnrollment(result string) {
	s.m().enrollments.With(result).Inc()
}

// observeSubscriberLag records how far behind the bus a subscriber was
// when it was handed one event.
//
// Measured at delivery rather than as a queue depth, because the
// question is "is anything watching the bus keeping up", and a
// subscriber that reconnects from an old offset answers it directly.
// An event with no stamp, and one stamped in the future by a node whose
// clock is wrong, are both left out rather than recorded as a negative
// lag.
func (s *Server) observeSubscriberLag(stamp time.Time) {
	if stamp.IsZero() {
		return
	}
	if lag := s.now().Sub(stamp); lag >= 0 {
		s.m().subscriberLag.Observe(lag.Seconds())
	}
}

// ObserveGitFetch records one pass over every git remote.
//
// Exported because the git backend is assembled by the command rather
// than by the server: the hub owns the registry and the command owns
// the fetch, and this is the seam between them.
func (s *Server) ObserveGitFetch(took time.Duration, refusals map[string]int) {
	m := s.m()
	if took >= 0 {
		m.gitfsFetch.Observe(took.Seconds())
	}
	for reason, n := range refusals {
		m.gitfsRefusals.With(reason).Add(float64(n))
		if reason == "signature" {
			// SPEC 13.3 makes an unverified ref one that is not
			// served, which is a control rather than a warning. A
			// control needs a number behind it.
			m.gitfsSignatures.Add(float64(n))
		}
	}
}

// countOrchestration records an orchestration and how long compiling it
// took.
func (s *Server) countOrchestration(result string, compile time.Duration) {
	m := s.m()
	m.orchRuns.With(result).Inc()
	if compile >= 0 {
		m.stateCompile.Observe(compile.Seconds())
	}
}

// countingWriter records what a handler answered, for the file server's
// per-code counter and its byte total.
type countingWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
	wrote  bool
}

func (w *countingWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *countingWriter) Write(b []byte) (int, error) {
	w.wrote = true
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the connection underneath.
// Without it a handler's SetReadDeadline answered "feature not
// supported" through this wrapper, and enrollment's read deadline was
// never set (issue 321, M-06).
func (w *countingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Flush and ReadFrom pass through, because http.ServeContent uses both
// and a wrapper that hides them turns a sendfile into a copy.
func (w *countingWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// ReadFrom is what makes the file server's sendfile survive the
// wrapper.
//
// The comment above said this passed through and it did not: only Flush
// was here. It mattered little while the wrapper was on the file server
// alone and matters more now that every response goes through one, so
// the claim and the code agree here rather than one of them being
// right.
func (w *countingWriter) ReadFrom(r io.Reader) (int64, error) {
	w.wrote = true
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		n, err := rf.ReadFrom(r)
		w.bytes += n
		return n, err
	}
	// No sendfile underneath: copy through Write, which counts.
	n, err := io.Copy(struct{ io.Writer }{w.ResponseWriter}, r)
	w.bytes += n
	return n, err
}

func (s *Server) countFileRequest(w *countingWriter) {
	m := s.m()
	// `roots` is the only backend this build serves; gitfs and s3fs
	// are phase 5, and the label is here so that adding one does not
	// change the shape of a metric an estate is already graphing.
	m.fileRequests.With("roots", strconv.Itoa(w.status)).Inc()
	m.fileBytes.Add(float64(w.bytes))
}

// metricFun is a function name fit to be a label value.
//
// Dotted identifiers of a sane length are themselves; anything else is
// "other". The set of functions is bounded by what the policy allows an
// operator to submit and by the modules the nodes carry, neither of which the
// hub can enumerate here, so this bounds the *shape* of a label, not how many
// there are: a caller allowed `*` can still submit as many distinct valid
// names as it likes, and the family's own series bound is what holds then.
func metricFun(fun string) string {
	if len(fun) == 0 || len(fun) > 64 || !strings.Contains(fun, ".") {
		return "other"
	}
	for _, r := range fun {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '.':
		default:
			return "other"
		}
	}
	if strings.HasPrefix(fun, ".") || strings.HasSuffix(fun, ".") || strings.Contains(fun, "..") {
		return "other"
	}
	return fun
}
