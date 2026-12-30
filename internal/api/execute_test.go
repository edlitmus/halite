package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/metrics"
	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/transport"
)

// stubHub stands in for the control plane, recording what the API
// forwarded and answering with what a hub would.
type stubHub struct {
	t *testing.T
	// seen records each request path and body.
	seen []stubCall
	// submitted is the last job submission, decoded.
	submitted transport.SubmitRequest
	// runnerReturn is what a runner call answers with.
	runnerReturn string
	// runnerFails makes the hub refuse, as it would for a grant this
	// service does not have.
	runnerFails string
	// runnerBreaks makes the hub fail the way a hub with a broken disk
	// does: a 500 whose message is the operating system's, path and all.
	runnerBreaks string
	// runnerDeclines makes the runner itself answer success: false with
	// a message, as event.send does when the bus will not take an event.
	runnerDeclines string
	// eventLines is what the hub's event stream answers with.
	eventLines []string
	// eventsHold keeps the event stream open after eventLines, until the
	// request is cancelled, the way the hub's follow does.
	eventsHold bool
	// eventStart is the Halostat-Event-Start header the stream answers with.
	eventStart string
	// metricsBody is the hub's exposition; metricsFails makes the hub
	// refuse the scrape instead.
	metricsBody  string
	metricsFails string
	// jobOutage is how many reads of a job are answered as a hub that is
	// restarting would be, before one succeeds.
	jobOutage int
	// whoamiStatus is how the hub answers /v1/whoami; zero is a hub that
	// predates the route, which answers 404.
	whoamiStatus int
	server       *httptest.Server
}

type stubCall struct {
	path string
	body string
}

func newStubHub(t *testing.T) *stubHub {
	t.Helper()
	h := &stubHub{t: t, runnerReturn: `{"ok":true}`}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "halostat-hub test ok")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body := readAll(r)
		h.seen = append(h.seen, stubCall{path: r.URL.Path, body: body})

		switch r.URL.Path {
		case transport.PathWhoami:
			switch h.whoamiStatus {
			case 0:
				w.WriteHeader(http.StatusNotFound)
			case http.StatusOK:
				fmt.Fprintln(w, "cert:CN=api")
			default:
				writeJSON(w, h.whoamiStatus, transport.Error{Error: "this operator certificate is revoked", Code: transport.CodeRefused})
			}
		case transport.PathJobs:
			_ = json.Unmarshal([]byte(body), &h.submitted)
			writeJSON(w, http.StatusAccepted, transport.SubmitResponse{
				JID: "20260824T101500.000000", Nodes: []string{"web1.example"},
			})
		case transport.PathMetrics:
			if h.metricsFails != "" {
				writeJSON(w, http.StatusForbidden,
					transport.Error{Error: h.metricsFails, Code: transport.CodeRefused})
				return
			}
			w.Header().Set("Content-Type", metrics.ContentType)
			fmt.Fprint(w, h.metricsBody)
		case transport.PathEvents:
			// The hub's own stream: NDJSON, one event per line. The
			// stub sends what it was given and ends, which is enough
			// for a reader to be tested without a bus.
			w.Header().Set("Content-Type", "application/x-ndjson")
			if h.eventStart != "" {
				w.Header().Set(transport.HeaderEventStart, h.eventStart)
			}
			for _, line := range h.eventLines {
				fmt.Fprintln(w, line)
			}
			if h.eventsHold {
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				<-r.Context().Done()
			}
		case transport.PathRunners:
			if h.runnerBreaks != "" {
				writeJSON(w, http.StatusInternalServerError,
					transport.Error{Error: h.runnerBreaks})
				return
			}
			if h.runnerDeclines != "" {
				writeJSON(w, http.StatusOK, transport.RunnerResponse{
					JID: "20260824T101500.000001", Fun: "stub",
					Success: false, Error: h.runnerDeclines,
				})
				return
			}
			if h.runnerFails != "" {
				writeJSON(w, http.StatusForbidden,
					transport.Error{Error: h.runnerFails, Code: transport.CodeRefused})
				return
			}
			writeJSON(w, http.StatusOK, transport.RunnerResponse{
				JID: "20260824T101500.000001", Fun: "stub",
				Success: true, Return: json.RawMessage(h.runnerReturn),
			})
		default:
			if strings.HasPrefix(r.URL.Path, transport.PathJob) {
				if h.jobOutage > 0 {
					h.jobOutage--
					writeJSON(w, http.StatusServiceUnavailable, transport.Error{Error: "stopping"})
					return
				}
				writeJSON(w, http.StatusOK, transport.JobStatus{
					JID: "20260824T101500.000000", Fun: "test.ping",
					Nodes: []string{"web1.example"}, State: "complete",
					Returns: []json.RawMessage{
						json.RawMessage(`{"id":"web1.example","return":"pong"}`),
					},
				})
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	})
	h.server = httptest.NewTLSServer(mux)
	t.Cleanup(h.server.Close)
	return h
}

// client is a transport client pointed at the stub.
//
// The stub's own certificate is pinned as the CA, which is what a
// self-signed one is. Nothing is skipped: the client verifies exactly
// as it does against a real hub, so the test exercises the path
// production uses rather than one that shrugs.
func (h *stubHub) client() *transport.Client {
	return &transport.Client{
		HubURL:     h.server.URL,
		CAs:        transport.Roots{h.server.Certificate()},
		ServerName: "127.0.0.1",
		Timeout:    10 * time.Second,
	}
}

func readAll(r *http.Request) string {
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := r.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return b.String()
}

// executeLab is an API with a stub hub behind it.
func executeLab(t *testing.T, policySrc string) (*lab, *stubHub) {
	t.Helper()
	l := newLab(t)
	hub := newStubHub(t)
	l.server.Hub = hub.client()
	l.server.Metrics = metrics.NewRegistry()
	if policySrc != "" {
		loaded, _, err := policy.Load([]byte(policySrc), "policy.yaml")
		if err != nil {
			t.Fatal(err)
		}
		catalogued(loaded)
		l.server.Policy = loaded
	}
	return l, hub
}

const operatorPolicy = `
roles:
  operator:
    - target: 'web*'
      functions: ['test.ping', 'state.apply']
    - runners: ['jobs.*', 'manage.*', 'cache.*']
bindings:
  - principal: 'local:ed'
    roles: ['operator']
`

// The operator behind the token is authorized here, before anything
// reaches the hub. Without this check, logging in would hand out this
// service's whole authority.
func TestTheOperatorIsAuthorizedBeforeTheHubIsAsked(t *testing.T) {
	l, hub := executeLab(t, operatorPolicy)
	out := l.login(t, "ed", "hunter2")

	// Permitted: it reaches the hub.
	res, body := l.post(t, PathRun, `{"tgt":"web1","fun":"test.ping"}`, out.Token)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("a permitted run answered %d: %s", res.StatusCode, body)
	}
	if len(hub.seen) == 0 {
		t.Fatal("nothing reached the hub")
	}

	// Refused: it does not.
	before := len(hub.seen)
	res, body = l.post(t, PathRun, `{"tgt":"db1","fun":"test.ping"}`, out.Token)
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("a run outside the grant answered %d: %s", res.StatusCode, body)
	}
	res, _ = l.post(t, PathRun, `{"tgt":"web1","fun":"cmd.run"}`, out.Token)
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("a function outside the grant answered %d", res.StatusCode)
	}
	if len(hub.seen) != before {
		t.Error("a refused request still reached the hub")
	}
}

// The job records who really asked, so the audit names the person and
// not the service.
func TestAJobRecordsWhoItWasSubmittedFor(t *testing.T) {
	l, hub := executeLab(t, operatorPolicy)
	out := l.login(t, "ed", "hunter2")

	res, _ := l.post(t, PathRun, `{"tgt":"web1","fun":"test.ping"}`, out.Token)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("the run answered %d", res.StatusCode)
	}
	if hub.submitted.OnBehalfOf != "local:ed" {
		t.Errorf("the job was submitted on behalf of %q", hub.submitted.OnBehalfOf)
	}
	// And the body does not claim to be the submitter: the hub reads
	// that from the certificate.
	if strings.Contains(hub.seen[0].body, `"submitter"`) {
		t.Errorf("the submission names a submitter: %s", hub.seen[0].body)
	}
}

// The token's frozen roles decide, not whatever the policy binds to the
// principal now.
func TestATokensRolesAreWhatDecides(t *testing.T) {
	l, _ := executeLab(t, operatorPolicy)
	out := l.login(t, "ed", "hunter2")

	// The policy is rewritten to give the principal much more. The
	// token in the operator's hand does not widen.
	wider, _, err := policy.Load([]byte(`
roles:
  operator:
    - target: 'web*'
      functions: ['test.ping', 'state.apply']
  superuser:
    - target: '*'
      functions: ['*']
bindings:
  - principal: 'local:ed'
    roles: ['operator', 'superuser']
`), "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(wider)
	l.server.Policy = wider

	res, _ := l.post(t, PathRun, `{"tgt":"db1","fun":"test.ping"}`, out.Token)
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("a role added after the token was issued widened it: %d", res.StatusCode)
	}
	// A token issued now does carry it.
	fresh := l.login(t, "ed", "hunter2")
	res, body := l.post(t, PathRun, `{"tgt":"db1","fun":"test.ping"}`, fresh.Token)
	if res.StatusCode != http.StatusOK {
		t.Errorf("a fresh token did not carry the new role: %d %s", res.StatusCode, body)
	}
}

// A synchronous run answers with what each node said.
func TestASynchronousRunReturnsWhatTheNodesSaid(t *testing.T) {
	l, _ := executeLab(t, operatorPolicy)
	out := l.login(t, "ed", "hunter2")

	res, body := l.post(t, PathRun, `{"tgt":"web1","fun":"test.ping"}`, out.Token)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("the run answered %d: %s", res.StatusCode, body)
	}
	var got RunResponse
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if got.JID == "" {
		t.Error("the answer has no jid")
	}
	if got.Return["web1.example"] != "pong" {
		t.Errorf("the answer is %v", got.Return)
	}
}

// An asynchronous submission answers with the jid and does not wait.
func TestAnAsynchronousSubmissionReturnsTheJid(t *testing.T) {
	l, _ := executeLab(t, operatorPolicy)
	out := l.login(t, "ed", "hunter2")

	res, body := l.post(t, PathJobs, `{"tgt":"web1","fun":"test.ping"}`, out.Token)
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("the submission answered %d: %s", res.StatusCode, body)
	}
	var got JobAccepted
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if got.JID == "" {
		t.Errorf("the answer is %+v", got)
	}
}

// Salt's netapi client types are preserved, and the one this build does
// not serve is refused by name rather than run as something else.
func TestTheClientTypesArePreserved(t *testing.T) {
	l, _ := executeLab(t, operatorPolicy)
	out := l.login(t, "ed", "hunter2")

	// `wheel` reaches the runner registry: this build has one hub
	// namespace, and an existing client that says wheel means the
	// same thing.
	res, body := l.post(t, PathRun,
		`{"client":"wheel","fun":"manage.status"}`, out.Token)
	if res.StatusCode != http.StatusOK {
		t.Errorf("a wheel client answered %d: %s", res.StatusCode, body)
	}

	res, body = l.post(t, PathRun, `{"client":"ssh","tgt":"web1","fun":"test.ping"}`, out.Token)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("the ssh client answered %d", res.StatusCode)
	}
	if !strings.Contains(body, "phase 5") {
		t.Errorf("the refusal should name the phase: %s", body)
	}
	res, _ = l.post(t, PathRun, `{"client":"nonsense","fun":"test.ping"}`, out.Token)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("an unknown client answered %d", res.StatusCode)
	}
}

// Reading a node's pillar is reading its secrets, so a role has to name
// it: a wildcard never carries it. SPEC 22.1.
//
// Every route to it, not one. `GET /v1/pillar/{id}` refused
// `runners: ['*']` and `POST /v1/run` with `client: runner` and the same
// function answered 200 with the pillar, because the rule was a flag the
// first handler set; `client: local` with `pillar.items` was granted by
// `functions: ['*']` as well. DIVERGENCE 5.563.
func TestReadingPillarIsNeverGrantedByAWildcard(t *testing.T) {
	routes := []struct {
		name, method, path, body string
	}{
		{"the pillar endpoint", http.MethodGet, "/v1/pillar/web1.example", ""},
		{"a runner through /v1/run", http.MethodPost, PathRun,
			`{"client":"runner","fun":"pillar.show_pillar","arg":["web1.example"]}`},
		{"an async runner through /v1/run", http.MethodPost, PathRun,
			`{"client":"runner_async","fun":"pillar.show_pillar","arg":["web1.example"]}`},
		{"pillar.items sent to the node", http.MethodPost, PathRun,
			`{"client":"local","tgt":"web1.example","fun":"pillar.items"}`},
		{"pillar.get sent to the node", http.MethodPost, PathRun,
			`{"client":"local","tgt":"web1.example","fun":"pillar.get","arg":["db:password"]}`},
		{"config.get sent to the node", http.MethodPost, PathRun,
			`{"client":"local","tgt":"web1.example","fun":"config.get","arg":["db:password"]}`},
	}
	do := func(l *lab, token string, method, path, body string) (*http.Response, string) {
		if method == http.MethodGet {
			return l.get(t, path, token)
		}
		return l.post(t, path, body, token)
	}

	wild, wildHub := executeLab(t, `
roles:
  wildcard:
    - target: '*'
      functions: ['*']
    - target: '*'
      runners: ['*']
bindings:
  - principal: 'local:ed'
    roles: ['wildcard']
`)
	out := wild.login(t, "ed", "hunter2")
	for _, r := range routes {
		before := len(wildHub.seen)
		res, body := do(wild, out.Token, r.method, r.path, r.body)
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: a wildcard read the pillar: %d %s", r.name, res.StatusCode, body)
			continue
		}
		if !strings.Contains(body, "wildcard") || !strings.Contains(body, "pillar") {
			t.Errorf("%s: the refusal should say why: %s", r.name, body)
		}
		if len(wildHub.seen) != before {
			t.Errorf("%s: the refused call reached the hub anyway", r.name)
		}
	}
	// The same wildcard grant does reach an ordinary runner, so the
	// refusal is about the function and not about the role.
	if res, _ := wild.get(t, PathJobs, out.Token); res.StatusCode != http.StatusOK {
		t.Errorf("the wildcard grant did not reach jobs.list_jobs: %d", res.StatusCode)
	}

	named, _ := executeLab(t, `
roles:
  named:
    - target: '*'
      functions: ['pillar.items', 'pillar.get', 'config.get']
    - target: '*'
      runners: ['pillar.show_pillar']
bindings:
  - principal: 'local:ed'
    roles: ['named']
`)
	out = named.login(t, "ed", "hunter2")
	for _, r := range routes {
		if res, body := do(named, out.Token, r.method, r.path, r.body); res.StatusCode/100 != 2 {
			t.Errorf("%s: naming the function did not grant it: %d %s", r.name, res.StatusCode, body)
		}
	}
}

// A refusal from the hub is this service's own grant being too narrow,
// and saying so is the only way an operator can act on it.
func TestAHubRefusalIsReportedAsOne(t *testing.T) {
	l, hub := executeLab(t, operatorPolicy)
	hub.runnerFails = "cert:CN=api is bound to no role"
	out := l.login(t, "ed", "hunter2")

	res, body := l.get(t, PathJobs, out.Token)
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("a hub refusal answered %d: %s", res.StatusCode, body)
	}
	if !strings.Contains(body, "cert:CN=api") {
		t.Errorf("the refusal should name whose grant it was: %s", body)
	}
}

// Applying state to one node targets it by list, not by glob: a path
// read as a pattern would let /v1/nodes/*/state reach the estate
// through an endpoint that says it reaches one machine.
func TestApplyingStateToOneNodeTargetsItByList(t *testing.T) {
	l, hub := executeLab(t, operatorPolicy)
	out := l.login(t, "ed", "hunter2")

	res, body := l.post(t, "/v1/nodes/web1.example/state", `{"sls":["web"]}`, out.Token)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("applying state answered %d: %s", res.StatusCode, body)
	}
	if hub.submitted.TargetKind != "L" || hub.submitted.Target != "web1.example" {
		t.Errorf("the state run targeted %q as %q",
			hub.submitted.Target, hub.submitted.TargetKind)
	}
	if hub.submitted.Fun != "state.apply" {
		t.Errorf("it ran %q", hub.submitted.Fun)
	}
}

// `POST /v1/orch` has to authorize the call it forwards. It used to
// ask about `state.orchestrate` with the name as a positional argument
// and no keyword arguments, then forward the name, `pillar`, `env` and
// `test` as keywords -- so a role's deny_kwargs never saw the `pillar`
// that reached the hub, and the hub, which sees this service's
// principal rather than the caller's, could not catch it. Issue 321
// M-17; DIVERGENCE 5.321.
func TestTheOrchEndpointAuthorizesTheCallItForwards(t *testing.T) {
	l, hub := executeLab(t, `
roles:
  deployer:
    - runners: ['state.orchestrate']
      args:
        'state.orchestrate':
          allow_mods: ['deploy.*']
          deny_kwargs: ['pillar']
bindings:
  - principal: 'local:ed'
    roles: ['deployer']
`)
	out := l.login(t, "ed", "hunter2")

	for _, tc := range []struct {
		name, body string
		wantStatus int
	}{
		{"an allowed orchestration", `{"sls":"deploy.web"}`, http.StatusOK},
		{"an allowed orchestration in test mode", `{"sls":"deploy.web","test":true}`, http.StatusOK},
		{"pillar, which deny_kwargs names", `{"sls":"deploy.web","pillar":{"role":"db"}}`, http.StatusForbidden},
		{"a name outside allow_mods", `{"sls":"teardown.everything"}`, http.StatusForbidden},
		{"a name outside allow_mods in a comma list", `{"sls":"deploy.web,teardown.everything"}`, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(hub.seen)
			res, body := l.post(t, "/v1/orch", tc.body, out.Token)
			if res.StatusCode != tc.wantStatus {
				t.Fatalf("answered %d, want %d: %s", res.StatusCode, tc.wantStatus, body)
			}
			reached := len(hub.seen) > before
			if reached != (tc.wantStatus == http.StatusOK) {
				t.Errorf("reached the hub: %v", reached)
			}
		})
	}
}

// A hub that fails, as opposed to refusing, says things only the hub's
// operator should read: a path on the hub's disk, an address, a system
// call's complaint. The API's callers are not that operator, and the
// failure is already in the API's log with the detail (issue 321,
// section 5), so what they get is that it failed, and where to look.
func TestAHubFailureDoesNotReachTheCallerWithItsDetail(t *testing.T) {
	l, hub := executeLab(t, operatorPolicy)
	hub.runnerBreaks = "reading the job cache: open /var/lib/halostat/hub/jobs/20260824: permission denied"
	out := l.login(t, "ed", "hunter2")

	res, body := l.get(t, PathJobs, out.Token)
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("a failing hub answered %d: %s", res.StatusCode, body)
	}
	for _, leak := range []string{"/var/lib/halostat", "permission denied"} {
		if strings.Contains(body, leak) {
			t.Errorf("the hub's detail %q reached the caller: %s", leak, body)
		}
	}
	if !strings.Contains(body, "calling jobs.list_jobs") {
		t.Errorf("the caller should still be told what was being attempted: %s", body)
	}
}

// And the same hub's failure on a node is not a leak of the dial, which
// names the hub's address and port.
func TestAnUnreachableHubDoesNotReachTheCallerWithItsAddress(t *testing.T) {
	l, hub := executeLab(t, operatorPolicy)
	out := l.login(t, "ed", "hunter2")
	addr := strings.TrimPrefix(hub.server.URL, "https://")
	hub.server.Close()

	res, body := l.get(t, PathJobs, out.Token)
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("an unreachable hub answered %d: %s", res.StatusCode, body)
	}
	if strings.Contains(body, addr) || strings.Contains(body, "dial") {
		t.Errorf("the hub's address reached the caller: %s", body)
	}
}

// A role that requires `test: true` is answered on the dry-run flag, on both
// endpoints that submit a state run.
//
// The flag is a field of the request and not one of its keywords, and the API
// asks the policy about `Kwarg` alone, so a question built without the flag
// would refuse every dry run under `require_kwargs: {test: true}` (and, were
// the requirement ever read from Kwarg only, allow nothing it should).
// Both /v1/run and /v1/nodes/{id}/state build that question, in two places.
// DIVERGENCE 5.493, issue 526.
func TestARoleRequiringTestIsAnsweredOnTheDryRunFlag(t *testing.T) {
	l, hub := executeLab(t, `
roles:
  reporter:
    - target: '*'
      functions: ['state.apply']
      args:
        'state.apply':
          require_kwargs: {test: true}
bindings:
  - principal: 'local:ed'
    roles: ['reporter']
`)
	out := l.login(t, "ed", "hunter2")

	for _, tc := range []struct {
		name, path, body string
		want             int
	}{
		{"run with the flag", PathRun, `{"tgt":"web1","fun":"state.apply","test":true}`, http.StatusOK},
		{"run with the keyword", PathRun, `{"tgt":"web1","fun":"state.apply","kwarg":{"test":true}}`, http.StatusOK},
		{"run without it", PathRun, `{"tgt":"web1","fun":"state.apply"}`, http.StatusForbidden},
		{"run with the keyword as a string", PathRun, `{"tgt":"web1","fun":"state.apply","kwarg":{"test":"true"}}`, http.StatusForbidden},
		{"node state with the flag", "/v1/nodes/web1.example/state", `{"sls":["web"],"test":true}`, http.StatusOK},
		{"node state without it", "/v1/nodes/web1.example/state", `{"sls":["web"]}`, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, body := l.post(t, tc.path, tc.body, out.Token)
			if res.StatusCode != tc.want {
				t.Fatalf("answered %d, want %d: %s", res.StatusCode, tc.want, body)
			}
			if tc.want == http.StatusForbidden && !strings.Contains(body, "requires test=true") {
				t.Errorf("the refusal should say what was required: %s", body)
			}
			if tc.want == http.StatusOK && !hub.submitted.Test && hub.submitted.Kwarg["test"] != true {
				t.Errorf("an allowed dry run reached the hub without being one: %+v", hub.submitted)
			}
		})
	}
}

// `parallel` on the request body reaches the hub as --parallel would, and
// leaving it out leaves the job serial (issue 785).
func TestTheParallelFieldReachesTheHub(t *testing.T) {
	l, hub := executeLab(t, operatorPolicy)
	out := l.login(t, "ed", "hunter2")
	for _, c := range []struct {
		path   string
		status int
		body   string
		want   bool
	}{
		{"/v1/run", http.StatusOK, `{"tgt":"web1.example","fun":"test.ping","parallel":true}`, true},
		{"/v1/run", http.StatusOK, `{"tgt":"web1.example","fun":"test.ping"}`, false},
		{"/v1/jobs", http.StatusAccepted, `{"tgt":"web1.example","fun":"test.ping","parallel":true}`, true},
		{"/v1/jobs", http.StatusAccepted, `{"tgt":"web1.example","fun":"test.ping"}`, false},
	} {
		// The stub decodes each submission over the last one, so a field
		// left out would read as whatever the previous request sent.
		hub.submitted = transport.SubmitRequest{}
		res, body := l.post(t, c.path, c.body, out.Token)
		if res.StatusCode != c.status {
			t.Fatalf("%s %s answered %d: %s", c.path, c.body, res.StatusCode, body)
		}
		if hub.submitted.Parallel != c.want {
			t.Errorf("%s %s reached the hub with parallel=%v", c.path, c.body, hub.submitted.Parallel)
		}
	}
}

// A highstate can restart the hub it was submitted to, and the job goes on
// in the hub's cache either side of that.
func TestASynchronousRunOutlastsAHubRestart(t *testing.T) {
	l, hub := executeLab(t, operatorPolicy)
	out := l.login(t, "ed", "hunter2")
	hub.jobOutage = 2

	res, body := l.post(t, PathRun, `{"tgt":"web1","fun":"test.ping"}`, out.Token)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "pong") {
		t.Fatalf("the run answered %d: %s", res.StatusCode, body)
	}
}

func TestARunWhoseHubStaysGoneIsToldTheJid(t *testing.T) {
	was := runnerGiveUpAfter
	runnerGiveUpAfter = 300 * time.Millisecond
	t.Cleanup(func() { runnerGiveUpAfter = was })
	l, hub := executeLab(t, operatorPolicy)
	out := l.login(t, "ed", "hunter2")
	hub.jobOutage = 1 << 20

	res, body := l.post(t, PathRun, `{"tgt":"web1","fun":"test.ping"}`, out.Token)
	if res.StatusCode != http.StatusBadGateway || !strings.Contains(body, "20260824T101500.000000") {
		t.Fatalf("the run answered %d: %s", res.StatusCode, body)
	}
}
