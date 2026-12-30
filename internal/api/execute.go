package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/apitoken"
	"github.com/halostat/halostat/internal/target"
	"github.com/halostat/halostat/internal/transport"
	"github.com/halostat/halostat/internal/value"
)

// RunRequest is what `/v1/run` and `POST /v1/jobs` take.
//
// The field names are Salt's netapi, deliberately: an existing client
// or CI job posts this shape, and the point of the endpoint is that it
// keeps working.
type RunRequest struct {
	// Client is Salt's netapi client type, preserved by SPEC 22.1.
	Client string `json:"client,omitempty"`
	Target string `json:"tgt,omitempty"`
	// TargetType is Salt's `tgt_type`; `expr_form` is its older name
	// and an older client still sends it.
	TargetType string         `json:"tgt_type,omitempty"`
	ExprForm   string         `json:"expr_form,omitempty"`
	Function   string         `json:"fun"`
	Arg        []string       `json:"arg,omitempty"`
	Kwarg      map[string]any `json:"kwarg,omitempty"`
	Env        string         `json:"saltenv,omitempty"`
	Test       bool           `json:"test,omitempty"`

	Batch          string `json:"batch,omitempty"`
	BatchSafeLimit int    `json:"batch_safe_limit,omitempty"`
	Subset         int    `json:"subset,omitempty"`
	// Timeout bounds how long a synchronous run gathers returns.
	Timeout string `json:"timeout,omitempty"`
	Offline string `json:"offline,omitempty"`
	// Parallel is `halostat-hub run --parallel`: the job may run beside
	// others on a node rather than wait its turn (SPEC 9.6). Not Salt's
	// `concurrent`, which is a keyword argument to state functions and
	// means something else here, where state runs always run alone
	// (issue 785).
	Parallel bool `json:"parallel,omitempty"`
}

// targetKind reads whichever of the two names the client sent.
func (r *RunRequest) targetKind() string {
	if r.TargetType != "" {
		return r.TargetType
	}
	return r.ExprForm
}

// RunResponse is a synchronous run: what each node said.
type RunResponse struct {
	JID     string         `json:"jid"`
	Nodes   []string       `json:"nodes,omitempty"`
	Absent  []string       `json:"absent,omitempty"`
	Missing []string       `json:"missing,omitempty"`
	Return  map[string]any `json:"return"`
}

// JobAccepted is an asynchronous submission.
type JobAccepted struct {
	JID    string   `json:"jid"`
	Nodes  []string `json:"nodes,omitempty"`
	Absent []string `json:"absent,omitempty"`
	Batch  int      `json:"batch,omitempty"`
}

// run is `POST /v1/run`: submit and wait.
func (s *Server) run(w http.ResponseWriter, r *http.Request, token *apitoken.Token) {
	s.execute(w, r, token, true)
}

// submit is `POST /v1/jobs`: submit and return the jid.
func (s *Server) submit(w http.ResponseWriter, r *http.Request, token *apitoken.Token) {
	s.execute(w, r, token, false)
}

// execute is the body of both, since they differ only in whether they
// wait.
func (s *Server) execute(w http.ResponseWriter, r *http.Request, token *apitoken.Token, wait bool) {
	var req RunRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Function == "" {
		writeError(w, http.StatusBadRequest, "a run needs `fun`, the function to call")
		return
	}

	client := req.Client
	if client == "" {
		client = "local"
		if !wait {
			client = "local_async"
		}
	}
	switch client {
	case "runner", "runner_async", "wheel", "wheel_async":
		s.runRunner(w, r, token, req, client)
		return
	case "local", "local_async", "local_batch":
	default:
		writeError(w, http.StatusBadRequest, errUnknownClient(client).Error())
		return
	}

	if req.Target == "" {
		writeError(w, http.StatusBadRequest, "a local run needs `tgt`, the nodes to run against")
		return
	}
	// Before the policy, which splits a list target into names and judges
	// each one, so that an over-long target costs a length check rather
	// than that. The hub's target.Compile refuses it too, and says the
	// same; this is where an API caller hears it. DIVERGENCE 5.559.
	if len(req.Target) > target.MaxExprLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf(
			"`tgt` is %d bytes; the limit is %d", len(req.Target), target.MaxExprLen))
		return
	}
	if !s.authorize(w, token, jobRequestFor(req.Function, req.Target, req.targetKind(), req.Arg, req.Kwarg, req.Test, req.Env)) {
		return
	}

	res, err := s.Hub.Submit(r.Context(), transport.SubmitRequest{
		Target:         req.Target,
		TargetKind:     req.targetKind(),
		Fun:            req.Function,
		Arg:            req.Arg,
		Kwarg:          req.Kwarg,
		Env:            req.Env,
		Test:           req.Test,
		Offline:        req.Offline,
		Batch:          req.Batch,
		BatchSafeLimit: req.BatchSafeLimit,
		Subset:         req.Subset,
		Parallel:       req.Parallel,
		// Recorded so the job cache can say who really asked, without
		// the hub trusting it: the hub authorizes this service's
		// certificate and nothing in the body.
		OnBehalfOf: token.Principal,
	})
	if err != nil {
		s.hubError(w, "submitting the job", err)
		return
	}

	if !wait && client != "local" {
		writeJSON(w, http.StatusAccepted, JobAccepted{
			JID: res.JID, Nodes: res.Nodes, Absent: res.Absent, Batch: res.Batch,
		})
		return
	}
	s.gather(w, r, res, req.Timeout)
}

// gather waits for a job's returns, up to the caller's timeout.
//
// Polling the hub rather than holding a stream open: the job and its
// returns are hub-side records, so a caller that is disconnected, or
// asks again later, sees exactly the same thing. SPEC 9.3 makes the
// same argument for batching.
func (s *Server) gather(w http.ResponseWriter, r *http.Request, sub *transport.SubmitResponse, timeout string) {
	window := 5 * time.Minute
	if timeout != "" {
		d, err := time.ParseDuration(timeout)
		if err != nil {
			writeError(w, http.StatusBadRequest, "`timeout` is a duration, such as 30s")
			return
		}
		window = d
	}
	ctx, cancel := context.WithTimeout(r.Context(), window)
	defer cancel()

	// Only the nodes the job reached. Waiting the whole window for one
	// that was reported as not connected means a run against the
	// estate blocks because a single machine is off.
	expected := len(sub.Nodes) - len(sub.Absent)
	status, err := s.Hub.AwaitJob(ctx, sub.JID, 250*time.Millisecond, runnerGiveUpAfter,
		func(got *transport.JobStatus) bool {
			return (len(got.Returns) >= expected && got.State != "batching") || got.State == "aborted"
		}, nil)
	// The window running out against a hub that is answering is not a
	// failure: what has been returned is the answer.
	if err != nil && (errors.Is(err, transport.ErrHubSilent) || !errors.Is(err, transport.ErrStoppedWaiting)) {
		if transport.Permanent(err) {
			s.hubError(w, "reading the job", err)
			return
		}
		s.warn("the hub stopped answering a wait", "jid", sub.JID, "error", err.Error())
		writeError(w, http.StatusBadGateway, fmt.Sprintf("the hub stopped answering while job %s was running, "+
			"and it may still be; GET %s%s has it; the API's log has the detail", sub.JID, PathJob, sub.JID))
		return
	}
	if status == nil {
		writeError(w, http.StatusGatewayTimeout,
			fmt.Sprintf("job %s produced no answer in time; GET %s%s has it", sub.JID, PathJob, sub.JID))
		return
	}

	out := RunResponse{
		JID:     status.JID,
		Nodes:   status.Nodes,
		Absent:  sub.Absent,
		Missing: status.Missing,
		Return:  map[string]any{},
	}
	for _, raw := range status.Returns {
		var ret struct {
			NodeID string          `json:"id"`
			Return json.RawMessage `json:"return"`
		}
		if err := json.Unmarshal(raw, &ret); err != nil {
			continue
		}
		decoded, err := value.DecodeJSON(ret.Return)
		if err != nil {
			decoded = string(ret.Return)
		}
		out.Return[ret.NodeID] = decoded
	}
	writeJSON(w, http.StatusOK, out)
}

// runRunner serves the runner and wheel client types.
//
// One namespace: this build has one set of hub functions rather than
// Salt's runner and wheel, so a `wheel` client reaches the same
// registry a `runner` client does. It is accepted rather than refused
// because an existing client sends it and means the same thing.
func (s *Server) runRunner(w http.ResponseWriter, r *http.Request, token *apitoken.Token, req RunRequest, client string) {
	if !s.authorize(w, token, requestFor(req.Function, "", req.Arg, req.Kwarg, true)) {
		return
	}
	res, err := s.callRunner(r.Context(), s.runnerRequest(token, req.Function, req.Arg, req.Kwarg))
	if err != nil {
		s.hubError(w, "calling the runner", err)
		return
	}
	decoded, err := value.DecodeJSON(res.Return)
	if err != nil {
		decoded = string(res.Return)
	}
	status := http.StatusOK
	if !res.Success {
		// The runner ran and said no. That is an answer, and the
		// status says the request did not get what it asked for
		// without pretending the service failed.
		status = http.StatusUnprocessableEntity
	}
	writeJSON(w, status, map[string]any{
		"jid":     res.JID,
		"fun":     res.Fun,
		"success": res.Success,
		"return":  decoded,
		"error":   res.Error,
	})
}

// hubError turns a failure from the hub into an answer.
//
// A refusal from the hub is the API's own grant being too narrow, and
// saying so is the only way an operator can act on it: the alternative
// is a 500 that blames the wrong component.
func (s *Server) hubError(w http.ResponseWriter, doing string, err error) {
	s.warn("the hub refused or failed", "doing", doing, "error", err.Error())
	var waited *runWaitError
	if errors.As(err, &waited) {
		if transport.Permanent(err) {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		// The run was started, and is named: the caller can look at it,
		// which "failed at the hub" alone would not let them do.
		writeError(w, http.StatusBadGateway, waited.callerMessage())
		return
	}
	if transport.Permanent(err) {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	// Not err.Error(). A hub that failed, or could not be reached, speaks
	// in the operating system's words: a path on the hub's disk, the
	// hub's address and port from a dial, a system call's complaint. The
	// caller is an API client, not the hub's operator, and cannot act on
	// any of it; the same text is in the log above, with the principal
	// and the time, where the person who can act on it reads. A refusal,
	// above, is different and is still sent whole: it names whose grant
	// was too narrow, which the caller can fix (issue 321, section 5).
	writeError(w, http.StatusBadGateway, doing+" failed at the hub; the API's log has the detail")
}

// jobList is `GET /v1/jobs`.
func (s *Server) jobList(w http.ResponseWriter, r *http.Request, token *apitoken.Token) {
	if !s.authorize(w, token, requestFor("jobs.list_jobs", "", nil, nil, true)) {
		return
	}
	kwargs := map[string]any{}
	if limit := r.URL.Query().Get("limit"); limit != "" {
		kwargs["limit"] = limit
	}
	s.forwardRunner(w, r, token, "jobs.list_jobs", nil, kwargs)
}

// jobDetail is `GET /v1/jobs/{jid}` and `DELETE /v1/jobs/{jid}`.
func (s *Server) jobDetail(w http.ResponseWriter, r *http.Request, token *apitoken.Token) {
	jid := strings.TrimPrefix(r.URL.Path, "/v1/jobs/")
	if jid == "" || strings.Contains(jid, "/") {
		writeError(w, http.StatusBadRequest, "that is not a job identifier")
		return
	}

	if r.Method == http.MethodDelete {
		if !s.authorize(w, token, requestFor("jobs.kill", "", []string{jid}, nil, true)) {
			return
		}
		// The operator goes with it, and the hub holds the kill to their
		// grant against the job's own target: the check above names no
		// job and no target, so on its own it let anybody granted
		// `jobs.kill` stop any job the API's role could (issue 618).
		res, err := s.Hub.KillJobFor(r.Context(), jid, delegation(token))
		if err != nil {
			s.hubError(w, "killing the job", err)
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}

	if !s.authorize(w, token, requestFor("jobs.list_job", "", []string{jid}, nil, true)) {
		return
	}
	s.forwardRunner(w, r, token, "jobs.list_job", []string{jid}, nil)
}

// forwardRunner calls a hub runner and returns what it said.
func (s *Server) forwardRunner(w http.ResponseWriter, r *http.Request, token *apitoken.Token, fun string, arg []string, kwarg map[string]any) {
	res, err := s.callRunner(r.Context(), s.runnerRequest(token, fun, arg, kwarg))
	if err != nil {
		s.hubError(w, "calling "+fun, err)
		return
	}
	decoded, err := value.DecodeJSON(res.Return)
	if err != nil {
		decoded = string(res.Return)
	}
	if !res.Success {
		writeError(w, http.StatusUnprocessableEntity, res.Error)
		return
	}
	writeJSON(w, http.StatusOK, decoded)
}

// runnerRequest is a runner call to the hub, carrying the operator's
// scope for it: the targets of the operator's own rules granting the
// runner, by the roles in the token. The hub runs the call as this
// service's certificate, so without it every operator reached what the
// service's role reaches; with it the hub holds the runner to both, and
// an operator scoped to web* reads web* through the API as directly
// (issue 321, M-56).
//
// Narrow covered only the runners that read nodes. The operator now goes
// too, with the roles the token was issued with, and the hub judges them
// alongside the API for everything the runner does: the jobs it sends,
// and whose runs it shows (issue 618). Narrow is still sent, because a
// hub older than that ignores OnBehalfOf and still applies Narrow.
func (s *Server) runnerRequest(token *apitoken.Token, fun string, arg []string, kwarg map[string]any) transport.RunnerRequest {
	req := transport.RunnerRequest{Fun: fun, Arg: arg, Kwarg: kwarg, OnBehalfOf: delegation(token)}
	if token != nil {
		current, _ := s.policyNow() // nil, which scopes to nothing, while it does not load
		targets := current.RunnerScopeFor(token.Roles, fun).Targets
		if targets == nil {
			targets = []string{}
		}
		req.Narrow = &targets
	}
	return req
}

// delegation is who the API acts for, as the hub is told it: the token's
// principal and the roles frozen into it (SPEC 23.6), which are the
// roles this service has just authorized the request against. Nil for
// no token, which is a call the API makes for nobody.
func delegation(token *apitoken.Token) *transport.Delegation {
	if token == nil {
		return nil
	}
	return &transport.Delegation{
		Principal: token.Principal,
		Roles:     append([]string(nil), token.Roles...),
	}
}
