package hub

import (
	"encoding/json"
	"fmt"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/orchplan"
	"sort"
	"time"

	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/value"
)

// registerStateRunner installs the `state` runner of SPEC 19.2: the
// orchestration entry points.
func registerStateRunner(r *Runners) {
	asyncParam := runnerOpt("async", signature.Bool, false, "Answer with the run's jid once it has started, "+
		"rather than with its outcome when it ends. The call's own job is answered when the run ends, "+
		"so polling that job gives the outcome, as `halostat-hub orch run` does. A run refused before its "+
		"first step is still the call's answer.")
	orchParams := []signature.Param{
		runnerArg("sls", signature.String, "The orchestration SLS, or a comma list of them."),
		runnerOpt("env", signature.String, "", "The environment to compile from."),
		runnerOpt("pillar", signature.Map, nil, "Pillar overrides the run compiles with."),
		runnerOpt("test", signature.Bool, false, "Report what each step would do without dispatching."),
		runnerOpt("plan", signature.String, "", "A signed plan from `halostat-hub orch plan`, as its JSON text: "+
			"every fleet step is sent as the plan's signed job, and the run is refused before any step "+
			"if the plan and this compile disagree."),
		asyncParam,
	}

	r.Add(
		RunnerModule{
			Reach: ReachDispatch,
			Sig: runnerSig("state", "orchestrate",
				"Compile an orchestration SLS on the hub and run it.", "19.1", orchParams...),
			Fn: runOrchestration,
		},
		RunnerModule{
			Reach: ReachDispatch,
			Sig: runnerSig("state", "orch",
				"Compile an orchestration SLS on the hub and run it. Salt's short name for "+
					"`state.orchestrate`.", "19.1", orchParams...),
			Fn: runOrchestration,
		},
		RunnerModule{
			Reach: ReachHub,
			Sig: runnerSig("state", "orchestrate_show_sls",
				"Compile an orchestration and print the steps it would run, in order, "+
					"without running any.", "19.1",
				runnerArg("sls", signature.String, "The orchestration SLS, or a comma list of them."),
				runnerOpt("env", signature.String, "", "The environment to compile from."),
				runnerOpt("pillar", signature.Map, nil, "Pillar overrides the run compiles with."),
			),
			Fn: func(c *RunnerContext) (any, error) {
				req := orchRequestFrom(c)
				env := req.Env
				if env == "" {
					env = "base"
				}
				if c.Server.Files == nil {
					return nil, fmt.Errorf("this hub serves no tree, so it has no orchestration to compile")
				}
				orch := &orchRunner{server: c.Server, principal: c.Principal, onBehalfOf: c.OnBehalfOf, env: env}
				registry := orchStates(orch)
				compiled := c.Server.compileOrchestration(req, env, "", registry)
				if err := compiled.Err(); err != nil {
					return nil, err
				}
				steps := make([]any, 0, len(compiled.Low))
				for _, ch := range compiled.Low {
					step := value.NewMap(4)
					step.Set("id", ch.ID)
					step.Set("fun", ch.Func())
					step.Set("sls", ch.SLS)
					step.Set("order", int64(ch.RunNum))
					if tgt, ok := ch.Args.Get("tgt"); ok {
						step.Set("tgt", tgt)
					}
					steps = append(steps, step)
				}
				out := value.NewMap(2)
				out.Set("sls", stringList(compiled.SLS))
				out.Set("steps", steps)
				return out, nil
			},
		},
		RunnerModule{
			Reach: ReachNodes,
			Sig: runnerSig("state", "orch_show",
				"The timeline of one orchestration run: every step, in the order it ran, "+
					"with its result and the nodes it reached.", "19.1",
				runnerArg("jid", signature.String, "The orchestration's job identifier."),
			),
			Fn: func(c *RunnerContext) (any, error) {
				id, err := parseJID(c.arg("jid"))
				if err != nil {
					return nil, err
				}
				run, err := c.Server.orchStore().Get(id)
				if err != nil {
					return nil, err
				}
				if !c.runVisible(run) {
					return nil, fmt.Errorf("%s: %w", id, job.ErrNoJob)
				}
				return orchJSON(run, true), nil
			},
		},
		RunnerModule{
			Reach: ReachNodes,
			Sig: runnerSig("state", "orch_list",
				"Recent orchestration runs, newest first.", "19.1",
				runnerOpt("limit", signature.Int, 20, "How many to list."),
			),
			Fn: func(c *RunnerContext) (any, error) {
				runs, unreadable, err := c.visibleRuns(c.argInt("limit"))
				if err != nil {
					return nil, err
				}
				out := value.NewMap(len(runs) + len(unreadable))
				for _, run := range runs {
					out.Set(string(run.JID), orchJSON(run, false))
				}
				// Listed, in the state an operator can act on, rather
				// than left out (DIVERGENCE 5.526). The shape is a run's
				// with nothing in it, so a client reading the listing
				// needs no new case.
				for _, bad := range unreadable {
					entry := value.NewMap(6)
					entry.Set("jid", string(bad.JID))
					entry.Set("sls", []any{})
					entry.Set("state", "unreadable")
					entry.Set("steps", int64(0))
					entry.Set("error", bad.Err.Error())
					out.Set(string(bad.JID), entry)
				}
				return out, nil
			},
		},
		RunnerModule{
			Reach: ReachDispatch,
			Sig: runnerSig("state", "orch_resume",
				"Run an orchestration again from a named step, carrying the steps before "+
					"it forward as they finished. Salt cannot do this, and it is what makes "+
					"a long deployment orchestration usable after one step fails.", "19.1",
				runnerArg("jid", signature.String, "The run to pick up."),
				runnerArg("from", signature.String, "The step to start at."),
				runnerOpt("pillar", signature.Map, nil, "The pillar override the run was started with; a resume is refused unless it is the same."),
				runnerOpt("test", signature.Bool, false, "Report what each step would do without dispatching."),
				runnerOpt("plan", signature.String, "", "A signed resume plan from `halostat-hub orch plan "+
					"--resume-of`. A resume always needs a new plan."),
				asyncParam,
			),
			Fn: func(c *RunnerContext) (any, error) {
				id, err := parseJID(c.arg("jid"))
				if err != nil {
					return nil, err
				}
				previous, err := c.Server.orchStore().Get(id)
				if err != nil {
					return nil, err
				}
				// The same answer orch_show gives. The resumed run's
				// timeline carries each earlier step forward with its own
				// comment, so resuming a run is reading it.
				if !c.runVisible(previous) {
					return nil, fmt.Errorf("%s: %w", id, job.ErrNoJob)
				}
				// The second question about a resume, now that its names
				// are known (policy.Request.Resumes). CallRunner's could
				// not judge allow_mods or deny_sls, because the request
				// names a job; this one judges the names the run will
				// compile again, for the caller and for the operator it
				// acts for. Without it a role whose allow_mods was
				// narrowed after a run started could resume that run,
				// and one whose allow_mods never covered a run it could
				// see (a scope of `*`) could resume another's (issue 649).
				if err := c.authorizeResume(previous); err != nil {
					return nil, err
				}
				req := OrchRequest{
					Principal:  c.Principal,
					OnBehalfOf: c.OnBehalfOf,
					SLS:        previous.SLS,
					Env:        previous.Env,
					Test:       c.argBool("test"),
					ResumeOf:   id,
					ResumeFrom: c.arg("from"),
				}
				if raw, ok := c.Args.Get("pillar"); ok && raw != nil {
					if m, ok := raw.(*value.Map); ok {
						req.Pillar = m
					}
				}
				if err := withPlan(c, &req); err != nil {
					return nil, err
				}
				return startOrchestration(c, "state.orch_resume", req)
			},
		},
		RunnerModule{
			Reach: ReachHub,
			Sig: runnerSig("state", "single",
				"Run one state against the hub itself.", "19.2"),
			Pending: "the phase that gives the hub a state surface of its own; SPEC 25.5 " +
				"keeps the modules that would need off it (SPEC section 19.2)",
		},
		RunnerModule{
			Reach: ReachHub,
			Sig: runnerSig("state", "event",
				"Fire an event from inside an orchestration.", "19.2"),
			Pending: "`event.send` fires an event today; firing one from inside a step does not (SPEC section 19.2)",
		},
		RunnerModule{
			Reach: ReachDispatch,
			Sig: runnerSig("state", "pause",
				"Hold a running orchestration at its next step.", "19.2"),
			Pending: "it needs the durable work queue of SPEC section 19.4",
		},
		RunnerModule{
			Reach: ReachDispatch,
			Sig: runnerSig("state", "resume",
				"Let a held orchestration continue.", "19.2"),
			Pending: "it needs the durable work queue of SPEC section 19.4",
		},
	)
}

// runVisible reports whether the caller may see an orchestration run.
//
// A run's timeline holds the nodes every step reached, so only the principal
// who ran it, and a scope of '*', see it; anyone else is told there is no such
// run (issue 321, M-56). It is the one rule for showing, listing and resuming:
// resuming had its own, which was none, and returned the earlier run's step
// comments as "Carried forward from ...". DIVERGENCE 5.504.
//
// "The principal who ran it" is the caller and the operator it acted for
// together, as for a runner call's job (sameCaller): through the API the
// principal is the API for everybody, so any operator listed, showed and
// resumed any other's runs (issue 618).
func (c *RunnerContext) runVisible(run *OrchRun) bool {
	return c.Scope.Everything() || sameCaller(run.Principal, run.OnBehalfOf, c.Principal, c.OnBehalfOf)
}

// scopedRunWindow is how many of the most recent runs are looked through to
// find a scoped caller's.
const scopedRunWindow = 5000

// visibleRuns is up to limit of the most recent runs the caller may see. As
// with jobs.list_jobs (DIVERGENCE 5.503) the limit used to cut the store to the
// most recent N of everyone's runs before the caller's visibility did, so a
// principal whose one run was older than N others listed none. A caller that
// sees everything is unchanged; a scoped one is looked for among the
// scopedRunWindow most recent.
//
// The records that could not be read come back too, but only for a caller that
// sees everything: an unreadable record has no principal to compare with, so
// whether a scoped caller owns it cannot be known, and naming it would tell
// them a run exists that is not theirs. Every caller's miss is logged.
func (c *RunnerContext) visibleRuns(limit int) ([]*OrchRun, []OrchUnreadable, error) {
	store := c.Server.orchStore()
	window := limit
	if !c.Scope.Everything() {
		window = scopedRunWindow
		if limit > window {
			window = limit
		}
	}
	all, bad, err := store.List(window)
	if err != nil {
		return nil, nil, err
	}
	for _, b := range bad {
		c.Server.warn("an orchestration record could not be read",
			"jid", string(b.JID), "error", b.Err.Error())
	}
	if !c.Scope.Everything() {
		bad = nil
	}
	var out []*OrchRun
	for _, run := range all {
		if !c.runVisible(run) {
			continue
		}
		out = append(out, run)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, bad, nil
}

// runOrchestration backs state.orchestrate and its short name.
func runOrchestration(c *RunnerContext) (any, error) {
	req := orchRequestFrom(c)
	if err := withPlan(c, &req); err != nil {
		return nil, err
	}
	return startOrchestration(c, "state.orchestrate", req)
}

// startOrchestration runs an orchestration for a runner call: to its end,
// or, for `async`, until it has started.
//
// The asynchronous form exists because the caller cannot otherwise learn
// the run's outcome. `orch run` waited for it on one request, and the
// operator client gives a request thirty seconds: a run that took longer
// -- a database initialisation, a data migration -- failed in the
// operator's terminal with "context deadline exceeded" while it carried
// on here, and its result went to nobody (issue 815). Making the client
// wait longer only moves the ceiling, and an interrupted wait still leaves
// the operator with no jid to look at.
//
// So the call answers as soon as the run is recorded, with its jid, and
// its own job -- the runner call's, in the job cache -- is answered when
// the run ends, with the outcome the synchronous call would have
// returned (laterReturn). The caller polls that job, as `run` polls a
// node job, in requests of the ordinary length. The job rather than
// `state.orch_show` because reading the job is held to the grant that
// started it (requestForJob): a role granted `state.orchestrate` alone --
// the handbook's `deployer` -- may read it, and would be refused
// `state.orch_show`.
//
// Anything that refuses the run before its first step -- a compile
// error, a plan that disagrees, a resume that may not be made -- is still
// this call's answer, because Orchestrate returns it before `started`.
func startOrchestration(c *RunnerContext, fun string, req OrchRequest) (any, error) {
	if !c.argBool("async") {
		run, err := c.Server.Orchestrate(c.Ctx, req)
		if err != nil {
			return nil, err
		}
		return orchOutcome(run)
	}

	type outcome struct {
		ret any
		err error
	}
	started := make(chan job.ID, 1)
	ended := make(chan outcome, 1)
	req.started = func(id job.ID) { started <- id }
	server := c.Server
	server.goBackground(func() {
		// The hub's lifetime rather than the request's, which ends with
		// this call's answer. Orchestrate does not stop on its context
		// today -- its steps live inside batchContext -- but one that did
		// would stop every asynchronous run the moment it was answered.
		background := *c
		background.Ctx = server.batchContext()
		ret, err := server.runGuarded(fun, func(*RunnerContext) (any, error) {
			run, err := server.Orchestrate(background.Ctx, req)
			if err != nil {
				return nil, err
			}
			return orchOutcome(run)
		}, &background)
		ended <- outcome{ret, err}
	})

	select {
	case id := <-started:
		now := value.NewMap(3)
		now.Set("jid", string(id))
		now.Set("sls", stringList(req.SLS))
		now.Set("state", string(OrchRunning))
		return &laterReturn{now: now, wait: func() (any, error) {
			o := <-ended
			return o.ret, o.err
		}}, nil
	case o := <-ended:
		return o.ret, o.err
	}
}

// orchOutcome is the shape every orchestration entry point returns.
//
// The run happened and it failed is a result rather than an error, but
// the caller's exit status has to reflect it — so the runner reports
// failure *and* carries the timeline, which is what the operator's next
// command needs in order to name a step to resume from.
func orchOutcome(run *OrchRun) (any, error) {
	out := orchJSON(run, true)
	if run.State == OrchFailed {
		return out, fmt.Errorf("orchestration %s failed; `orch show %s` has the timeline",
			run.JID, run.JID)
	}
	return out, nil
}

// orchRequestFrom reads the arguments common to the orchestration
// entry points.
// authorizeResume asks the policy again about a `state.orch_resume`, with
// the names of the run it picks up.
//
// The keywords are the two that change what the resume does, as the caller
// gave them: `pillar` when there is one and `test` when it is true.
// CallRunner's question had the caller's keywords as sent, and this one sees
// them only bound, with the defaults filled in; passing the bound `test:
// false` would refuse every resume under a `deny_kwargs: [test]` that the
// first question let through. The names are what this question is for, and
// the rest was judged there.
func (c *RunnerContext) authorizeResume(previous *OrchRun) error {
	kwarg := map[string]any{}
	if v, ok := c.Args.Get("pillar"); ok && v != nil {
		kwarg["pillar"] = v
	}
	req := policyRequestFor(c.Principal, "state.orch_resume", "", "", nil, kwarg, true)
	req.Test = c.argBool("test")
	req.Resumes = append([]string{}, previous.SLS...)
	// The environment the resumed run compiles from, which is the earlier
	// run's (issue 620).
	req.Env = previous.Env
	decision := c.Server.authorizeFor(req, c.OnBehalfOf)
	if !decision.Allowed {
		c.Server.warn("runner refused by policy",
			"principal", c.Principal, "on_behalf_of", actingFor(c.OnBehalfOf),
			"fun", "state.orch_resume", "resumes", previous.JID, "reason", decision.Reason)
		return &policyRefusal{reason: decision.Reason}
	}
	return nil
}

// withPlan reads the `plan` argument, when there is one, into the request.
// A plan that does not parse refuses the run here, before anything is
// compiled.
func withPlan(c *RunnerContext, req *OrchRequest) error {
	raw := c.arg("plan")
	if raw == "" {
		return nil
	}
	plan, err := orchplan.Parse([]byte(raw))
	if err != nil {
		return fmt.Errorf("the plan cannot be used: %w", err)
	}
	req.Plan = plan
	req.PlanDigest = orchplan.Digest([]byte(raw))
	return nil
}

func orchRequestFrom(c *RunnerContext) OrchRequest {
	req := OrchRequest{
		Principal:  c.Principal,
		OnBehalfOf: c.OnBehalfOf,
		SLS:        tagGlobs(c.arg("sls")),
		Env:        c.arg("env"),
		Test:       c.argBool("test"),
	}
	if raw, ok := c.Args.Get("pillar"); ok && raw != nil {
		if m, ok := raw.(*value.Map); ok {
			req.Pillar = m
		}
	}
	return req
}

// orchJSON renders a run. The steps are included for one run and left
// out of a listing, where the point is which runs there were.
func orchJSON(run *OrchRun, withSteps bool) *value.Map {
	out := value.NewMap(8)
	out.Set("jid", string(run.JID))
	out.Set("sls", stringList(run.SLS))
	if run.Env != "" {
		out.Set("env", run.Env)
	}
	if run.Principal != "" {
		out.Set("principal", run.Principal)
	}
	if run.OnBehalfOf != "" {
		out.Set("on_behalf_of", run.OnBehalfOf)
	}
	out.Set("started", run.Started.UTC().Format(time.RFC3339Nano))
	out.Set("duration_ms", run.DurationMS)
	out.Set("state", run.State)
	if run.ResumedFrom != "" {
		out.Set("resumed_from", run.ResumedFrom)
		out.Set("resumed_of", string(run.ResumedOf))
	}
	if run.PlanDigest != "" {
		out.Set("plan_digest", run.PlanDigest)
	}
	if !withSteps {
		out.Set("steps", int64(len(run.Steps)))
		return out
	}

	steps := make([]any, 0, len(run.Steps))
	for _, step := range run.Steps {
		steps = append(steps, orchStepJSON(step))
	}
	out.Set("steps", steps)
	return out
}

func orchStepJSON(step *OrchStep) *value.Map {
	out := value.NewMap(10)
	out.Set("id", step.ID)
	out.Set("fun", step.Fun)
	out.Set("order", int64(step.Order))
	if step.Pending {
		// No result yet, and none claimed: Succeeded is true of a nil
		// result, which is a predicted change, and a step still out on
		// the fleet has not been predicted to do anything.
		out.Set("result", nil)
		out.Set("pending", true)
	} else {
		out.Set("result", step.Succeeded())
	}
	if step.Skipped {
		out.Set("skipped", true)
	}
	if step.Comment != "" {
		out.Set("comment", step.Comment)
	}
	out.Set("duration_ms", step.DurationMS)
	if step.JID != "" {
		out.Set("job_jid", step.JID)
	}
	if step.Signed {
		out.Set("signed", true)
	}
	if len(step.Nodes) > 0 {
		out.Set("nodes", stringList(step.Nodes))
	}
	if len(step.Failed) > 0 {
		out.Set("failed", stringList(step.Failed))
	}
	if len(step.Missing) > 0 {
		out.Set("missing", stringList(step.Missing))
	}
	if len(step.Returns) > 0 {
		rets := value.NewMap(len(step.Returns))
		for _, node := range sortedReturnKeys(step.Returns) {
			decoded, err := value.DecodeJSON(step.Returns[node])
			if err != nil {
				decoded = string(step.Returns[node])
			}
			rets.Set(node, decoded)
		}
		out.Set("returns", rets)
	}
	return out
}

func sortedReturnKeys(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
