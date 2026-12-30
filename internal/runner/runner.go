// Package runner executes a compiled low state.
//
// The compiler decided what runs and in what order. This package decides
// whether each chunk runs at all — requisite gating, the universal
// unless/onlyif/creates gates, the prereq two-phase run — and carries the
// result forward so the next chunk can see it.
package runner

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/redact"
	"github.com/halostat/halostat/internal/state"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/tracing"
	"github.com/halostat/halostat/internal/value"
)

// StateResult is one chunk's outcome.
type StateResult struct {
	Chunk  *state.Chunk
	Result states.Result
	// RunNum is the position in the run, which the return schema exposes
	// as __run_num__.
	RunNum    int
	StartTime time.Time
	Duration  time.Duration
	// Skipped marks a chunk a requisite or a gate held back.
	Skipped bool
}

// RunResult is the whole run.
type RunResult struct {
	Results []*StateResult
	// Aborted records that failhard stopped the run early.
	Aborted bool
	// AbortedBy names the chunk that triggered failhard.
	AbortedBy string
	Started   time.Time
	Duration  time.Duration
	// Secrets scrubs known values out of the rendered return. It sits
	// here rather than at each call site because a state's own comment
	// is where an operator is most likely to meet a decrypted pillar
	// value — `cmd.run` with a token in its name puts the token in the
	// comment — and a caller choosing an output format must not be able
	// to choose past the redactor. SPEC section 26.1.
	//
	// The results themselves are left intact: `onchanges` and `prereq`
	// compare changes, and two different secrets both becoming
	// asterisks would make two different states look alike.
	Secrets *redact.Set
}

// Failed reports whether any state failed.
func (r *RunResult) Failed() bool {
	for _, res := range r.Results {
		if res.Result.Failed() {
			return true
		}
	}
	return false
}

// Changed reports whether any state made changes.
func (r *RunResult) Changed() bool {
	for _, res := range r.Results {
		if res.Result.HasChanges() {
			return true
		}
	}
	return false
}

// RetCode is the process exit status of SPEC section 11.4: 0 all
// succeeded, 1 one or more failed, 2 succeeded with no changes required.
func (r *RunResult) RetCode() int {
	switch {
	case r.Failed():
		return 1
	case !r.Changed():
		return 2
	default:
		return 0
	}
}

// Runner executes a low state.
type Runner struct {
	States *states.Registry
	Exec   *exec.Registry
	// Ctx is the module context. Test is read from it.
	Ctx *exec.Context
	// FailHard aborts the run on the first failure when no per-state
	// option says otherwise.
	FailHard bool
	// Progress is called before each chunk runs, for a live display.
	Progress func(chunk *state.Chunk, index, total int)
	// Seed presents chunks that already ran, by chunk ID, with the
	// result to show a requisite that points back at one. A seeded
	// chunk is not executed again.
	//
	// It is what resuming a run needs: one that picks up at step four
	// must see steps one to three as they finished, or every requisite
	// pointing back at them refuses and the resumed run does nothing.
	Seed map[string]states.Result
	// OnResult is called each time a chunk has its result -- run,
	// seeded, skipped by a requisite or passed over by an abort -- with
	// every result so far, in order, on the goroutine running the chunks
	// and before the next one starts.
	//
	// It is how an orchestration keeps its record current while it runs
	// (DIVERGENCE 5.707): the record was written at the start and at the
	// end, so a hub that died between the two left one naming no steps,
	// and a resume of it ran every step before the resume point again.
	// Every result rather than only the ones that ran, because a record
	// written while a later step is in flight has to name the seeded and
	// skipped steps before it too; which of them are worth a write is the
	// caller's to decide.
	OnResult func(sofar []*StateResult)
	// Tracer records SPEC 26.3's span per state. Nil is off, and a nil
	// tracer hands out nil spans whose methods do nothing, so nothing
	// below branches on whether tracing is configured.
	Tracer *tracing.Tracer
	// Now is the clock, overridable for a test.
	Now func() time.Time
	// Sleep is how a retry waits, overridable for a test.
	Sleep func(time.Duration)
}

// Run executes the ordered chunks.
func (r *Runner) Run(chunks []*state.Chunk) *RunResult {
	if r.Now == nil {
		r.Now = time.Now
	}
	if r.Sleep == nil {
		r.Sleep = time.Sleep
	}

	out := &RunResult{Started: r.Now()}
	byIndex := make(map[*state.Chunk]*StateResult, len(chunks))

	// A requisite names a chunk by its position in the compiled slice, so
	// the lookup is by index into the same slice.
	results := make([]*StateResult, len(chunks))

	for i, ch := range chunks {
		if r.Progress != nil {
			r.Progress(ch, i, len(chunks))
		}

		sr := &StateResult{Chunk: ch, RunNum: len(out.Results), StartTime: r.Now()}
		results[i] = sr
		byIndex[ch] = sr

		if out.Aborted {
			sr.Skipped = true
			sr.Result = states.False(fmt.Sprintf(
				"This state was not attempted: the run was aborted by failhard on %s.", out.AbortedBy))
			out.Results = append(out.Results, sr)
			r.resulted(out)
			continue
		}

		if seeded, already := r.Seed[ch.ID]; already {
			// Skipped, because it was not run *in this run*, and a
			// resumed run that reported step one as freshly succeeded
			// would be claiming work it did not do.
			sr.Skipped = true
			sr.Result = seeded
			out.Results = append(out.Results, sr)
			r.resulted(out)
			continue
		}

		decision := r.evaluateRequisites(ch, chunks, results)
		if decision.skip {
			sr.Skipped = true
			sr.Result = decision.result
			sr.Duration = r.Now().Sub(sr.StartTime)
			out.Results = append(out.Results, sr)
			r.resulted(out)
			continue
		}

		sr.Result, sr.Skipped = r.runChunk(ch, decision.reaction)
		sr.Duration = r.Now().Sub(sr.StartTime)
		out.Results = append(out.Results, sr)
		r.resulted(out)
		if sr.Skipped {
			continue
		}

		if sr.Result.Failed() && r.failHardFor(ch) {
			out.Aborted = true
			out.AbortedBy = ch.ID
		}
	}

	r.runListeners(chunks, results, out)
	out.Duration = r.Now().Sub(out.Started)
	return out
}

func (r *Runner) resulted(out *RunResult) {
	if r.OnResult != nil {
		r.OnResult(out.Results)
	}
}

// decision is what requisite evaluation concluded about one chunk.
type decision struct {
	skip   bool
	result states.Result
	// reaction is set when a watch requisite saw changes, so the
	// module's mod_watch reaction runs in place of its normal function.
	reaction reaction
}

// reaction is what made a chunk's call a reaction rather than its own
// run; the zero value is its own run. See exec.Context.Reaction.
type reaction struct {
	kind         string
	watchChanged []string
}

// evaluateRequisites applies every requisite kind's gating rule.
func (r *Runner) evaluateRequisites(ch *state.Chunk, chunks []*state.Chunk, results []*StateResult) decision {
	var (
		sawOnChanges, onChangesSatisfied bool
		sawOnFail, onFailSatisfied       bool
		watchFired                       bool
		watchChanged                     []string
	)

	for _, req := range ch.Reqs {
		targets := req.Resolved
		if len(targets) == 0 {
			continue
		}

		switch req.Kind {
		case state.Require, state.Watch:
			for _, idx := range targets {
				res := results[idx]
				if res == nil {
					continue
				}
				if res.Result.Failed() {
					return decision{skip: true, result: states.False(fmt.Sprintf(
						"This state was skipped because %s failed.", describe(chunks[idx])))}
				}
			}
			if req.Kind == state.Watch {
				for _, idx := range targets {
					if changed(idx, results) {
						watchFired = true
						watchChanged = append(watchChanged, chunks[idx].State+": "+chunks[idx].ID)
					}
				}
			}

		case state.RequireAny, state.WatchAny:
			if !anySucceeded(targets, results) {
				return decision{skip: true, result: states.False(fmt.Sprintf(
					"This state was skipped because none of %s succeeded.", describeAll(chunks, targets)))}
			}
			if req.Kind == state.WatchAny && anyChanged(targets, results) {
				watchFired = true
			}

		case state.OnChanges:
			sawOnChanges = true
			if allChanged(targets, results) {
				onChangesSatisfied = true
			}

		case state.OnChangesAny:
			sawOnChanges = true
			if anyChanged(targets, results) {
				onChangesSatisfied = true
			}

		case state.OnFail:
			sawOnFail = true
			if anyFailed(targets, results) {
				onFailSatisfied = true
			}

		case state.OnFailAny:
			sawOnFail = true
			if anyFailed(targets, results) {
				onFailSatisfied = true
			}

		case state.OnFailAll:
			sawOnFail = true
			if allFailed(targets, results) {
				onFailSatisfied = true
			}

		case state.Prereq:
			// The target is run in test mode only, and its result is
			// discarded except for the changes prediction. SPEC 11.5.
			if !r.prereqWouldChange(chunks, targets) {
				return decision{skip: true, result: states.True(fmt.Sprintf(
					"This state was skipped because %s would make no changes.", describeAll(chunks, targets)))}
			}

		case state.Listen, state.Use:
			// listen runs at the end of the run; use was applied at
			// compile time.
		}
	}

	// onchanges and onfail skip with a success rather than a failure,
	// because not needing to run is not a fault.
	if sawOnChanges && !onChangesSatisfied {
		return decision{skip: true, result: states.True(
			"This state was skipped because none of its onchanges requisites reported changes.")}
	}
	if sawOnFail && !onFailSatisfied {
		return decision{skip: true, result: states.True(
			"This state was skipped because none of its onfail requisites failed.")}
	}
	if !watchFired {
		return decision{}
	}
	return decision{reaction: reaction{kind: exec.ReactionWatch, watchChanged: watchChanged}}
}

// prereqWouldChange runs a prereq target in test mode and reports whether
// it predicted changes. The result is discarded, which is why the run is
// safe: nothing is applied.
func (r *Runner) prereqWouldChange(chunks []*state.Chunk, targets []int) bool {
	for _, idx := range targets {
		target := chunks[idx]
		testCtx := *r.Ctx
		testCtx.Test = true
		res, err := r.States.Call(&testCtx, target.Func(), target.Args)
		if err != nil {
			// A prereq target that will not even evaluate is treated as
			// "would change", so the dependent state still runs and the
			// real failure surfaces where it belongs.
			return true
		}
		if res.Result == nil || res.HasChanges() {
			return true
		}
	}
	return false
}

// evaluateGates applies the universal unless, onlyif, and creates options.
func (r *Runner) evaluateGates(ch *state.Chunk) (states.Result, bool) {
	for _, path := range ch.Opts.Creates {
		if fileExists(path) {
			return states.True(fmt.Sprintf("This state was skipped because %s already exists.", path)), true
		}
	}
	for _, cond := range ch.Opts.Unless {
		ok, err := r.evalCondition(ch, cond)
		if err != nil {
			return states.False(fmt.Sprintf("The unless condition could not be evaluated: %v", err)), true
		}
		if ok {
			return states.True("This state was skipped because its unless condition was met."), true
		}
	}
	if len(ch.Opts.OnlyIf) > 0 {
		for _, cond := range ch.Opts.OnlyIf {
			ok, err := r.evalCondition(ch, cond)
			if err != nil {
				return states.False(fmt.Sprintf("The onlyif condition could not be evaluated: %v", err)), true
			}
			if !ok {
				return states.True("This state was skipped because its onlyif condition was not met."), true
			}
		}
	}
	return states.Result{}, false
}

// evalCondition evaluates one unless or onlyif entry.
//
// The structured form is preferred and the string form is retained for
// compatibility, because the string form means a shell. SPEC section 11.7.
func (r *Runner) evalCondition(ch *state.Chunk, cond any) (bool, error) {
	switch t := cond.(type) {
	case string:
		res, err := r.Ctx.Run(exec.Command{
			Argv:           []string{t},
			Shell:          true,
			RunAs:          ch.Opts.RunAs,
			Umask:          ch.Opts.Umask,
			IgnoreExitCode: true,
		})
		if err != nil {
			return false, err
		}
		return res.Code == 0, nil

	case *value.Map:
		fnName := value.KeyString(mustGet(t, "fun"))
		if fnName == "" {
			return false, fmt.Errorf("a structured condition needs a `fun` naming a module function")
		}
		callArgs := value.NewMap(4)
		if kw, ok := t.Get("kwargs"); ok {
			if m, ok := kw.(*value.Map); ok {
				for _, e := range m.Entries() {
					callArgs.SetAt(e.Key, e.Val, e.KeyPos, e.ValPos)
				}
			}
		}
		var positional []any
		if a, ok := t.Get("args"); ok {
			if list, ok := a.([]any); ok {
				positional = list
			}
		}
		out, err := r.Exec.CallPositional(r.Ctx, fnName, positional, callArgs)
		if err != nil {
			return false, err
		}
		return value.Truthy(out), nil

	case bool:
		return t, nil
	}
	return false, fmt.Errorf("a condition must be a command string, a list, or a `{fun: ...}` mapping, found %s",
		value.TypeName(cond))
}

// chunkContext is the module context with the chunk's per-state execution
// options bound to it.
func (r *Runner) chunkContext(ch *state.Chunk) *exec.Context {
	// Always a copy, never the shared context. A module that writes to
	// the one it is given would otherwise change it for every state
	// after it -- which is how a `--test` job once put a node into test
	// mode permanently.
	c := *r.Ctx
	c.StateID = ch.ID
	c.RunAs = ch.Opts.RunAs
	c.Umask = ch.Opts.Umask
	c.CheckCmd = ch.Opts.CheckCmd
	return &c
}

func mustGet(m *value.Map, key string) any {
	v, _ := m.Get(key)
	return v
}

// runChunk is how a chunk runs once its requisites have let it: its own
// gates (`creates`, `unless`, `onlyif`) first, and then execute, which
// binds its runas and umask, bounds each attempt by its timeout, retries
// it and runs its check_cmd. It reports held when a gate skipped it.
//
// It is the one path for the main pass, a watch reaction and a listen
// reaction alike, and that is the point of it. The listen reaction had a
// path of its own -- `CallWatch` on the shared context -- and so ran with
// none of the above: a listened `cmd.run` with `runas: deploy` ran as
// root, an `onlyif: nginx -t` fired unguarded, and a state skipped in the
// main pass by `creates:` ran its mod_watch at the end anyway. Salt's
// call_listen copies the whole low chunk, drops only the requisite keys,
// and sends it through call(), which applies all of them. DIVERGENCE 5.302.
func (r *Runner) runChunk(ch *state.Chunk, react reaction) (res states.Result, held bool) {
	if gate, held := r.evaluateGates(ch); held {
		return gate, true
	}
	return r.execute(ch, react), false
}

// execute runs one chunk, applying the retry loop and the check_cmd.
func (r *Runner) execute(ch *state.Chunk, react reaction) states.Result {
	// SPEC 26.3's span per state, under the job's.
	//
	// Started here rather than in Run's loop so that it covers what
	// actually ran: a chunk skipped by a requisite or held by an
	// `unless` did no work, and a trace in which every declaration in a
	// highstate appears as a span is one where the four that ran are
	// hidden among the four hundred that did not.
	//
	// The retry loop is inside it deliberately. A state that succeeded
	// on its third attempt took as long as all three attempts, and that
	// is the duration an operator is looking for.
	span := r.Tracer.StartSpan(tracing.ParentFrom(r.Ctx.Ctx), "state "+ch.Func(), tracing.KindInternal)
	defer span.End()
	span.SetAttr("halostat.state.id", ch.ID)
	span.SetAttr("halostat.state.fun", ch.Func())
	if ch.Name != "" {
		span.SetAttr("halostat.state.name", ch.Name)
	}

	// The chunk's own runas and umask apply to every command the state
	// runs, not only to its unless and onlyif conditions. SPEC section
	// 11.7 lists both as per-state options, and an option that governs
	// the conditions but not the state itself is the wrong half.
	base := r.chunkContext(ch)
	base.Reaction, base.WatchChanged = react.kind, react.watchChanged
	call := func() (states.Result, error) {
		ctx := base
		// A per-state `timeout` bounds each attempt, not the retry loop
		// as a whole, which is how Salt reads it. It was parsed into the
		// options and then read by nothing, so a state carrying one ran
		// unbounded.
		if ch.Opts.Timeout > 0 {
			bounded := *base
			var cancel context.CancelFunc
			bounded.Ctx, cancel = context.WithTimeout(base.Ctx, ch.Opts.Timeout)
			defer cancel()
			ctx = &bounded
		}
		if react.kind != "" {
			return r.States.CallWatch(ctx, ch.Func(), ch.Args)
		}
		return r.States.Call(ctx, ch.Func(), ch.Args)
	}

	res, err := call()
	if err != nil {
		res = states.False(fmt.Sprintf("The state raised an error: %v", err))
	}
	res = r.notePrivilege(ch, res)

	if retry := ch.Opts.Retry; retry != nil {
		for attempt := 1; attempt < retry.Attempts; attempt++ {
			if res.Succeeded() == retry.Until {
				break
			}
			wait := retry.Interval + splay(retry.Splay)
			r.Sleep(wait)
			res, err = call()
			if err != nil {
				res = states.False(fmt.Sprintf("The state raised an error: %v", err))
			}
		}
	}

	// A state that owns `check_cmd` has already run it, against the
	// contents it was about to install rather than against whatever is
	// on disk afterwards. Running the generic form as well would run
	// the operator's command a second time, with no filename, which is
	// the defect this replaced: `check_cmd: /usr/sbin/visudo -c -f`
	// became a bare `visudo -c -f`, and visudo exits 1 when `-f` has no
	// argument. See DIVERGENCE 5.108.
	if len(ch.Opts.CheckCmd) > 0 && res.Succeeded() && !r.States.OwnsCheckCmd(ch.Func()) {
		res = r.checkCmdResult(ch, res)
	}
	if res.Name == "" {
		res.Name = ch.Name
	}
	// Changed, not merely succeeded: "which states actually did
	// something" is the question a highstate trace is opened to answer,
	// and a run in which everything converged is a run of spans that all
	// look the same without it.
	span.SetAttr("halostat.state.changed", res.Changes != nil && res.Changes.Len() > 0)
	if res.Failed() {
		span.SetStatus(tracing.StatusError, firstLine(res.Comment))
	} else {
		span.SetStatus(tracing.StatusOk, "")
	}
	return res
}

// firstLine keeps a span's status message to one line.
//
// A state's comment can be a paragraph -- a diff, a package manager's
// output -- and a collector that indexes the message field is not the
// place to put one.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// applyCheckCmd runs the check_cmd commands and lets them decide the
// result.
// checkCmdResult runs the generic `check_cmd`, or says why it did not.
//
// Not under `--test`, for the reason `file.managed` states beside its own
// check and this path did not honour: the command is the operator's and
// may do anything, and a run that promised to change nothing must not run
// it. SPEC section 11.6.
//
// It was worse than a dry run that acts. The generic form runs *after* the
// state, to validate what is now on disk -- and under test mode nothing
// was written, so the command validated the state the operator was asking
// to change. A `check_cmd: nginx -t` on the configuration you are
// deploying *because* the running one is broken reported the dry run as a
// failure; so did a `visudo -c -f` on a file that does not exist yet. The
// dry run said the state would fail when it would have succeeded, which is
// the one answer a dry run must not give.
//
// The result says the check was skipped rather than staying silent about
// it: an operator reading a clean `--test` would otherwise take it as
// their check_cmd having passed.
func (r *Runner) checkCmdResult(ch *state.Chunk, res states.Result) states.Result {
	if r.Ctx.Test {
		res.Comment = strings.TrimRight(res.Comment, " \n") +
			"\nIts check_cmd was not run: this was a test run, and the check validates what "
		if len(ch.Opts.CheckCmd) == 1 {
			res.Comment += "would have been written."
		} else {
			res.Comment += "would have been written (" +
				strconv.Itoa(len(ch.Opts.CheckCmd)) + " commands)."
		}
		return res
	}
	return r.applyCheckCmd(ch, res)
}

func (r *Runner) applyCheckCmd(ch *state.Chunk, res states.Result) states.Result {
	for _, cmd := range ch.Opts.CheckCmd {
		out, err := r.Ctx.Run(exec.Command{
			Argv:           []string{cmd},
			Shell:          true,
			RunAs:          ch.Opts.RunAs,
			Umask:          ch.Opts.Umask,
			IgnoreExitCode: true,
		})
		if err != nil {
			return states.False(fmt.Sprintf("The check_cmd %q could not be run: %v", cmd, err))
		}
		if out.Code != 0 {
			failed := states.False(fmt.Sprintf("The check_cmd %q failed with exit status %d.", cmd, out.Code))
			failed.Changes = res.Changes
			return failed
		}
	}
	return res
}

// runListeners runs the `listen` reactions at the end of the run, which is
// what distinguishes listen from watch.
func (r *Runner) runListeners(chunks []*state.Chunk, results []*StateResult, out *RunResult) {
	if out.Aborted {
		return
	}
	for i, ch := range chunks {
		var fire bool
		for _, req := range ch.Reqs {
			if req.Kind != state.Listen {
				continue
			}
			if anyChanged(req.Resolved, results) {
				fire = true
			}
		}
		if !fire {
			continue
		}
		sr := &StateResult{Chunk: ch, RunNum: len(out.Results), StartTime: r.Now()}
		// Through runChunk, as a watch reaction runs, so that the
		// reaction has the chunk's gates, account, umask, timeout, retry
		// and check_cmd. The requisites are not evaluated again: they
		// were the main pass's, and Salt drops them from the listener's
		// copy of the chunk for the same reason.
		res, held := r.runChunk(ch, reaction{kind: exec.ReactionListen})
		if res.Name == "" {
			res.Name = ch.Name
		}
		res.Comment = "Listening reaction, run at the end of the state run. " + res.Comment
		sr.Result = res
		sr.Skipped = held
		sr.Duration = r.Now().Sub(sr.StartTime)
		out.Results = append(out.Results, sr)
		r.resulted(out)
		_ = i
	}
}

func (r *Runner) failHardFor(ch *state.Chunk) bool {
	if ch.Opts.FailHard != nil {
		return *ch.Opts.FailHard
	}
	return r.FailHard
}

// ---- requisite predicates ----

func anyChanged(targets []int, results []*StateResult) bool {
	for _, idx := range targets {
		if changed(idx, results) {
			return true
		}
	}
	return false
}

func changed(idx int, results []*StateResult) bool {
	return idx < len(results) && results[idx] != nil && results[idx].Result.HasChanges()
}

func allChanged(targets []int, results []*StateResult) bool {
	if len(targets) == 0 {
		return false
	}
	for _, idx := range targets {
		if idx >= len(results) || results[idx] == nil || !results[idx].Result.HasChanges() {
			return false
		}
	}
	return true
}

func anySucceeded(targets []int, results []*StateResult) bool {
	for _, idx := range targets {
		if idx < len(results) && results[idx] != nil && results[idx].Result.Succeeded() && !results[idx].Skipped {
			return true
		}
	}
	return false
}

func anyFailed(targets []int, results []*StateResult) bool {
	for _, idx := range targets {
		if idx < len(results) && results[idx] != nil && results[idx].Result.Failed() {
			return true
		}
	}
	return false
}

func allFailed(targets []int, results []*StateResult) bool {
	if len(targets) == 0 {
		return false
	}
	for _, idx := range targets {
		if idx >= len(results) || results[idx] == nil || !results[idx].Result.Failed() {
			return false
		}
	}
	return true
}

func describe(ch *state.Chunk) string {
	return fmt.Sprintf("%s (%s)", ch.ID, ch.Func())
}

func describeAll(chunks []*state.Chunk, targets []int) string {
	parts := make([]string, 0, len(targets))
	for _, idx := range targets {
		if idx < len(chunks) {
			parts = append(parts, describe(chunks[idx]))
		}
	}
	return strings.Join(parts, ", ")
}

// notePrivilege appends what a declared privilege accounts for.
//
// A mutating function that declares `root` and fails while the process
// is not root has almost certainly failed for that reason, and the tool
// it shelled out to will have said something about permissions rather
// than about privilege. The declaration exists; saying what it means at
// the moment it matters is the whole of its value.
func (r *Runner) notePrivilege(ch *state.Chunk, res states.Result) states.Result {
	if !res.Failed() || r.States == nil {
		return res
	}
	sig, ok := r.States.Signatures().Lookup(ch.Func())
	if !ok {
		return res
	}
	if note := sig.PrivilegeNote(os.Geteuid()); note != "" {
		res.Comment += note
	}
	return res
}
