package runner

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/redact"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/state"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/template"
	"github.com/halostat/halostat/internal/value"
	"github.com/halostat/halostat/internal/yaml"
)

// The runner decides whether each chunk runs at all. Every rule in this
// file is one an operator relies on without thinking about it, and a
// mistake in any of them is a change made on a host that should not have
// been.

// probe records what actually ran, which is the only way to tell "skipped"
// from "ran and did nothing".
type probe struct {
	ran       []string
	runAs     []string
	umask     []string
	deadlines []time.Duration
	// What each mod_watch reaction saw, kept apart from the normal
	// function's so that a test can tell which of the two the options
	// reached.
	watchRunAs     []string
	watchUmask     []string
	watchDeadlines []time.Duration
}

// registries builds a state registry whose behaviour a test can script
// through the state's own arguments.
func registries(p *probe) (*states.Registry, *exec.Registry) {
	sr := states.NewRegistry()
	er := exec.NewRegistry()

	sig := func(module, function string) signature.Signature {
		return signature.Signature{
			Module: module, Function: function,
			Doc: "A scripted state, for exercising the runner.",
			Params: []signature.Param{
				{Name: "name", Type: signature.String},
				{Name: "changes", Type: signature.Bool, Default: false},
				// Keys for the changes, in place of "scripted": a state
				// such as host.present keys its changes by data.
				{Name: "changes_keys", Type: signature.List},
				{Name: "fail", Type: signature.Bool, Default: false},
				{Name: "watch_marker", Type: signature.String},
				{Name: "watch_fail", Type: signature.Bool, Default: false},
			},
			Mutates: true, TestMode: signature.TestReliable, Section: "test",
		}
	}

	run := func(c *exec.Context, args *value.Map) (states.Result, error) {
		name := states.Str(args, "name", "")
		// The per-state execution options are recorded so that a test can
		// assert they reached the module rather than stopping at the
		// unless and onlyif conditions.
		p.runAs = append(p.runAs, c.RunAs)
		p.umask = append(p.umask, c.Umask)
		// A per-state timeout reaches a module as a deadline on its
		// context, which is the only thing a module can act on.
		var remaining time.Duration
		if deadline, ok := c.Ctx.Deadline(); ok {
			remaining = time.Until(deadline)
		}
		p.deadlines = append(p.deadlines, remaining)
		// A test-mode invocation is recorded distinctly, because prereq
		// runs its target in test mode before deciding, and a trace that
		// hid that would look like the target ran twice.
		if c.Test {
			name += ":test"
		}
		p.ran = append(p.ran, name)
		if states.Bool(args, "fail", false) {
			return states.False("This state was scripted to fail."), nil
		}
		if !states.Bool(args, "changes", false) {
			return states.True("This state was scripted to change nothing."), nil
		}
		ch := value.MapOf("scripted", states.Change("before", "after"))
		if keys := states.Strings(args, "changes_keys"); len(keys) > 0 {
			ch = value.NewMap(len(keys))
			for _, k := range keys {
				ch.Set(k, states.Change("before", "after"))
			}
		}
		if c.Test {
			return states.WouldChange("This state would change something.", ch), nil
		}
		return states.Changed("This state changed something.", ch), nil
	}

	watch := func(c *exec.Context, args *value.Map) (states.Result, error) {
		p.ran = append(p.ran, states.Str(args, "name", "")+":mod_watch")
		p.watchRunAs = append(p.watchRunAs, c.RunAs)
		p.watchUmask = append(p.watchUmask, c.Umask)
		var remaining time.Duration
		if deadline, ok := c.Ctx.Deadline(); ok {
			remaining = time.Until(deadline)
		}
		p.watchDeadlines = append(p.watchDeadlines, remaining)
		if states.Bool(args, "watch_fail", false) {
			return states.False("The watch reaction was scripted to fail."), nil
		}
		return states.Changed("The watch reaction ran.",
			value.MapOf("reacted", states.Change(false, true))), nil
	}

	sr.Add(
		states.Module{Sig: sig("probe", "run"), Fn: run, ModWatch: watch},
		states.Module{Sig: sig("probe", "plain"), Fn: run},
		states.Module{Sig: func() signature.Signature {
			s := sig("probe", "privileged")
			s.Privileges = []string{"root"}
			return s
		}(), Fn: run},
		// A state that declares check_cmd owns it, the way file.managed
		// does, and the runner must not also run the generic form.
		states.Module{Sig: func() signature.Signature {
			s := sig("probe", "owns_check")
			s.Params = append(s.Params, signature.Param{Name: "check_cmd", Type: signature.Any})
			return s
		}(), Fn: run},
	)
	er.Add(exec.Module{
		Sig: signature.Signature{
			Module: "probe", Function: "answer",
			Doc:     "Return a scripted boolean, for exercising structured conditions.",
			Params:  []signature.Param{{Name: "value", Type: signature.Bool}},
			Section: "test",
		},
		Fn: func(c *exec.Context, args *value.Map) (any, error) {
			return states.Bool(args, "value", false), nil
		},
	})
	return sr, er
}

// compileAndRun compiles an SLS body and runs it, returning the result and
// what ran.
func compileAndRun(t *testing.T, sls string, opts ...func(*Runner)) (*RunResult, *probe) {
	t.Helper()
	p := &probe{}
	sr, er := registries(p)

	c := &state.Compiler{
		Loader:   memLoader{"base|web": sls},
		Registry: sr.Signatures(),
		Config:   state.Config{NodeID: "n", Grains: value.NewMap(0)},
	}
	compiled := c.CompileSLS([]string{"web"})
	if err := compiled.Err(); err != nil {
		t.Fatalf("compilation failed:\n%v", err)
	}

	r := &Runner{
		States: sr,
		Exec:   er,
		Ctx: &exec.Context{
			Ctx: context.Background(), Grains: value.NewMap(0),
			Pillar: value.NewMap(0), Config: value.NewMap(0),
			Runner: &exec.RecordingRunner{},
		},
		Sleep: func(time.Duration) {},
	}
	for _, o := range opts {
		o(r)
	}
	return r.Run(compiled.Low), p
}

type memLoader map[string]string

func (m memLoader) Source(env, sls string) ([]byte, string, error) {
	src, ok := m[env+"|"+sls]
	if !ok {
		return nil, "", state.ErrNotFound
	}
	return []byte(src), sls + ".sls", nil
}

func (m memLoader) Envs() []string { return []string{"base"} }

func (m memLoader) Templates(env string) template.Loader { return nil }

// resultFor finds one state's outcome by ID.
func resultFor(r *RunResult, id string) *StateResult {
	for _, res := range r.Results {
		if res.Chunk.ID == id {
			return res
		}
	}
	return nil
}

func ranContains(p *probe, name string) bool {
	for _, n := range p.ran {
		if n == name {
			return true
		}
	}
	return false
}

// ---- requisite gating ----

func TestRequireSkipsDependentsOfAFailure(t *testing.T) {
	out, p := compileAndRun(t, `
first:
  probe.run:
    - fail: true

second:
  probe.run:
    - require:
      - probe: first
`)
	if !resultFor(out, "first").Result.Failed() {
		t.Fatal("the first state should have failed")
	}
	second := resultFor(out, "second")
	if !second.Skipped || !second.Result.Failed() {
		t.Errorf("the dependent should be skipped and marked failed: %+v", second.Result)
	}
	// The comment names what failed, which is what an operator reads.
	if !strings.Contains(second.Result.Comment, "first") {
		t.Errorf("comment = %q", second.Result.Comment)
	}
	if ranContains(p, "second") {
		t.Error("the dependent ran despite its requisite failing")
	}
}

func TestRequireAnyNeedsOneSuccess(t *testing.T) {
	out, _ := compileAndRun(t, `
a:
  probe.run:
    - fail: true

b:
  probe.run: []

dependent:
  probe.run:
    - require_any:
      - probe: a
      - probe: b
`)
	if resultFor(out, "dependent").Skipped {
		t.Error("require_any should be satisfied by one success")
	}

	out, _ = compileAndRun(t, `
a:
  probe.run:
    - fail: true

b:
  probe.run:
    - fail: true

dependent:
  probe.run:
    - require_any:
      - probe: a
      - probe: b
`)
	if !resultFor(out, "dependent").Skipped {
		t.Error("require_any with no success should skip")
	}
}

func TestWatchRunsModWatchOnlyWhenTheTargetChanged(t *testing.T) {
	out, p := compileAndRun(t, `
source:
  probe.run:
    - changes: true

reactor:
  probe.run:
    - watch:
      - probe: source
`)
	if !ranContains(p, "reactor:mod_watch") {
		t.Errorf("the watch reaction did not run: %v", p.ran)
	}
	if ranContains(p, "reactor") {
		t.Errorf("the normal function ran instead of the reaction: %v", p.ran)
	}
	if !resultFor(out, "reactor").Result.HasChanges() {
		t.Error("the reaction reported no changes")
	}

	// No change in the target means the normal function, not the
	// reaction.
	_, p = compileAndRun(t, `
source:
  probe.run:
    - changes: false

reactor:
  probe.run:
    - watch:
      - probe: source
`)
	if ranContains(p, "reactor:mod_watch") {
		t.Errorf("the reaction ran without a change: %v", p.ran)
	}
	if !ranContains(p, "reactor") {
		t.Errorf("the normal function did not run: %v", p.ran)
	}
}

func TestOnChangesSkipsWithSuccess(t *testing.T) {
	// Not needing to run is not a fault: the skip is a success, so a
	// state that depends on it is not itself skipped.
	out, p := compileAndRun(t, `
quiet:
  probe.run:
    - changes: false

reacts:
  probe.run:
    - onchanges:
      - probe: quiet

after:
  probe.run:
    - require:
      - probe: reacts
`)
	reacts := resultFor(out, "reacts")
	if !reacts.Skipped {
		t.Error("onchanges with no change should skip")
	}
	if reacts.Result.Failed() {
		t.Error("an onchanges skip is a success, not a failure")
	}
	if !ranContains(p, "after") {
		t.Errorf("a state depending on the skipped one should still run: %v", p.ran)
	}
}

func TestOnChangesAllVersusAny(t *testing.T) {
	// onchanges needs every target to have changed; onchanges_any needs
	// one.
	body := `
changed:
  probe.run:
    - changes: true

quiet:
  probe.run:
    - changes: false

needs_all:
  probe.run:
    - onchanges:
      - probe: changed
      - probe: quiet

needs_any:
  probe.run:
    - onchanges_any:
      - probe: changed
      - probe: quiet
`
	out, _ := compileAndRun(t, body)
	if !resultFor(out, "needs_all").Skipped {
		t.Error("onchanges should skip when only one target changed")
	}
	if resultFor(out, "needs_any").Skipped {
		t.Error("onchanges_any should run when one target changed")
	}
}

func TestOnFailRunsOnlyOnFailure(t *testing.T) {
	out, p := compileAndRun(t, `
deploy:
  probe.run:
    - fail: true

rollback:
  probe.run:
    - onfail:
      - probe: deploy
`)
	if resultFor(out, "rollback").Skipped {
		t.Error("onfail should run when its target failed")
	}
	if !ranContains(p, "rollback") {
		t.Errorf("the rollback did not run: %v", p.ran)
	}

	// And is skipped, as a success, when nothing failed.
	out, p = compileAndRun(t, `
deploy:
  probe.run: []

rollback:
  probe.run:
    - onfail:
      - probe: deploy
`)
	r := resultFor(out, "rollback")
	if !r.Skipped || r.Result.Failed() {
		t.Errorf("onfail with no failure should skip as a success: %+v", r.Result)
	}
	if ranContains(p, "rollback") {
		t.Errorf("the rollback ran with nothing failed: %v", p.ran)
	}
}

func TestOnFailAllNeedsEveryTargetToFail(t *testing.T) {
	out, _ := compileAndRun(t, `
a:
  probe.run:
    - fail: true

b:
  probe.run: []

all_failed:
  probe.run:
    - onfail_all:
      - probe: a
      - probe: b

any_failed:
  probe.run:
    - onfail_any:
      - probe: a
      - probe: b
`)
	if !resultFor(out, "all_failed").Skipped {
		t.Error("onfail_all should skip when only one target failed")
	}
	if resultFor(out, "any_failed").Skipped {
		t.Error("onfail_any should run when one target failed")
	}
}

// TestPrereqRunsOnlyWhenTheTargetWouldChange is SPEC section 11.5: the
// target is run in test mode, its result discarded except for the changes
// prediction, and the prereq runs before it.
func TestPrereqRunsOnlyWhenTheTargetWouldChange(t *testing.T) {
	out, p := compileAndRun(t, `
target:
  probe.run:
    - changes: true

prep:
  probe.run:
    - prereq:
      - probe: target
`)
	if resultFor(out, "prep").Skipped {
		t.Error("prereq should run when its target would change")
	}
	// The target is probed in test mode first, which is how the decision
	// is made; then prep runs, and only then the target for real. That
	// ordering is what makes prereq different from require.
	want := []string{"target:test", "prep", "target"}
	if len(p.ran) != 3 {
		t.Fatalf("ran %v, want %v", p.ran, want)
	}
	for i := range want {
		if p.ran[i] != want[i] {
			t.Fatalf("ran %v, want %v", p.ran, want)
		}
	}

	// A target that would not change skips the prereq, as a success.
	out, p = compileAndRun(t, `
target:
  probe.run:
    - changes: false

prep:
  probe.run:
    - prereq:
      - probe: target
`)
	prep := resultFor(out, "prep")
	if !prep.Skipped || prep.Result.Failed() {
		t.Errorf("prereq with an unchanging target should skip as a success: %+v", prep.Result)
	}
	if ranContains(p, "prep") {
		t.Errorf("the prereq ran: %v", p.ran)
	}
	// The target was still probed in test mode, and then ran for real.
	if !ranContains(p, "target:test") || !ranContains(p, "target") {
		t.Errorf("ran %v", p.ran)
	}
}

func TestListenRunsAtTheEndOfTheRun(t *testing.T) {
	out, p := compileAndRun(t, `
source:
  probe.run:
    - changes: true

listener:
  probe.run:
    - listen:
      - probe: source

after_source:
  probe.run:
    - require:
      - probe: source
`)
	// The reaction is appended after everything else, which is what
	// distinguishes listen from watch.
	last := out.Results[len(out.Results)-1]
	if last.Chunk.ID != "listener" || !last.Result.HasChanges() {
		t.Errorf("the last result should be the listen reaction, got %s", last.Chunk.ID)
	}
	if !strings.Contains(last.Result.Comment, "end of the state run") {
		t.Errorf("comment = %q", last.Result.Comment)
	}
	if !ranContains(p, "listener:mod_watch") {
		t.Errorf("the listen reaction did not run: %v", p.ran)
	}
}

func TestListenDoesNotFireWithoutAChange(t *testing.T) {
	_, p := compileAndRun(t, `
source:
  probe.run:
    - changes: false

listener:
  probe.run:
    - listen:
      - probe: source
`)
	if ranContains(p, "listener:mod_watch") {
		t.Errorf("the listen reaction fired without a change: %v", p.ran)
	}
}

// A listen reaction runs with the chunk's own runas, umask and timeout,
// as a watch reaction does. It ran on the shared context, so a listened
// `cmd.run` with `runas: deploy` ran as root. DIVERGENCE 5.302.
func TestListenReactionGetsTheChunksExecutionOptions(t *testing.T) {
	for _, kind := range []string{"listen", "watch"} {
		_, p := compileAndRun(t, `
source:
  probe.run:
    - changes: true

listener:
  probe.run:
    - runas: deploy
    - umask: '077'
    - timeout: 30
    - `+kind+`:
      - probe: source
`)
		if len(p.watchRunAs) != 1 {
			t.Fatalf("%s: the reaction ran %d times: %v", kind, len(p.watchRunAs), p.ran)
		}
		if p.watchRunAs[0] != "deploy" {
			t.Errorf("%s: the reaction ran as %q, want deploy", kind, p.watchRunAs[0])
		}
		if p.watchUmask[0] != "077" {
			t.Errorf("%s: the reaction's umask was %q, want 077", kind, p.watchUmask[0])
		}
		if d := p.watchDeadlines[0]; d <= 0 || d > 30*time.Second {
			t.Errorf("%s: the reaction saw a deadline of %v, want one just under 30s", kind, d)
		}
	}
}

// A listen reaction honours the chunk's creates, unless and onlyif. The
// reproduction: a listener with `creates:` naming a directory that
// exists was skipped in the main pass and then ran its mod_watch at the
// end of the run regardless.
func TestListenReactionHonoursItsGates(t *testing.T) {
	dir := t.TempDir()
	gates := map[string]string{
		"creates": `
    - creates: ` + dir,
		"unless": `
    - unless:
        fun: probe.answer
        kwargs:
          value: true`,
		"onlyif": `
    - onlyif:
        fun: probe.answer
        kwargs:
          value: false`,
	}
	for name, gate := range gates {
		out, p := compileAndRun(t, `
source:
  probe.run:
    - changes: true

listener:
  probe.run:`+gate+`
    - listen:
      - probe: source
`)
		if ranContains(p, "listener:mod_watch") {
			t.Errorf("%s: the listen reaction ran past its gate: %v", name, p.ran)
		}
		last := out.Results[len(out.Results)-1]
		if last.Chunk.ID != "listener" || !last.Skipped || last.Result.Failed() {
			t.Errorf("%s: the reaction should be reported as skipped with success, got %s skipped=%v %q",
				name, last.Chunk.ID, last.Skipped, last.Result.Comment)
		}
	}

	// The control: the same listener with a gate that lets it through
	// still reacts, so the assertions above are not passing because
	// nothing ever fires.
	_, p := compileAndRun(t, `
source:
  probe.run:
    - changes: true

listener:
  probe.run:
    - creates: `+dir+`/absent
    - listen:
      - probe: source
`)
	if !ranContains(p, "listener:mod_watch") {
		t.Errorf("an open gate held the listen reaction: %v", p.ran)
	}
}

// A listen reaction is retried, as Salt's call() retries the listener's
// copy of the chunk.
func TestListenReactionIsRetried(t *testing.T) {
	_, p := compileAndRun(t, `
source:
  probe.run:
    - changes: true

listener:
  probe.run:
    - watch_fail: true
    - retry:
        attempts: 3
        interval: 1
    - listen:
      - probe: source
`)
	count := 0
	for _, n := range p.ran {
		if n == "listener:mod_watch" {
			count++
		}
	}
	if count != 3 {
		t.Errorf("the listen reaction ran %d times, want 3 attempts: %v", count, p.ran)
	}
}

// A listen reaction runs the chunk's generic check_cmd, as the main pass
// does.
func TestListenReactionRunsItsCheckCmd(t *testing.T) {
	rec := &exec.RecordingRunner{}
	_, p := compileAndRun(t, `
source:
  probe.run:
    - changes: true

listener:
  probe.run:
    - check_cmd: halostat-test-check
    - listen:
      - probe: source
`, func(r *Runner) { r.Ctx.Runner = rec })
	if !ranContains(p, "listener:mod_watch") {
		t.Fatalf("the listen reaction did not run: %v", p.ran)
	}
	checks := 0
	for _, c := range rec.RanCommands() {
		if strings.Contains(c, "halostat-test-check") {
			checks++
		}
	}
	// Once for the main pass and once for the reaction.
	if checks != 2 {
		t.Errorf("check_cmd ran %d times, want 2 (main pass and reaction): %v", checks, rec.RanCommands())
	}
}

// ---- the universal gates ----

func TestCreatesSkipsWhenThePathExists(t *testing.T) {
	dir := t.TempDir()
	out, p := compileAndRun(t, `
guarded:
  probe.run:
    - creates: `+dir+`
`)
	r := resultFor(out, "guarded")
	if !r.Skipped || r.Result.Failed() {
		t.Errorf("creates should skip as a success: %+v", r.Result)
	}
	if !strings.Contains(r.Result.Comment, "already exists") {
		t.Errorf("comment = %q", r.Result.Comment)
	}
	if ranContains(p, "guarded") {
		t.Errorf("the state ran: %v", p.ran)
	}

	// A path that is not there does not gate.
	_, p = compileAndRun(t, `
guarded:
  probe.run:
    - creates: `+dir+`/absent
`)
	if !ranContains(p, "guarded") {
		t.Errorf("the state should have run: %v", p.ran)
	}
}

func TestUnlessAndOnlyIfThroughAStructuredCondition(t *testing.T) {
	// The structured form avoids a shell entirely, which is why SPEC
	// section 11.7 prefers it.
	out, p := compileAndRun(t, `
skipped:
  probe.run:
    - unless:
        fun: probe.answer
        kwargs:
          value: true

runs:
  probe.run:
    - unless:
        fun: probe.answer
        kwargs:
          value: false

gated_out:
  probe.run:
    - onlyif:
        fun: probe.answer
        kwargs:
          value: false
`)
	if !resultFor(out, "skipped").Skipped {
		t.Error("a satisfied unless should skip")
	}
	if resultFor(out, "runs").Skipped {
		t.Error("an unsatisfied unless should not skip")
	}
	if !resultFor(out, "gated_out").Skipped {
		t.Error("an unmet onlyif should skip")
	}
	if ranContains(p, "skipped") || ranContains(p, "gated_out") {
		t.Errorf("a gated state ran: %v", p.ran)
	}
}

func TestConditionErrorsFailRatherThanGuess(t *testing.T) {
	out, _ := compileAndRun(t, `
bad:
  probe.run:
    - unless:
        fun: nosuch.function
`)
	r := resultFor(out, "bad")
	if !r.Result.Failed() {
		t.Error("a condition that cannot be evaluated must fail the state, not be assumed")
	}
	if !strings.Contains(r.Result.Comment, "could not be evaluated") {
		t.Errorf("comment = %q", r.Result.Comment)
	}
}

// ---- retry, check_cmd, failhard ----

func TestRetryStopsWhenTheStateSucceeds(t *testing.T) {
	// The scripted state always fails, so the retry runs its full budget
	// and the count is observable.
	_, p := compileAndRun(t, `
flaky:
  probe.run:
    - fail: true
    - retry:
        attempts: 3
        interval: 1
`)
	count := 0
	for _, n := range p.ran {
		if n == "flaky" {
			count++
		}
	}
	if count != 3 {
		t.Errorf("the state ran %d times, want 3 attempts", count)
	}

	// A state that succeeds first time is not retried.
	_, p = compileAndRun(t, `
fine:
  probe.run:
    - retry:
        attempts: 3
`)
	count = 0
	for _, n := range p.ran {
		if n == "fine" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("a succeeding state ran %d times, want 1", count)
	}
}

func TestFailHardStopsTheRun(t *testing.T) {
	out, p := compileAndRun(t, `
first:
  probe.run:
    - fail: true
    - failhard: true

second:
  probe.run: []

third:
  probe.run: []
`)
	if !out.Aborted || out.AbortedBy != "first" {
		t.Errorf("the run should have aborted on first: aborted=%v by=%q", out.Aborted, out.AbortedBy)
	}
	if ranContains(p, "second") || ranContains(p, "third") {
		t.Errorf("states ran after failhard: %v", p.ran)
	}
	// The unattempted states are still reported, saying why.
	second := resultFor(out, "second")
	if second == nil || !strings.Contains(second.Result.Comment, "aborted by failhard") {
		t.Errorf("second = %+v", second)
	}
}

func TestGlobalFailHardAppliesWithoutAPerStateOption(t *testing.T) {
	out, _ := compileAndRun(t, `
first:
  probe.run:
    - fail: true

second:
  probe.run: []
`, func(r *Runner) { r.FailHard = true })
	if !out.Aborted {
		t.Error("the global failhard setting was not applied")
	}
}

func TestPerStateFailHardOverridesTheGlobalSetting(t *testing.T) {
	out, p := compileAndRun(t, `
first:
  probe.run:
    - fail: true
    - failhard: false

second:
  probe.run: []
`, func(r *Runner) { r.FailHard = true })
	if out.Aborted {
		t.Error("failhard: false should override the global setting")
	}
	if !ranContains(p, "second") {
		t.Errorf("the run stopped anyway: %v", p.ran)
	}
}

// ---- results and the return schema ----

func TestRetCodeSemantics(t *testing.T) {
	// SPEC section 11.4: 0 all succeeded with changes, 1 one or more
	// failed, 2 succeeded with no changes required.
	out, _ := compileAndRun(t, "a:\n  probe.run:\n    - changes: true\n")
	if out.RetCode() != 0 {
		t.Errorf("changed run = %d, want 0", out.RetCode())
	}
	out, _ = compileAndRun(t, "a:\n  probe.run: []\n")
	if out.RetCode() != 2 {
		t.Errorf("unchanged run = %d, want 2", out.RetCode())
	}
	out, _ = compileAndRun(t, "a:\n  probe.run:\n    - fail: true\n")
	if out.RetCode() != 1 {
		t.Errorf("failed run = %d, want 1", out.RetCode())
	}
}

func TestReturnSchemaShape(t *testing.T) {
	out, _ := compileAndRun(t, "nginx:\n  probe.run:\n    - changes: true\n")
	returns := out.Returns()
	if returns.Len() != 1 {
		t.Fatalf("returns = %d", returns.Len())
	}
	// The key format is Salt's, and it is load-bearing.
	key := "probe_|-nginx_|-nginx_|-run"
	entry, ok := returns.Get(key)
	if !ok {
		t.Fatalf("the return key is not %q: %v", key, returns.StringKeys())
	}
	m := entry.(*value.Map)
	for _, field := range []string{"__id__", "__sls__", "__run_num__", "name", "result", "changes", "comment", "duration", "start_time", "warnings"} {
		if !m.Has(field) {
			t.Errorf("the return is missing %q", field)
		}
	}
	if got, _ := m.Get("result"); got != true {
		t.Errorf("result = %#v", got)
	}
}

func TestTestModeResultSurvivesAsNull(t *testing.T) {
	// A nil result is test mode's "would change" and must not collapse to
	// false in the return, or a dashboard reads it as a failure.
	p := &probe{}
	sr, er := registries(p)
	c := &state.Compiler{
		Loader:   memLoader{"base|web": "a:\n  probe.run:\n    - changes: true\n"},
		Registry: sr.Signatures(),
		Config:   state.Config{NodeID: "n", Grains: value.NewMap(0)},
	}
	compiled := c.CompileSLS([]string{"web"})
	r := &Runner{
		States: sr, Exec: er,
		Ctx: &exec.Context{
			Ctx: context.Background(), Grains: value.NewMap(0),
			Pillar: value.NewMap(0), Config: value.NewMap(0), Test: true,
		},
		Sleep: func(time.Duration) {},
	}
	out := r.Run(compiled.Low)
	entry, _ := out.Returns().Get("probe_|-a_|-a_|-run")
	got, _ := entry.(*value.Map).Get("result")
	if got != nil {
		t.Errorf("result = %#v, want null", got)
	}
	if s := out.Summarise(); s.WouldHave != 1 {
		t.Errorf("summary = %+v, want one would-change", s)
	}
}

func TestSummaryAndNestedRendering(t *testing.T) {
	out, _ := compileAndRun(t, `
changed:
  probe.run:
    - changes: true

failed:
  probe.run:
    - fail: true

skipped:
  probe.run:
    - onchanges:
      - probe: failed
`)
	s := out.Summarise()
	if s.Total != 3 || s.Failed != 1 || s.Changed != 1 {
		t.Errorf("summary = %+v", s)
	}
	line := s.String()
	for _, want := range []string{"Succeeded", "Failed", "Total", "Duration"} {
		if !strings.Contains(line, want) {
			t.Errorf("summary line is missing %q: %s", want, line)
		}
	}

	nested := out.Nested(false)
	for _, want := range []string{"ID: changed", "Function: probe.run", "Result:", "Comment:", "Changes:", "Summary"} {
		if !strings.Contains(nested, want) {
			t.Errorf("nested output is missing %q:\n%s", want, nested)
		}
	}
}

func TestEnvelopeCarriesTheJobFields(t *testing.T) {
	out, _ := compileAndRun(t, "a:\n  probe.run:\n    - changes: true\n")
	env := out.Envelope(JobReturn{
		JID: "20260820T101010000000", NodeID: "web1.prod",
		Fun: "state.apply", FunArgs: []string{"web"},
		StartTime: time.Now(),
	})
	for _, field := range []string{"jid", "id", "fun", "fun_args", "success", "retcode", "return", "out", "start_time", "duration_ms", "node_version", "schema"} {
		if !env.Has(field) {
			t.Errorf("the envelope is missing %q", field)
		}
	}
	if got, _ := env.Get("schema"); got != "halite.ret/1" {
		t.Errorf("schema = %#v", got)
	}
	if got, _ := env.Get("success"); got != true {
		t.Errorf("success = %#v", got)
	}
}

func TestProgressIsReportedForEveryChunk(t *testing.T) {
	var seen []string
	compileAndRun(t, "a:\n  probe.run: []\nb:\n  probe.run: []\n", func(r *Runner) {
		r.Progress = func(ch *state.Chunk, i, total int) {
			seen = append(seen, ch.ID)
			if total != 2 {
				t.Errorf("total = %d", total)
			}
		}
	})
	if len(seen) != 2 || seen[0] != "a" {
		t.Errorf("progress = %v", seen)
	}
}

func TestAStateThatErrorsIsReportedNotPanicked(t *testing.T) {
	// A module that returns an error becomes a failed state with the
	// error in its comment, rather than taking the run down.
	sr := states.NewRegistry()
	sr.Add(states.Module{
		Sig: signature.Signature{
			Module: "boom", Function: "now", Doc: "Always errors.",
			Params:  []signature.Param{{Name: "name", Type: signature.String}},
			Mutates: true, Section: "test",
		},
		Fn: func(c *exec.Context, args *value.Map) (states.Result, error) {
			return states.Result{}, context.DeadlineExceeded
		},
	})
	c := &state.Compiler{
		Loader:   memLoader{"base|web": "a:\n  boom.now: []\n"},
		Registry: sr.Signatures(),
		Config:   state.Config{NodeID: "n", Grains: value.NewMap(0)},
	}
	compiled := c.CompileSLS([]string{"web"})
	r := &Runner{
		States: sr, Exec: exec.NewRegistry(),
		Ctx:   &exec.Context{Ctx: context.Background(), Grains: value.NewMap(0), Pillar: value.NewMap(0)},
		Sleep: func(time.Duration) {},
	}
	out := r.Run(compiled.Low)
	res := resultFor(out, "a")
	if !res.Result.Failed() || !strings.Contains(res.Result.Comment, "raised an error") {
		t.Errorf("result = %+v", res.Result)
	}
}

func TestEmptyRun(t *testing.T) {
	r := &Runner{States: states.NewRegistry(), Exec: exec.NewRegistry(),
		Ctx: &exec.Context{Ctx: context.Background()}}
	out := r.Run(nil)
	if out.Failed() || out.Changed() {
		t.Error("an empty run should be neither failed nor changed")
	}
	if out.RetCode() != 2 {
		t.Errorf("an empty run should exit 2, got %d", out.RetCode())
	}
}

// SPEC section 11.7 lists runas and umask as per-state options. They were
// applied to a state's unless and onlyif conditions but not to the state
// itself, which is the wrong half: a cmd.run asking for umask 077 wrote a
// world-readable file and reported success.
//
// The probe module declares neither, which is the point: a per-state
// option is available on any state, so it must not require the module to
// have a parameter of the same name.
func TestPerStateExecutionOptionsReachTheModule(t *testing.T) {
	_, p := compileAndRun(t, `
masked:
  probe.run:
    - umask: '077'
    - runas: someone

bare:
  probe.run: []
`)
	if len(p.ran) != 2 {
		t.Fatalf("ran = %v", p.ran)
	}
	// The states run in declaration order, so index 0 is the masked one.
	if p.umask[0] != "077" {
		t.Errorf("umask reached the module as %q, want 077", p.umask[0])
	}
	if p.runAs[0] != "someone" {
		t.Errorf("runas reached the module as %q, want someone", p.runAs[0])
	}
	// A state that asked for neither must not inherit its neighbour's,
	// which is what sharing one context between chunks would do.
	if p.umask[1] != "" || p.runAs[1] != "" {
		t.Errorf("a state with no options saw umask %q and runas %q", p.umask[1], p.runAs[1])
	}
}

func TestPerStateTimeoutReachesTheModule(t *testing.T) {
	// `timeout` was parsed into the chunk's options, stripped from the
	// arguments, and then read by nothing, so a state declaring one ran
	// unbounded while its tree said otherwise.
	_, p := compileAndRun(t, `
bounded:
  probe.run:
    - timeout: 30
`)
	if len(p.deadlines) != 1 {
		t.Fatalf("the state ran %d times", len(p.deadlines))
	}
	if p.deadlines[0] <= 0 || p.deadlines[0] > 30*time.Second {
		t.Errorf("the module saw a deadline of %v, want one just under 30s", p.deadlines[0])
	}

	// A state without one is not bounded, so a long-running command is
	// not killed by a default nobody asked for.
	_, p = compileAndRun(t, `
unbounded:
  probe.run: []
`)
	if p.deadlines[0] != 0 {
		t.Errorf("a state with no timeout saw a deadline of %v", p.deadlines[0])
	}
}

func TestPerStateTimeoutBoundsEachAttempt(t *testing.T) {
	// Salt's timeout bounds one attempt. A deadline shared across the
	// retry loop would give the last attempt almost none of it.
	_, p := compileAndRun(t, `
flaky:
  probe.run:
    - fail: true
    - timeout: 30
    - retry:
        attempts: 3
        interval: 1
`)
	if len(p.deadlines) != 3 {
		t.Fatalf("the state ran %d times, want 3", len(p.deadlines))
	}
	for i, d := range p.deadlines {
		if d <= 29*time.Second {
			t.Errorf("attempt %d saw %v; each attempt gets the full timeout", i+1, d)
		}
	}
}

// TestSummaryAddsUp pins the invariant an operator relies on without
// being told: the counts on the summary line account for the run exactly
// once. Succeeded, Would change, and Failed partition it; Changed and
// Skipped cut across them and must not be printed as though they were
// buckets of their own.
func TestSummaryAddsUp(t *testing.T) {
	out, _ := compileAndRun(t, `
plain:
  probe.run: []

changes_something:
  probe.run:
    - changes: true

fails:
  probe.run:
    - fail: true

held_back:
  probe.run:
    - onchanges:
      - probe: plain
`)
	s := out.Summarise()
	if s.Succeeded+s.WouldHave+s.Failed != s.Total {
		t.Errorf("succeeded %d + would change %d + failed %d = %d, but the run had %d states",
			s.Succeeded, s.WouldHave, s.Failed, s.Succeeded+s.WouldHave+s.Failed, s.Total)
	}
	if s.Total != 4 {
		t.Errorf("total = %d, want 4", s.Total)
	}
	if s.Failed != 1 || s.Changed != 1 || s.Skipped != 1 {
		t.Errorf("failed=%d changed=%d skipped=%d; want 1 of each", s.Failed, s.Changed, s.Skipped)
	}

	// The line says what the skipped states are rather than listing them
	// beside the counts, where a reader adding them up gets more states
	// than ran.
	line := s.String()
	if !strings.Contains(line, "Total: 4 (1 held back") {
		t.Errorf("the summary line does not place the skipped count against the total: %q", line)
	}
	for _, sum := range []string{"Skipped: 1"} {
		if strings.Contains(line, sum) {
			t.Errorf("%q reads as a bucket of its own: %q", sum, line)
		}
	}
}

// TestStateReturnIsScrubbed. A state that puts a secret in its own name
// puts it in the comment, and the comment is where an operator is most
// likely to meet a decrypted pillar value: `cmd.run` with a bearer token
// in the command is a real shape in a real tree.
//
// The scrub is on the rendered output rather than each field, so a line
// added to the renderer later is covered without anyone remembering.
func TestStateReturnIsScrubbed(t *testing.T) {
	secrets := redact.New()
	secrets.Add("s3cret-bearer-token")

	out, _ := compileAndRun(t, `
leaky:
  probe.run:
    - name: 'curl -H "Authorization: Bearer s3cret-bearer-token"' 
    - changes: true
`)
	out.Secrets = secrets

	nested := out.Nested(false)
	if strings.Contains(nested, "s3cret-bearer-token") {
		t.Errorf("the secret reached the nested output:\n%s", nested)
	}
	if !strings.Contains(nested, redact.Placeholder) {
		t.Errorf("nothing was substituted:\n%s", nested)
	}
	// The rest of the report has to survive, or the redactor has made
	// the run unreadable instead of safe.
	if !strings.Contains(nested, "Authorization: Bearer") || !strings.Contains(nested, "leaky") {
		t.Errorf("the report was mangled:\n%s", nested)
	}

	// And the structured return, which is what a returner ships.
	returns := out.Returns()
	rendered := yaml.Encode(returns, yaml.EncodeOptions{})
	if strings.Contains(rendered, "s3cret-bearer-token") {
		t.Errorf("the secret reached the structured return: %s", rendered)
	}

	// The results themselves are untouched, because onchanges and prereq
	// compare changes and two secrets both becoming asterisks would make
	// two different states look alike.
	if !strings.Contains(out.Results[0].Result.Name, "s3cret-bearer-token") {
		t.Error("the result itself should be intact for the requisite logic")
	}

	// With no secrets, nothing changes.
	out.Secrets = nil
	if !strings.Contains(out.Nested(false), "s3cret-bearer-token") {
		t.Error("a run with no secrets should render as it always did")
	}
}

// TestPrivilegeNoteExplainsAFailure. A mutating function that declares
// root and fails while the process is not root has almost certainly
// failed for that reason, and the tool it shelled out to will have said
// something about permissions rather than about privilege. The
// declaration exists; saying what it means at the moment it matters is
// the whole of its value.
func TestPrivilegeNoteExplainsAFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root, which is the case this is not about")
	}
	out, _ := compileAndRun(t, `
needs_root:
  probe.privileged:
    - fail: true

no_privilege_declared:
  probe.run:
    - fail: true

succeeds:
  probe.privileged: []
`)
	byID := map[string]string{}
	for _, res := range out.Results {
		byID[res.Chunk.ID] = res.Result.Comment
	}
	if !strings.Contains(byID["needs_root"], "needs root") {
		t.Errorf("a failure of a root-declaring state should say so: %q", byID["needs_root"])
	}
	if strings.Contains(byID["no_privilege_declared"], "needs root") {
		t.Errorf("a state declaring nothing should get no note: %q", byID["no_privilege_declared"])
	}
	// A success is not explained away: the note is about a failure.
	if strings.Contains(byID["succeeds"], "needs root") {
		t.Errorf("a succeeding state should get no note: %q", byID["succeeds"])
	}
}

// A credential inside a `source:` URL is not a pillar value, so the
// secret set never holds it — and on a hub with no encrypted pillar the
// set is nil or empty, which is exactly when a scrub that shortcuts on
// an empty set does nothing at all. The state's own name carries the
// URL into the return key, the `name` field, the job cache and the logs.
func TestCredentialsInAURLAreScrubbedWithNoKnownSecrets(t *testing.T) {
	const url = "https://deploy:hunter2sekrit@artifacts.example.com/vmop/agent.tgz"
	sls := "'" + url + "':\n  probe.run:\n    - fail: true\n"

	for _, tc := range []struct {
		name string
		set  *redact.Set
	}{
		{"nil set", nil},
		{"empty set", redact.New()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _ := compileAndRun(t, sls)
			out.Secrets = tc.set

			returns := out.Returns()
			for _, key := range returns.StringKeys() {
				if strings.Contains(key, "hunter2sekrit") {
					t.Errorf("the return key carries the credential: %q", key)
				}
			}
			entry, ok := returns.Get(returns.StringKeys()[0])
			if !ok {
				t.Fatalf("no return: %v", returns.StringKeys())
			}
			name, _ := entry.(*value.Map).Get("name")
			if s, _ := name.(string); strings.Contains(s, "hunter2sekrit") {
				t.Errorf("the `name` field carries the credential: %q", s)
			}
			// The host is what makes the diagnostic worth printing, and
			// it must survive.
			if s, _ := name.(string); !strings.Contains(s, "artifacts.example.com") {
				t.Errorf("the diagnostic was lost: %q", s)
			}

			// Both renderers: the local one works from the chunks, the
			// wire one from the return schema, and an operator sees
			// whichever their command reached for.
			if got := out.Nested(false); strings.Contains(got, "hunter2sekrit") {
				t.Errorf("Nested printed the credential:\n%s", got)
			}
			if got := Highstate("n", returns, tc.set); strings.Contains(got, "hunter2sekrit") {
				t.Errorf("Highstate printed the credential:\n%s", got)
			}
		})
	}
}

// The hub renders a node's return with `Highstate(node, m, nil)`: the
// map came off the wire, and the hub has no secret set for another
// machine's pillar. A scrub that skips on a nil set prints whatever the
// node sent, which is the whole argument for redacting at the sink —
// this renderer must not depend on the sender having done it.
func TestHighstateScrubsURLsOffTheWire(t *testing.T) {
	const url = "https://deploy:hunter2sekrit@artifacts.example.com/vmop/agent.tgz"
	returns := value.NewMap(1)
	returns.Set("file_|-agent_|-/opt/agent.tgz_|-managed", value.MapOf(
		"__id__", "agent",
		"__run_num__", int64(0),
		"name", "/opt/agent.tgz",
		"result", false,
		"comment", "Source file "+url+" could not be fetched",
		"changes", value.NewMap(0),
	))

	got := Highstate("n", returns, nil)
	if strings.Contains(got, "hunter2sekrit") {
		t.Errorf("the credential reached the operator's terminal:\n%s", got)
	}
	if !strings.Contains(got, "artifacts.example.com") {
		t.Errorf("the diagnostic was lost:\n%s", got)
	}
}

// Salt has two different `check_cmd`s and says so in its own
// documentation. The generic one is a requisite: it runs the command
// verbatim after the state and lets the exit code decide the result.
// `file.managed`'s is a parameter of the state: it writes what it is
// about to install to a temporary file and hands *that* to the command,
// so a file that fails its check is never installed.
//
// `salt/state.py` tells them apart by asking whether the state function
// declares a `check_cmd` parameter, and runs the generic form only when
// it does not. This build ran the generic form for everything, so
// `check_cmd: /usr/sbin/visudo -c -f` reached the shell with no
// filename appended -- and visudo exits 1 when `-f` has no argument.
func TestTheGenericCheckCmdSkipsAStateThatOwnsIt(t *testing.T) {
	// Every command this runner is handed fails, so whether the state
	// fails says whether the generic check_cmd ran at all.
	failing := func(r *Runner) {
		ctx := *r.Ctx
		ctx.Runner = &exec.RecordingRunner{Default: exec.Result{Code: 1}}
		r.Ctx = &ctx
	}

	// `probe.plain` declares no check_cmd, so the generic form runs and
	// its exit code decides the result.
	out, _ := compileAndRun(t, "a:\n  probe.plain:\n    - check_cmd: 'false'\n", failing)
	if !out.Failed() {
		t.Error("the generic check_cmd did not decide the result for a state that does not own it")
	}

	// `probe.owns_check` declares one, so the runner leaves it to the
	// state -- which here does nothing with it. The same failing
	// command must not touch the result.
	out, _ = compileAndRun(t, "a:\n  probe.owns_check:\n    - check_cmd: 'false'\n", failing)
	if out.Failed() {
		t.Errorf("the generic check_cmd ran for a state that owns it: %v", out.Results[0].Result.Comment)
	}
}

// And the option reaches the state, which is how a state that owns it
// can do anything with it at all.
func TestCheckCmdReachesTheStateThatOwnsIt(t *testing.T) {
	var seen []string
	sr, er := registries(&probe{})
	sr.Add(states.Module{
		Sig: signature.Signature{
			Module: "probe", Function: "records_check",
			Doc: "Records the check_cmd it was given.",
			Params: []signature.Param{
				{Name: "name", Type: signature.String},
				{Name: "check_cmd", Type: signature.Any},
			},
			Mutates: true, TestMode: signature.TestReliable, Section: "test",
		},
		Fn: func(c *exec.Context, _ *value.Map) (states.Result, error) {
			seen = append(seen, c.CheckCmd...)
			return states.True("noted"), nil
		},
	})

	c := &state.Compiler{
		Loader:   memLoader{"base|web": "a:\n  probe.records_check:\n    - check_cmd: /usr/sbin/visudo -c -f\n"},
		Registry: sr.Signatures(),
		Config:   state.Config{NodeID: "n", Grains: value.NewMap(0)},
	}
	compiled := c.CompileSLS([]string{"web"})
	if err := compiled.Err(); err != nil {
		t.Fatalf("compilation failed:\n%v", err)
	}
	r := &Runner{
		States: sr, Exec: er,
		Ctx: &exec.Context{
			Ctx: context.Background(), Grains: value.NewMap(0),
			Pillar: value.NewMap(0), Config: value.NewMap(0),
			Runner: &exec.RecordingRunner{},
		},
		Sleep: func(time.Duration) {},
	}
	r.Run(compiled.Low)

	if len(seen) != 1 || seen[0] != "/usr/sbin/visudo -c -f" {
		t.Errorf("the state saw %v", seen)
	}
}

// The schema of a return is not data. Once the redactor was actually
// seeded it began replacing the fields an operator reads a diagnostic
// by: against the estate's tree, 20 state IDs and function names came
// back as `file.**********`, because a node's pillar holds ordinary
// words and the floor is six characters.
func TestTheReturnSchemaSurvivesRedaction(t *testing.T) {
	out, _ := compileAndRun(t, "nginx_config:\n  probe.run:\n    - changes: true\n")
	// A pillar value that is also an ordinary word, which is the whole
	// shape of the problem.
	out.Secrets = redact.New()
	out.Secrets.Add("nginx_config")
	out.Secrets.Add("probe")

	returns := out.Returns()
	key := returns.StringKeys()[0]
	if key != "probe_|-nginx_config_|-nginx_config_|-run" {
		t.Errorf("the return key lost its schema: %q", key)
	}
	entry, _ := returns.Get(key)
	m := entry.(*value.Map)
	if id, _ := m.Get("__id__"); id != "nginx_config" {
		t.Errorf("__id__ = %v", id)
	}

	if got := out.Nested(false); !strings.Contains(got, "ID: nginx_config") ||
		!strings.Contains(got, "Function: probe.run") {
		t.Errorf("Nested lost the identifiers:\n%s", got)
	}
	if got := Highstate("n", returns, out.Secrets); !strings.Contains(got, "ID: nginx_config") ||
		!strings.Contains(got, "Function: probe.run") {
		t.Errorf("Highstate lost the identifiers:\n%s", got)
	}
}

// And `name` is not schema. For a `cmd.run` it is the command, so it
// stays scrubbed even though it sits beside the fields that do not.
func TestTheStatesNameIsStillScrubbed(t *testing.T) {
	out, _ := compileAndRun(t,
		"run_it:\n  probe.run:\n    - name: a-secret-command-line\n    - changes: true\n")
	out.Secrets = redact.New()
	out.Secrets.Add("a-secret-command-line")

	returns := out.Returns()
	key := returns.StringKeys()[0]
	if strings.Contains(key, "a-secret-command-line") {
		t.Errorf("the name reached the key: %q", key)
	}
	if !strings.Contains(key, "run_it") || !strings.HasSuffix(key, "_|-run") {
		t.Errorf("the key lost its schema while hiding the name: %q", key)
	}
	entry, _ := returns.Get(key)
	if name, _ := entry.(*value.Map).Get("name"); name != redact.Placeholder {
		t.Errorf("name = %v, want it scrubbed", name)
	}
	if got := out.Nested(false); strings.Contains(got, "a-secret-command-line") {
		t.Errorf("Nested printed the name:\n%s", got)
	}
}

// A dry run does not run the generic check_cmd, and says it did not.
//
// Two defects in one. The command is the operator's and may do anything,
// which is the rule `file.managed` states beside its own check and this
// path did not honour. And the generic form runs *after* the state to
// validate what is now on disk — so under test mode, where nothing was
// written, it validated the state the operator was asking to change: a
// `check_cmd: nginx -t` on the configuration being deployed *because* the
// running one is broken reported the dry run as a failure. A dry run
// saying a state would fail when it would have succeeded is the one
// answer it must not give.
func TestADryRunDoesNotRunTheGenericCheckCmd(t *testing.T) {
	var ran []string
	recordAndFail := func(r *Runner) {
		ctx := *r.Ctx
		ctx.Test = true
		ctx.Runner = runnerFunc(func(cmd exec.Command) (exec.Result, error) {
			ran = append(ran, cmd.Argv[0])
			// Exactly the case that matters: the check fails, because
			// the machine is still in the state the operator asked to
			// change.
			return exec.Result{Code: 1}, nil
		})
		r.Ctx = &ctx
	}

	out, _ := compileAndRun(t, "a:\n  probe.plain:\n    - check_cmd: 'nginx -t'\n", recordAndFail)

	for _, cmd := range ran {
		if strings.Contains(cmd, "nginx") {
			t.Errorf("the check_cmd ran during a dry run: %q", cmd)
		}
	}
	if out.Failed() {
		t.Errorf("a dry run reported a failure from a check it should not have run: %v",
			out.Results[0].Result.Comment)
	}
	// And it says so, because a clean `--test` would otherwise read as
	// the operator's check having passed.
	if c := out.Results[0].Result.Comment; !strings.Contains(c, "check_cmd was not run") {
		t.Errorf("the result does not say the check was skipped: %q", c)
	}
}

// runnerFunc adapts a function to exec.CommandRunner.
type runnerFunc func(exec.Command) (exec.Result, error)

func (f runnerFunc) Run(_ context.Context, cmd exec.Command) (exec.Result, error) { return f(cmd) }

// The node's rendering of its own run is Salt's highstate output under
// the host `local`, as `salt-call --local` prints it, and says what Salt
// says. That it is the same text Salt's own outputter makes from the
// same return is TestHighstateMatchesSalt in internal/saltdiff, which
// needs Salt; this holds the shape where Salt is absent.
//
// The node printed `Result: succeeded`, `failed` and `would change`,
// and a one-line summary of its own (DIVERGENCE 5.244, 5.245).
func TestTheNodeAndTheHubRenderAStateAlike(t *testing.T) {
	sls := `
ok:
  probe.run:
    - changes: true
failed:
  probe.run:
    - fail: true
held:
  probe.run:
    - onchanges:
      - probe: failed
`
	for _, test := range []bool{false, true} {
		out, _ := compileAndRun(t, sls, func(r *Runner) { r.Ctx.Test = test })
		local := out.Nested(false)
		if local != Highstate("local", out.Returns(), nil) {
			t.Errorf("test=%v: Nested is not Highstate(\"local\", Returns()):\n%s", test, local)
		}
		if !strings.HasPrefix(local, "local:\n----------\n          ID: ok\n") {
			t.Errorf("test=%v: the output does not open as salt-call's does:\n%s", test, local)
		}
		for _, banned := range []string{"Result: succeeded", "Result: failed", "Result: would change", "Would change:"} {
			if strings.Contains(local, banned) {
				t.Errorf("test=%v: the node printed %q, which Salt does not:\n%s", test, banned, local)
			}
		}
		want := []string{"Result: True", "Result: False", "\nSummary for local\n", "Total states run:", "Total run time:"}
		if test {
			// Test mode's None counts as succeeded, with unchanged=N
			// beside it, as Salt counts it.
			want = []string{"Result: None", "(unchanged=1"}
		}
		for _, w := range want {
			if !strings.Contains(local, w) {
				t.Errorf("test=%v: no %q in:\n%s", test, w, local)
			}
		}
	}
}

func TestDurationsAndStartTimesAreWrittenAsSaltWritesThem(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want string
	}{
		{293725 * time.Nanosecond, "0.293"}, // whole microseconds, not rounded
		{12 * time.Millisecond, "12.0"},     // str(12.0)
		{1500 * time.Microsecond, "1.5"},
		{0, "0.0"},
	} {
		if got := pyFloat(saltDuration(c.d)); got != c.want {
			t.Errorf("%v renders as %q, want %q", c.d, got, c.want)
		}
	}
	at := time.Date(2026, 10, 8, 9, 4, 37, 992071000, time.UTC)
	if got := saltStartTime(at); got != "09:04:37.992071" {
		t.Errorf("start_time = %q", got)
	}
	// time().isoformat() leaves a zero fraction off.
	if got := saltStartTime(at.Truncate(time.Second)); got != "09:04:37" {
		t.Errorf("a whole-second start_time = %q, want 09:04:37", got)
	}
}

// A secret used as a key in a state's changes is masked like one in a
// value. host.present keys its changes by the address and file.managed by
// the path, and a key was never scrubbed: on the estate an address printed
// in full in the changes while the same value was masked in the comment.
// Two secrets that scrub to the same text keep two entries. DIVERGENCE
// 5.252.
func TestASecretUsedAsAKeyInChangesIsScrubbed(t *testing.T) {
	secrets := redact.New()
	secrets.Add("s3cret-host-key")
	secrets.Add("other-s3cret-key")

	out, _ := compileAndRun(t, `
keyed:
  probe.run:
    - changes: true
    - changes_keys:
        - s3cret-host-key
        - other-s3cret-key
        - plain.example
`)
	out.Secrets = secrets

	nested := out.Nested(false)
	rendered := yaml.Encode(out.Returns(), yaml.EncodeOptions{})
	for name, text := range map[string]string{"nested output": nested, "structured return": rendered} {
		for _, secret := range []string{"s3cret-host-key", "other-s3cret-key"} {
			if strings.Contains(text, secret) {
				t.Errorf("a secret used as a changes key reached the %s:\n%s", name, text)
			}
		}
		if !strings.Contains(text, "plain.example") {
			t.Errorf("a plain changes key was lost from the %s:\n%s", name, text)
		}
	}
	if !strings.Contains(rendered, redact.Placeholder+" (2)") {
		t.Errorf("two secret keys collapsed into one entry:\n%s", rendered)
	}

	// The result itself keeps its keys, for the requisites that compare
	// changes.
	if _, ok := out.Results[0].Result.Changes.Get("s3cret-host-key"); !ok {
		t.Error("the result's own changes should be intact for the requisite logic")
	}
}
