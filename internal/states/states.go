// Package states is the state module surface.
//
// The test-mode contract of SPEC section 11.6 is a first-class part of it,
// not a suggestion: in test mode a function must make no change, return a
// nil result when it would change something, populate changes with the
// predicted change, and populate comment with a human sentence.
// Conformance is enforced by the shared harness in this package. Salt has
// no such harness, which is why test=True in Salt is unreliable for a
// nontrivial fraction of modules.
//
// This used to say the harness is one "which every state module must
// pass", which was an intention rather than a fact: eighteen of a hundred
// and thirty-two functions had a case, and nothing said which the rest
// were. The harness *applies* the state, twice, for real -- that is how
// idempotence becomes observable, and it is also the limit, because a case
// can only exist for a function whose whole effect lands inside a
// directory the test owns. `pkg.installed` and `service.running` would
// apply to the machine running the suite.
//
// So the obligation is written down instead of asserted:
// `internal/builtin`'s `unconformed` table holds every function without a
// case and why, and a new state function with neither a case nor an entry
// fails. Thirty-five of the hundred and thirty-two have a case and
// ninety-seven are listed there, all of them needing either the node's own
// roots or a machine nobody minds breaking.
//
// Not every state has work to do. `cmd.wait` and `module.wait` act only
// when a watch requisite fires, and the `test.*` fakes report a fixed
// answer, so for them idempotence is free and the contract is that the
// answer does not depend on the mode -- which is what
// `Conformance.Unchanging` checks. DIVERGENCE 5.157.
package states

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/value"
)

// Result is what a state function returns.
//
// Result is a pointer so that the third state a run can be in has a
// representation: true succeeded, false failed, and nil means "test mode,
// and this would have changed something".
type Result struct {
	Name     string
	Result   *bool
	Changes  *value.Map
	Comment  string
	Warnings []string
}

// True marks a success.
func True(comment string) Result {
	t := true
	return Result{Result: &t, Comment: comment, Changes: value.NewMap(0)}
}

// False marks a failure.
func False(comment string) Result {
	f := false
	return Result{Result: &f, Comment: comment, Changes: value.NewMap(0)}
}

// Changed marks a success that made changes.
func Changed(comment string, changes *value.Map) Result {
	t := true
	if changes == nil {
		changes = value.NewMap(0)
	}
	return Result{Result: &t, Comment: comment, Changes: changes}
}

// WouldChange is the test-mode return: no change was made, and this is
// what would have changed.
func WouldChange(comment string, changes *value.Map) Result {
	if changes == nil {
		changes = value.NewMap(0)
	}
	return Result{Result: nil, Comment: comment, Changes: changes}
}

// Change builds the {old, new} pair Salt's changes mapping uses.
func Change(old, new any) *value.Map {
	return value.MapOf("old", old, "new", new)
}

// HasChanges reports whether the result carries any change.
func (r Result) HasChanges() bool { return r.Changes != nil && r.Changes.Len() > 0 }

// Succeeded reports whether the result is a success. A nil result, which
// is test mode's "would change", counts as a success for the purpose of
// requisites, because the state did not fail.
func (r Result) Succeeded() bool { return r.Result == nil || *r.Result }

// Failed reports whether the result is an explicit failure.
func (r Result) Failed() bool { return r.Result != nil && !*r.Result }

// ResultString renders the result the way an operator reads it.
func (r Result) ResultString() string {
	switch {
	case r.Result == nil:
		return "would change"
	case *r.Result:
		return "succeeded"
	default:
		return "failed"
	}
}

// Func is one state function.
type Func func(c *exec.Context, args *value.Map) (Result, error)

// Module is a state function together with its signature and, where the
// module supports `watch`, its mod_watch reaction.
type Module struct {
	Sig signature.Signature
	Fn  Func
	// ModWatch runs when a watch requisite fires, in place of the normal
	// function. A module without one falls back to running normally,
	// which is what Salt does.
	ModWatch Func
}

// Registry holds the state modules a build ships.
type Registry struct {
	fns  map[string]Module
	sigs *signature.Registry
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{fns: map[string]Module{}, sigs: signature.NewRegistry()}
}

// Add registers state modules.
//
// Registering the same name twice panics, for the reason the execution
// registry does: it is a build-time mistake, and a silent overwrite
// leaves a function under a name whose signature is not its own.
func (r *Registry) Add(mods ...Module) {
	for _, m := range mods {
		name := m.Sig.Name()
		if _, dup := r.fns[name]; dup {
			panic("states: " + name + " is registered twice")
		}
		r.fns[name] = m
		r.sigs.Add(m.Sig)
	}
}

// Signatures exposes the signature registry, which the state compiler
// validates against.
func (r *Registry) Signatures() *signature.Registry { return r.sigs }

// Lookup finds a state module function.
func (r *Registry) Lookup(name string) (Module, bool) {
	m, ok := r.fns[name]
	return m, ok
}

// Has reports whether a function is registered.
func (r *Registry) Has(name string) bool { _, ok := r.fns[name]; return ok }

// Names lists every state function, sorted.
func (r *Registry) Names() []string { return r.sigs.Names() }

// Modules lists the distinct state module names.
func (r *Registry) Modules() []string { return r.sigs.Modules() }

// Call binds arguments and invokes the function.
func (r *Registry) Call(c *exec.Context, name string, args *value.Map) (Result, error) {
	m, ok := r.fns[name]
	if !ok {
		return Result{}, fmt.Errorf("%q is not a state function this build ships", name)
	}
	if err := m.Sig.CheckPlatform(); err != nil {
		return Result{}, err
	}
	bound, errs := m.Sig.Bind(nil, args)
	if len(errs) > 0 {
		msgs := make([]string, len(errs))
		for i, e := range errs {
			msgs[i] = e.Error()
		}
		return Result{}, fmt.Errorf("%s: %s", name, strings.Join(msgs, "; "))
	}
	return m.Fn(c, bound)
}

// CallWatch invokes a module's mod_watch reaction, falling back to the
// normal function when the module has none.
func (r *Registry) CallWatch(c *exec.Context, name string, args *value.Map) (Result, error) {
	m, ok := r.fns[name]
	if !ok {
		return Result{}, fmt.Errorf("%q is not a state function this build ships", name)
	}
	if err := m.Sig.CheckPlatform(); err != nil {
		return Result{}, err
	}
	fn := m.ModWatch
	if fn == nil {
		fn = m.Fn
	}
	bound, errs := m.Sig.Bind(nil, args)
	if len(errs) > 0 {
		msgs := make([]string, len(errs))
		for i, e := range errs {
			msgs[i] = e.Error()
		}
		return Result{}, fmt.Errorf("%s: %s", name, strings.Join(msgs, "; "))
	}
	return fn(c, bound)
}

// SupportsWatch reports whether a module defines a mod_watch reaction, so
// that a `watch` on a module without one can be reported rather than
// silently behaving as `require`.
// OwnsCheckCmd reports whether a state handles `check_cmd` itself
// rather than leaving it to the runner.
//
// The test is Salt's: `salt/state.py` asks whether the state function
// has a `check_cmd` parameter, and runs the generic form only when it
// does not. The two forms are genuinely different, and Salt's own
// documentation says so -- the generic one runs the command verbatim
// after the state and lets its exit code decide the result, while
// `file.managed` writes what it is about to install to a temporary file
// and hands *that* to the command, so a file that fails its check is
// never installed at all. See DIVERGENCE 5.108.
func (r *Registry) OwnsCheckCmd(name string) bool {
	mod, ok := r.Lookup(name)
	if !ok {
		return false
	}
	for _, p := range mod.Sig.Params {
		if p.Name == "check_cmd" {
			return true
		}
	}
	return false
}

func (r *Registry) SupportsWatch(name string) bool {
	m, ok := r.fns[name]
	return ok && m.ModWatch != nil
}

// arg reads a bound argument.
func arg(args *value.Map, name string) (any, bool) { return args.Get(name) }

// Str reads a string argument, with a default.
func Str(args *value.Map, name, def string) string {
	v, ok := arg(args, name)
	if !ok || v == nil {
		return def
	}
	if s, ok := v.(string); ok {
		return s
	}
	return value.KeyString(v)
}

// Bool reads a boolean argument, with a default.
func Bool(args *value.Map, name string, def bool) bool {
	v, ok := arg(args, name)
	if !ok || v == nil {
		return def
	}
	return value.Truthy(v)
}

// Int reads an integer argument, with a default.
func Int(args *value.Map, name string, def int64) int64 {
	v, ok := arg(args, name)
	if !ok || v == nil {
		return def
	}
	switch t := v.(type) {
	case int64:
		return t
	case float64:
		// A parameter declared Int arrives here already an int64, because
		// the binder converted it. A float reaches this only through a
		// parameter declared Any, and int64(t) of a NaN, an infinity or
		// anything past 2^63 is whatever the architecture says it is --
		// math.MinInt64 on amd64, saturated on arm64 (DIVERGENCE 5.743).
		// Those give the default. A fraction is still truncated, as it
		// always was and TestArgumentHelpersCoerceAndDefault holds: that
		// is defined, and a parameter that must refuse 1.5 declares Int.
		if n, ok := value.ExactInt64(math.Trunc(t)); ok {
			return n
		}
	}
	return def
}

// Strings reads a list-of-strings argument, accepting a bare string as a
// one-item list.
func Strings(args *value.Map, name string) []string {
	v, ok := arg(args, name)
	if !ok || v == nil {
		return nil
	}
	switch t := v.(type) {
	case string:
		return []string{t}
	case []string:
		// A list a module built itself rather than one that came in
		// through YAML. Returning nil for it reads as "the argument was
		// not given", and a caller cannot tell that from an empty list:
		// mount.mounted decided a filesystem had none of the options it
		// was mounted with and remounted it on every run.
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			out = append(out, value.KeyString(item))
		}
		return out
	}
	return nil
}

// Mapping reads a mapping argument.
func Mapping(args *value.Map, name string) *value.Map {
	v, ok := arg(args, name)
	if !ok {
		return nil
	}
	m, _ := v.(*value.Map)
	return m
}

// SortedNames renders a set of names for a comment sentence.
func SortedNames(in []string) string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return strings.Join(out, ", ")
}
