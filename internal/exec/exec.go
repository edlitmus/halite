// Package exec is the execution module surface: the registry, the calling
// convention, and the context a module function runs in.
//
// A module function receives its arguments already bound and type-checked
// against its signature, so a function body never has to guess what it was
// handed. That is what the build-time signatures of SPEC section 15.6 buy.
package exec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/halostat/halostat/internal/render"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/value"
)

// The values of Context.Reaction.
const (
	ReactionWatch  = "watch"
	ReactionListen = "listen"
)

// Context is what a module function may read and act through.
type Context struct {
	// Ctx carries cancellation and the deadline of the surrounding job.
	Ctx context.Context

	Grains *value.Map
	// Pillar is this node's compiled pillar. Read it through
	// PillarOrErr, never directly: when the tree did not compile it is
	// empty, and the reason is in PillarErr.
	Pillar *value.Map
	// PillarErr is why Pillar is empty, when it is.
	//
	// A node whose pillar does not compile can still be asked whether
	// it is alive, what its grains are, and whether a service is
	// running -- none of which read pillar. Failing every function
	// because one file in the pillar tree has a bad GPG block means the
	// node goes silent exactly when somebody is trying to find out what
	// is wrong with it.
	PillarErr error
	// Config is the effective configuration, redacted.
	Config *value.Map

	// Render is the engine a state renders a templated file source
	// with. Nil renders in this process. It is here rather than being
	// reached for at the call site because SPEC 25.4's boundary is
	// about *where* a template runs, and `file.managed` with
	// `template: jinja` is a template over bytes from the file server.
	Render render.Engine

	NodeID string
	Env    string
	JobID  string
	// StateID is the state's ID as written, for a module that has to
	// name itself -- an orchestration step recording which step it was.
	// Empty outside a state run.
	StateID string
	// Reaction is why a state function is being called as a reaction
	// rather than as the state's own run: ReactionWatch when a watch
	// requisite fired, ReactionListen for a listen reaction at the end of
	// the run. Empty for the state's own run and outside a state run.
	// WatchChanged names the `watch` requisites that reported changes,
	// as Salt's mod_watch lists them (`test: a`); only `watch`, not
	// `watch_any`, because that is the list Salt's `__reqs__` gives it.
	//
	// A module's ModWatch is called in place of its function, so a
	// module that follows Salt's order -- run the function, and react
	// only when it changed nothing -- needs to know which kind of call it
	// is in. Salt's listen reaction goes to mod_watch directly.
	Reaction     string
	WatchChanged []string

	// Test marks a run that must change nothing. Every function that
	// mutates the system checks it.
	Test bool

	// Files fetches a halostat:// or salt:// path. Nil when no file server
	// is available, which is the case for a purely local run over a tree
	// with no file references.
	Files FileFetcher

	// Dispatch calls another module function, which is how a state module
	// reaches the execution module that does the work.
	Dispatch Dispatcher

	// Beacons manages the watchers running on this node, and Schedule
	// the jobs. Nil where the node is not running them, which is what
	// a one-shot command line is.
	Beacons  BeaconControl
	Schedule ScheduleControl

	// SaveConfig writes a subsystem's running configuration to disk, so
	// that a change made at runtime survives a restart. The kind is
	// `beacons` or `schedule`, and the returned path is what was
	// written. Nil where there is nowhere to write.
	SaveConfig func(kind string, config *value.Map) (path string, err error)

	// ReloadConfig re-reads a subsystem's configuration from disk,
	// discarding runtime changes that were never saved. Nil where
	// there is nothing to re-read.
	ReloadConfig func(kind string) error

	// LoadConfig reads back what SaveConfig last wrote for a kind, so
	// that a change to one setting does not discard the others sharing
	// the file. An absent file is an empty mapping and not an error.
	// Nil where there is nothing to read.
	LoadConfig func(kind string) (*value.Map, error)

	// Mine publishes to and reads from the mine of SPEC 19.5. Nil on a
	// node with no hub, where there is nothing to publish to and
	// nobody to read from.
	Mine MineAccess

	// Events puts a record on the bus. Nil on a node with no hub, and
	// `event.send` says so rather than reporting a success nobody
	// received.
	Events EventSender

	// SyncExtensions fetches the signed bundles this node is entitled to
	// from the file server, for `saltutil.sync_all` and its per-kind
	// variants. Nil where there is nothing to sync from.
	//
	// It fetches and does not load, which is SPEC 24.5's stated
	// behavioural difference from Salt: synchronization no longer means
	// "the agent will now execute new code from the file server".
	SyncExtensions func(kinds []string) (any, error)

	// Extensions reports the signed bridges this node has loaded, for
	// `sys.list_extensions`. Nil on a node with none, and on the hub,
	// where the answer is that there are none rather than an error.
	//
	// A function rather than the runtime itself, so that this package
	// does not depend on the extension machinery to describe it.
	Extensions func() []map[string]any

	// RecompilePillar rebuilds this node's pillar from wherever it comes
	// from -- the hub, or the local roots -- and backs `pillar.refresh`.
	//
	// Nil inside a pillar render, where it would recurse, and in a
	// context that has no pillar to rebuild.
	RecompilePillar func() (*value.Map, error)

	// Log receives a line from a module. Nil discards.
	Log func(level, msg string)

	// Runner runs an external command. It is an interface so that a test
	// can observe what a module would have run without running it, which
	// is what makes the platform modules testable off their platform.
	Runner CommandRunner

	// Lookup resolves a program name to a path, and is what Which reads.
	// Nil searches PATH.
	//
	// It is here for the same reason Runner is: a module that asks
	// whether a program exists before running it is not testable off a
	// machine that has that program, and a test that scripts the
	// program's output while its presence is decided by the host is a
	// test that passes for a reason it does not state.
	Lookup func(name string) string

	// RunAs and Umask are the per-state options of SPEC section 11.7,
	// applied to every command the state runs. They live on the context
	// rather than being threaded through each module's arguments, because
	// the option is a statement about the state's whole execution: a
	// state that shells out three times must do all three under the
	// account and mask it asked for, not only the first.
	//
	// A module that sets either on the Command it builds wins, since that
	// is a deliberate choice about that one command.
	RunAs string
	Umask string

	// CheckCmd is the per-state `check_cmd` of SPEC section 11.7, for
	// the states that own it.
	//
	// It is on the context rather than in the module's arguments
	// because the state compiler strips it into the chunk's options
	// alongside `unless` and `onlyif`, which is where the runner reads
	// it for every other state. A state that declares a `check_cmd`
	// parameter takes it over instead and reads it here -- see
	// `Registry.OwnsCheckCmd` and DIVERGENCE 5.108.
	CheckCmd []string
}

// FileFetcher resolves a managed URI to a local path.
type FileFetcher interface {
	// Fetch returns a local path holding the contents of uri, caching it
	// if necessary.
	Fetch(env, uri string) (localPath string, err error)
	// Hash returns the server-side hash of a managed file.
	Hash(env, uri string) (algorithm, digest string, err error)
	// Exists reports whether a managed URI resolves.
	Exists(env, uri string) bool
}

// FileLister is a FileFetcher that can enumerate a subtree, which
// `file.recurse` needs and a single-file fetch cannot answer.
//
// Optional, because a fetcher that serves one file at a time is still a
// useful fetcher; a state that needs a listing asks for this and says so
// when it does not get one.
type FileLister interface {
	// ListUnder returns the URIs below a `salt://` prefix, relative to
	// that prefix, in order.
	ListUnder(env, prefix string) ([]string, error)
}

// BeaconControl is the runtime management of SPEC 16.1.
//
// The types are the model's rather than the beacon package's, because
// that package imports this one and the dependency cannot run both
// ways. It costs nothing: a beacon's configuration is a mapping either
// side of the boundary.
type BeaconControl interface {
	List() *value.Map
	Add(name string, config *value.Map) error
	Modify(name string, config *value.Map) error
	Delete(name string) error
	// SetEnabled turns one beacon on or off; an empty name is all of
	// them, held without being forgotten.
	SetEnabled(name string, on bool) error
	Reset() error
	// Snapshot is the running configuration in the shape a file uses.
	Snapshot() *value.Map
}

// ScheduleControl is the runtime management of SPEC 20.1.
type ScheduleControl interface {
	List() *value.Map
	Add(name string, definition *value.Map) error
	Modify(name string, definition *value.Map) error
	Delete(name string) error
	SetEnabled(name string, on bool) error
	// RunJob runs one job now, out of its turn.
	RunJob(ctx context.Context, name string) error
	Snapshot() *value.Map
	NextFireTime(name string) (time.Time, bool, error)
}

// MineAccess is what a module may do with the mine.
//
// An interface rather than the transport client, so that a test can see
// what a module published without standing a hub up to receive it.
type MineAccess interface {
	// Publish sends what this node has computed. Replace drops
	// anything published before, which is what a full refresh means.
	Publish(functions map[string]MineValue, replace bool) error
	// Fetch reads what the matched nodes published for one function.
	// The hub authorizes the caller as a `node:` principal.
	Fetch(tgt, tgtType, function string) (*value.Map, error)
}

// MineValue is one function's published data.
type MineValue struct {
	Data any
	// AllowTgt restricts which nodes may read it, decided by the node
	// that publishes rather than by the one that reads.
	AllowTgt     string
	AllowTgtType string
}

// EventSender puts an event on the bus a node is attached to.
//
// An interface rather than the transport client, because the node has
// one and a test has to be able to see what a module fired without
// standing a hub up to receive it.
type EventSender interface {
	// Send fires one event. The hub namespaces the tag under the node
	// that sent it, so the tag given here is the suffix and never the
	// whole thing. SPEC section 17.3.
	Send(tag string, data map[string]any) error
}

// Dispatcher calls a module function by name.
type Dispatcher interface {
	Call(c *Context, name string, args *value.Map) (any, error)
	// CallPositional binds Salt's argument convention, which a template
	// needs: `salt['pillar.get']('a:b')` passes its argument by
	// position. It was optional, and a dispatcher that did not have it
	// fell back to keywords and refused every positional call with a
	// message about the dispatcher rather than about the template. An
	// interface whose optional half produces that is one method short,
	// not one method too many.
	CallPositional(c *Context, name string, args []any, kwargs *value.Map) (any, error)
	Has(name string) bool
}

// Logf writes a line if a logger is attached.
func (c *Context) Logf(level, format string, args ...any) {
	if c.Log == nil {
		return
	}
	c.Log(level, fmt.Sprintf(format, args...))
}

// Call invokes another module function through the dispatcher.
func (c *Context) Call(name string, args *value.Map) (any, error) {
	if c.Dispatch == nil {
		return nil, fmt.Errorf("no module dispatcher is available to call %s", name)
	}
	return c.Dispatch.Call(c, name, args)
}

// Func is one module function. Arguments arrive bound and type-checked
// against the function's signature.
type Func func(c *Context, args *value.Map) (any, error)

// Module is a function together with its signature.
type Module struct {
	Sig signature.Signature
	Fn  Func
}

// Registry holds the execution modules a build ships.
type Registry struct {
	fns     map[string]Func
	sigs    *signature.Registry
	aliases map[string]Alias
	// evidence records what has been demonstrated about each module's
	// dealings with the tool it drives. See evidence.go: a mutating
	// function that fails in a module nobody has demonstrated says so,
	// because the operator reading that failure is deciding whether the
	// fault is theirs or ours.
	evidence evidenceStore
	// withheld names what a registry made by Only left out of the one it
	// was made from, and withheldWhy says why. Set only by Only.
	withheld    map[string]bool
	withheldWhy string
}

// Alias is a platform module name that resolves to a virtual one.
//
// SPEC 15.3 names `aptpkg`, `freebsdpkg`, `systemd_service` and the rest
// as modules in their own right; SPEC 15.2 names `pkg`, `service` and
// `sysctl` as virtual modules that pick a provider. Both are true, and
// the providers in this build already carry 15.3's names — the apt
// provider calls itself `aptpkg`, the launchd one `mac_service`. What
// was missing was the name being callable.
//
// An alias is a module name, not a set of functions. Resolving one
// rather than registering a second copy of every function keeps the
// counts honest: `pkg` has eighteen functions whether or not four
// platforms can each reach them under another name, and a build that
// reported seventy-two would be describing its own bookkeeping.
type Alias struct {
	// Module is the virtual module the name resolves to.
	Module string
	// Usable reports whether this node is one where the alias means
	// anything, and says why when it is not. A `aptpkg.install` on a
	// RHEL node has to fail, and "this node's pkg provider is dnf"
	// is the failure worth reading.
	Usable func(*Context) error
	// Provider names the provider the alias stands for, for listings
	// and documentation.
	Provider string
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{
		fns:     map[string]Func{},
		sigs:    signature.NewRegistry(),
		aliases: map[string]Alias{},
	}
}

// Alias makes a platform module name resolve to a virtual module.
func (r *Registry) Alias(name string, a Alias) {
	if _, taken := r.aliases[name]; taken {
		panic("exec: " + name + " is aliased twice")
	}
	r.aliases[name] = a
}

// Aliases returns the alias table, for listings and the audits.
func (r *Registry) Aliases() map[string]Alias {
	out := make(map[string]Alias, len(r.aliases))
	for k, v := range r.aliases {
		out[k] = v
	}
	return out
}

// resolve maps an aliased function name onto the one that implements it.
//
// The usability check happens here rather than at registration, because
// which provider a node has is a property of the node and this registry
// is built once per process.
func (r *Registry) resolve(c *Context, name string) (string, error) {
	module, fn, ok := strings.Cut(name, ".")
	if !ok {
		return name, nil
	}
	alias, aliased := r.aliases[module]
	if !aliased {
		return name, nil
	}
	if alias.Usable != nil && c != nil {
		if err := alias.Usable(c); err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
	}
	return alias.Module + "." + fn, nil
}

// Add registers module functions.
//
// Registering the same name twice panics. It can only happen while a
// build wires its modules up, never from data at runtime, and the
// alternative is what it replaced: the second registration quietly
// winning, so a function exists under a name whose signature belongs to
// something else and the first one is simply gone.
func (r *Registry) Add(mods ...Module) {
	for _, m := range mods {
		name := m.Sig.Name()
		if _, dup := r.fns[name]; dup {
			panic("exec: " + name + " is registered twice")
		}
		r.fns[name] = m.Fn
		r.sigs.Add(m.Sig)
	}
}

// Signatures exposes the signature registry, which the state compiler and
// the API schema endpoint read.
func (r *Registry) Signatures() *signature.Registry { return r.sigs }

// Has reports whether a function is registered.
// Has reports whether a name resolves, through an alias if it is one.
//
// Without the node's context, so it answers "this name exists" rather
// than "this node can run it". That is the right question here: the
// callers are validation and the migration report, and a tree naming
// `aptpkg.install` is a tree that will work on the Debian nodes it is
// written for, whatever the machine holding the file happens to be.
func (r *Registry) Has(name string) bool {
	if _, ok := r.fns[name]; ok {
		return true
	}
	resolved, err := r.resolve(nil, name)
	if err != nil {
		return false
	}
	_, ok := r.fns[resolved]
	return ok
}

// Names lists every function, sorted.
func (r *Registry) Names() []string { return r.sigs.Names() }

// Func returns the function registered under a name, without resolving
// aliases or checking the platform. It exists for the audits, which need
// to know which source a registration's body came from -- the test-mode
// audit in internal/builtin locates each mutating function's code from
// it -- and nothing that dispatches a call should use it: Call binds and
// type-checks the arguments, and this does neither.
func (r *Registry) Func(name string) (Func, bool) {
	fn, ok := r.fns[name]
	return fn, ok
}

// Only returns a registry holding exactly the named functions of this
// one, with their signatures and their modules' evidence, and no
// aliases. why is what a caller is told when it asks for anything else.
//
// It exists for SPEC 25.5's hub dispatcher, and the shape is chosen
// against two easier ones that are wrong:
//
//   - A filter in front of this registry, judging each name as it is
//     called. A name is resolved through the alias table before it is
//     looked up, so a filter has to judge the name that is called and
//     the name that runs, and agree with resolve about which is which;
//     two paths that must say the same thing. A registry that does not
//     contain a function cannot be talked into calling it.
//   - A denylist derived from the signatures -- everything that neither
//     Mutates nor declares ArbitraryCode. `hashutil.digest_file` and
//     `network.ip_addrs` are both of those and both read the machine
//     they run on, which on the hub is the machine holding the CA keys.
//     What is safe on the hub is a list somebody read, so it is a list.
//
// A name that is not registered here is an error rather than something
// skipped: the list lives in another package, and a function renamed
// under it must fail the build's tests, not shrink the hub's surface
// without anyone noticing.
func (r *Registry) Only(why string, names ...string) (*Registry, error) {
	out := NewRegistry()
	keep := make(map[string]bool, len(names))
	evidence := r.DeclaredEvidence()
	for _, name := range names {
		fn, ok := r.fns[name]
		if !ok {
			return nil, fmt.Errorf("exec: %s is not registered, so it cannot be kept", name)
		}
		sig, _ := r.sigs.Lookup(name)
		out.Add(Module{Sig: sig, Fn: fn})
		keep[name] = true
		module, _, _ := strings.Cut(name, ".")
		if e, declared := evidence[module]; declared {
			out.SetEvidence(module, e)
		}
	}
	out.withheld = map[string]bool{}
	for name := range r.fns {
		if !keep[name] {
			out.withheld[name] = true
		}
	}
	for module := range r.aliases {
		out.withheld[module+".*"] = true
	}
	out.withheldWhy = why
	return out, nil
}

// missing is the error for a name this registry cannot call: withheld
// when Only left it out, unknown otherwise.
func (r *Registry) missing(name string) error {
	module, _, _ := strings.Cut(name, ".")
	if r.withheld[name] || r.withheld[module+".*"] {
		return &WithheldFunctionError{Name: name, Why: r.withheldWhy}
	}
	return &UnknownFunctionError{Name: name, Known: r.nearMisses(name)}
}

// WithheldFunctionError is a function the build ships and this registry
// was made without. It is not an UnknownFunctionError, because "is not a
// function this build ships; did you mean" sends an operator looking for
// a spelling mistake in a call that is spelled correctly and refused.
type WithheldFunctionError struct {
	Name string
	Why  string
}

func (e *WithheldFunctionError) Error() string {
	return fmt.Sprintf("%q is not available here: %s", e.Name, e.Why)
}

// Call binds arguments against the signature and invokes the function.
func (r *Registry) Call(c *Context, name string, args *value.Map) (any, error) {
	resolved, err := r.resolve(c, name)
	if err != nil {
		return nil, err
	}
	name = resolved
	fn, ok := r.fns[name]
	if !ok {
		return nil, r.missing(name)
	}
	sig, _ := r.sigs.Lookup(name)
	if err := sig.CheckPlatform(); err != nil {
		return nil, err
	}
	bound, errs := sig.Bind(nil, args)
	if len(errs) > 0 {
		msgs := make([]string, len(errs))
		for i, e := range errs {
			msgs[i] = e.Error()
		}
		return nil, fmt.Errorf("%s: %s", name, strings.Join(msgs, "; "))
	}
	out, err := fn(c, bound)
	return out, r.withEvidence(name, sig, err)
}

// CallPositional binds a Salt-style argument vector: positional arguments
// then key=value pairs.
func (r *Registry) CallPositional(c *Context, name string, args []any, kwargs *value.Map) (any, error) {
	resolved, err := r.resolve(c, name)
	if err != nil {
		return nil, err
	}
	name = resolved
	fn, ok := r.fns[name]
	if !ok {
		return nil, r.missing(name)
	}
	sig, _ := r.sigs.Lookup(name)
	if err := sig.CheckPlatform(); err != nil {
		return nil, err
	}
	bound, errs := sig.Bind(args, kwargs)
	if len(errs) > 0 {
		msgs := make([]string, len(errs))
		for i, e := range errs {
			msgs[i] = e.Error()
		}
		return nil, fmt.Errorf("%s: %s", name, strings.Join(msgs, "; "))
	}
	out, err := fn(c, bound)
	return out, r.withEvidence(name, sig, err)
}

// UnknownFunctionError names the functions a caller may have meant.
type UnknownFunctionError struct {
	Name  string
	Known []string
}

func (e *UnknownFunctionError) Error() string {
	// A module the specification names is a different answer from one
	// nobody has heard of. Without this, `aptpkg.install` on a Debian
	// node reads as a typo, and an operator goes looking for the
	// spelling rather than for the gap.
	if module, _, ok := strings.Cut(e.Name, "."); ok {
		if p, pending := PendingPlatform(module); pending {
			return fmt.Sprintf("%q is not built: SPEC section 15.3 names the %s module "+
				"among the %s platform modules, and this build does not have it (%s)",
				e.Name, module, p.Platform, p.When)
		}
	}
	if len(e.Known) == 0 {
		return fmt.Sprintf("%q is not a function this build ships; see the tier table in SPEC section 15", e.Name)
	}
	return fmt.Sprintf("%q is not a function this build ships; did you mean %s?", e.Name, strings.Join(e.Known, ", "))
}

// nearMisses lists the other functions of the same module.
func (r *Registry) nearMisses(name string) []string {
	module, _, ok := strings.Cut(name, ".")
	if !ok {
		return nil
	}
	var out []string
	for _, s := range r.sigs.Functions(module) {
		out = append(out, s.Name())
	}
	sort.Strings(out)
	if len(out) > 6 {
		out = out[:6]
	}
	return out
}

// ---- running external commands ----

// Result is the outcome of an external command.
// ErrOutputLimit is why a run failed when the command wrote more than
// Command.MaxOutput. Test for it with errors.Is.
var ErrOutputLimit = errors.New("output exceeded the limit")

// limitedBuffer is a stream's buffer with a ceiling. Past the ceiling it
// stops keeping bytes, says so, and cancels the run, so the command is
// killed rather than read to its end. It still reports every write as
// taken, because refusing a write would stop the copy and leave the child
// blocked on a full pipe until the kill landed.
type limitedBuffer struct {
	buf    strings.Builder
	max    int64
	over   *atomic.Bool
	cancel context.CancelFunc
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.max <= 0 {
		return b.buf.Write(p)
	}
	room := b.max - int64(b.buf.Len())
	if int64(len(p)) > room {
		if room > 0 {
			b.buf.Write(p[:room])
		}
		b.over.Store(true)
		b.cancel()
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) String() string { return b.buf.String() }

type Result struct {
	Stdout   string
	Stderr   string
	Code     int
	Duration time.Duration
}

// CommandRunner executes an external command. Modules never call
// os/exec directly, so that a test can substitute a recorder.
type CommandRunner interface {
	Run(ctx context.Context, cmd Command) (Result, error)
}

// Command describes one external invocation.
//
// Argv is the general form, and Shell runs the first element through an
// interpreter instead. Every caller inside this tree builds an argv; the
// one place Shell is set from a tree is `cmd.run`, whose default follows
// Salt and can be turned off estate-wide with `cmd_default_shell: false`.
// SPEC section 15.2.
type Command struct {
	// Argv is the program and its arguments.
	Argv []string
	// Shell runs the first Argv element through a shell instead.
	Shell bool
	// ShellPath names the interpreter to use when Shell is set. Empty
	// means the platform's own -- /bin/sh, or whatever %ComSpec% names.
	//
	// This is Salt's `shell` argument, which is a path rather than the
	// boolean SPEC 15.2 spells `shell: true`: a tree that says
	// `shell: /bin/bash` is asking for bash's syntax, and running that
	// line under /bin/sh is a different program. The two are separate
	// fields because they are separate questions -- whether to use a
	// shell, and which one.
	ShellPath string
	// Dir is the working directory.
	Dir string
	// Env replaces the environment entirely when non-nil.
	Env []string
	// Stdin is written to the process.
	Stdin string
	// Timeout bounds the run; zero means the context's deadline governs.
	Timeout time.Duration
	// RunAs switches to another account, using setuid and setgid with the
	// target's full supplementary group set rather than `su -c`.
	RunAs string
	// Umask is applied to the child.
	Umask string
	// IgnoreExitCode stops a non-zero exit from being an error, which is
	// what `unless` and `onlyif` need: the exit code is the answer.
	IgnoreExitCode bool
	// Background starts the process and does not wait for it. Nothing
	// collects its output or its exit status, and it is reparented away
	// from this run rather than held as a zombie.
	//
	// It is a property of the command rather than something a caller
	// arranges for itself, because the interpreter, the umask and the
	// environment are all decided here: a caller that built its own
	// os/exec.Cmd to run something in the background would be a second,
	// quietly different implementation of all three.
	Background bool
	// MaxOutput, when positive, is the most bytes the runner keeps of
	// either stream. A command that writes more is stopped, with its
	// whole tree, and the run fails with ErrOutputLimit; what was read up
	// to the limit is still returned. Zero is no limit, which is what
	// every command had, and still has unless its caller asks.
	//
	// It is not a default because a limit that truncated `cmd.run` would
	// change what a state sees from a command that was always allowed to
	// be large. A caller that has a number of its own, as the grain
	// providers of SPEC 24 do, says it.
	MaxOutput int64
}

// String renders the command for a log line or a comment.
func (c Command) String() string {
	if c.Shell {
		return strings.Join(c.Argv, " ")
	}
	quoted := make([]string, len(c.Argv))
	for i, a := range c.Argv {
		if strings.ContainsAny(a, " \t\"'\\$") {
			quoted[i] = fmt.Sprintf("%q", a)
			continue
		}
		quoted[i] = a
	}
	return strings.Join(quoted, " ")
}

// OSRunner runs commands through os/exec.
type OSRunner struct {
	// DefaultEnv is the environment a child receives when Command.Env is
	// nil. Children get a clean environment by default: no hub
	// credentials, no pillar values, and an explicit PATH. SPEC section
	// 25.4.
	DefaultEnv []string

	// Warn receives a warning the runner has to give about itself rather
	// than about one command: today, that a command it started could not
	// be confined (see confinementOff). Nil writes it to standard error,
	// so that a runner nobody wired a logger into still says it.
	Warn func(msg string)
}

// confinementWarned makes the confinement warning once per process. It
// is a property of the machine and the account the node runs as, not of
// one command, and a line per command would bury everything else.
var confinementWarned atomic.Bool

// errNeverResumed is what afterStart returns when a child that was
// created suspended, so that it could be confined before it ran, could
// not be resumed. Unlike a confinement failure it stops the command:
// the child exists and will never run a line of it. Only Windows makes
// one (proc_windows.go).
type errNeverResumed struct{ err error }

func (e *errNeverResumed) Error() string {
	return "the command was started suspended and could not be resumed: " + e.err.Error()
}

func (e *errNeverResumed) Unwrap() error { return e.err }

// confinementOff says, once, that a command is running unconfined.
//
// The command still runs. On unix there is nothing to fail; on Windows
// the job object is what lets a timeout kill the processes a command
// started, and refusing every command because that could not be set up
// would stop a node to protect it from a timeout it may never have. The
// extension sandbox makes the other choice and refuses the extension
// (internal/bridge applyPlatform), because there the job object carries
// the limits the manifest declared, and an extension running without
// the limits it declared is running under a different contract. Both
// now notice every failure; they differ only in what they do about it.
//
// It was silent: confineTree returned functions that did nothing when
// the job could not be created or its limit set, and ignored a failed
// assignment, so a command that was meant to be confined was not and
// nothing said so (issue 608 item 2, DIVERGENCE 5.620).
func (r *OSRunner) confinementOff(cmd Command, err error) {
	if !confinementWarned.CompareAndSwap(false, true) {
		return
	}
	msg := fmt.Sprintf("commands are running without process confinement: %v. "+
		"A command that times out may leave the processes it started running. "+
		"First seen running %s; this is said once per process", err, cmd.String())
	if r.Warn != nil {
		r.Warn(msg)
		return
	}
	fmt.Fprintln(os.Stderr, "halostat: warning: "+msg)
}

// applyUmask rewrites a command so the child runs under a given umask.
//
// There is no SysProcAttr field for a umask and no way to run code between
// fork and exec in Go, so the umask is set by a shell that then execs the
// real program. syscall.Umask is not an option: it is process-global, and
// setting it around a fork would change the umask of every other goroutine
// creating a file at that moment.
//
// The argument vector is single-quoted before it reaches the shell, so the
// no-shell promise still holds for its contents: a value containing `;` or
// `$(...)` is one argument to the program, not a second command.
func applyUmask(cmd Command) (Command, error) {
	if cmd.Umask == "" {
		return cmd, nil
	}
	// The mask is validated before the platform is considered, so that a
	// state carrying a bad mask is told its mask is bad on every
	// platform. Checking the platform first made `umask: nonsense` and
	// `umask: 022` the same error on Windows, and the error named
	// neither the mask nor what was wrong with it.
	mask, err := normalizeUmask(cmd.Umask)
	if err != nil {
		return cmd, err
	}
	if runtime.GOOS == "windows" {
		// Not "not supported yet". A umask is a mask applied to the
		// POSIX mode a process gives a file it creates, and Windows
		// files take their permissions from the parent directory's
		// access control list instead. There is nothing here for a mask
		// to mask, so an implementation is not pending: the request has
		// no meaning on this platform, and saying so points the reader
		// at the control that does exist.
		return cmd, fmt.Errorf(
			"umask %s: a umask has no meaning on Windows, where a new file "+
				"takes its permissions from the directory's access control list; "+
				"set the permissions on the directory, or on the file after it is written",
			mask)
	}
	if len(cmd.Argv) == 0 {
		return cmd, fmt.Errorf("no command given")
	}
	prefix := []string{"umask", mask, ";"}
	if cmd.Shell {
		// Argv is already a script; the umask goes in front of it.
		cmd.Argv = append(prefix, cmd.Argv...)
		return cmd, nil
	}
	cmd.Shell = true
	cmd.Argv = append(append(prefix, "exec"), quoteAll(cmd.Argv)...)
	return cmd, nil
}

// normalizeUmask refuses anything that is not an octal mask, because the
// value reaches a shell and a state file is not a trusted source.
func normalizeUmask(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 4 {
		return "", fmt.Errorf("umask %q is not an octal mask", s)
	}
	for _, r := range s {
		if r < '0' || r > '7' {
			return "", fmt.Errorf("umask %q is not an octal mask", s)
		}
	}
	return s, nil
}

// shellQuote wraps a string in single quotes for /bin/sh.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func quoteAll(argv []string) []string {
	out := make([]string, len(argv))
	for i, a := range argv {
		out[i] = shellQuote(a)
	}
	return out
}

// Run implements CommandRunner.
// startAndRelease starts a process and lets go of it. The child gets no
// pipes, because there is nothing left to read them, and it is released
// rather than waited on, so it is reparented to init instead of becoming
// a zombie held by a run that has finished.
func startAndRelease(c *exec.Cmd) (Result, error) {
	c.Stdin, c.Stdout, c.Stderr = nil, nil, nil
	if err := c.Start(); err != nil {
		return Result{}, err
	}
	pid := c.Process.Pid
	if err := c.Process.Release(); err != nil {
		return Result{}, err
	}
	return Result{Stdout: fmt.Sprintf("%d", pid)}, nil
}

func (r *OSRunner) Run(ctx context.Context, cmd Command) (Result, error) {
	if len(cmd.Argv) == 0 {
		return Result{}, fmt.Errorf("no command given")
	}
	if cmd.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cmd.Timeout)
		defer cancel()
	}

	cmd, err := applyUmask(cmd)
	if err != nil {
		return Result{}, err
	}

	// The run's own cancel, for the output limit to fire. It is derived
	// after the timeout so that a limit and a deadline are told apart by
	// which flag is set, not by which error context returns first.
	ctx, stopRun := context.WithCancel(ctx)
	defer stopRun()
	var overLimit atomic.Bool

	var c *exec.Cmd
	if cmd.Shell {
		// The interpreter is the platform's own: /bin/sh, or whatever
		// %ComSpec% names. This said /bin/sh everywhere, so `shell: true`
		// and every cmd.shell failed on Windows with "file not found"
		// naming a path that platform has never had.
		script := strings.Join(cmd.Argv, " ")
		argv := shellCommand(script, cmd.ShellPath)
		c = exec.CommandContext(ctx, argv[0], argv[1:]...)
		applyShellCmdLine(c, argv[0], script)
	} else {
		c = exec.CommandContext(ctx, cmd.Argv[0], cmd.Argv[1:]...)
	}
	c.Dir = cmd.Dir
	c.Env = cmd.Env
	if c.Env == nil {
		c.Env = r.DefaultEnv
		if c.Env == nil {
			c.Env = CleanEnv()
		}
	}
	if cmd.Stdin != "" {
		c.Stdin = strings.NewReader(cmd.Stdin)
	}
	// The account switch comes before the background branch, with the
	// umask, the directory and the environment, because those four are
	// what the child *is*; everything after the branch is about waiting
	// for it. It sat after the branch, so `cmd.run` with `bg: true` and
	// `runas: deploy` started the command as root and reported success,
	// and `runas: no-such-user` -- an error in the foreground -- returned
	// a pid. Nothing the operator could see said the account had been
	// dropped. DIVERGENCE 5.301.
	if err := applyCredential(c, cmd); err != nil {
		return Result{}, err
	}
	if cmd.Background {
		return startAndRelease(c)
	}
	// Confine the child so a fired Timeout can kill the whole tree, and
	// bound how long Wait may block after that kill on a pipe some
	// descendant left open. Without this a Timeout on a command that
	// forks waits the runaway out instead of stopping it.
	afterStart, cleanup, confineErr := confineTree(c)
	defer cleanup()
	if confineErr != nil {
		r.confinementOff(cmd, confineErr)
	}
	c.WaitDelay = waitDelay

	stdout := &limitedBuffer{max: cmd.MaxOutput, over: &overLimit, cancel: stopRun}
	stderr := &limitedBuffer{max: cmd.MaxOutput, over: &overLimit, cancel: stopRun}
	c.Stdout = stdout
	c.Stderr = stderr

	start := time.Now()
	// Start and Wait rather than Run, so that a platform which can only
	// confine a child once it exists has somewhere to do it.
	err = c.Start()
	if err == nil {
		if aerr := afterStart(); aerr != nil {
			var never *errNeverResumed
			if errors.As(aerr, &never) {
				// The child exists and will never run. Kill it and reap
				// it, rather than wait out the timeout on a process that
				// was not going to do anything.
				_ = c.Process.Kill()
				_ = c.Wait()
				// A timeout or cancel that came first explains the failure.
				// os/exec starts watching the context inside Start, before
				// the child is resumed, so a deadline that runs out in that
				// gap kills the still-suspended child, and the resume then
				// finds its only thread gone. That was reported as a resume
				// failure, and a grain provider that timed out on a loaded
				// machine was logged as one that exited non-zero (issue 876,
				// DIVERGENCE 5.753). The command was ended by the deadline
				// either way, so the deadline is what to report. A resume that
				// fails with the context still live is still this error.
				if cerr := ctx.Err(); cerr != nil {
					return Result{Duration: time.Since(start)}, ctxRunError(cmd, cerr)
				}
				return Result{Duration: time.Since(start)}, fmt.Errorf("%s: %w", cmd.String(), aerr)
			}
			r.confinementOff(cmd, aerr)
		}
		err = c.Wait()
	}
	res := Result{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		Duration: time.Since(start),
	}
	if overLimit.Load() {
		// Before the context test: stopping the run is how the limit is
		// enforced, so the context is always cancelled by now and would
		// otherwise be reported as a cancellation nobody asked for.
		return res, fmt.Errorf("%s: %w (%d bytes)", cmd.String(), ErrOutputLimit, cmd.MaxOutput)
	}
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return res, ctxRunError(cmd, cerr)
		}
		// The command exited 0, and something it started still held the
		// output pipe when waitDelay ran out: a daemon that a `service X
		// restart` started keeps the caller's stderr. os/exec says so
		// with ErrWaitDelay only for a successful exit -- a failed one
		// still comes back as an ExitError -- so this is the command's
		// success, and only what the descendant would have written after
		// the pipes were closed is lost. It fell through to the error
		// below, and every such restart failed its state (issue 1094,
		// DIVERGENCE 5.867). After the context test, so a timeout or
		// cancel is still reported as itself.
		if errors.Is(err, exec.ErrWaitDelay) {
			return res, nil
		}
		var ee *exec.ExitError
		if ok := asExitError(err, &ee); ok {
			res.Code = ee.ExitCode()
			if cmd.IgnoreExitCode {
				return res, nil
			}
			return res, fmt.Errorf("%s exited %d: %s", cmd.String(), res.Code, firstLine(res.Stderr))
		}
		// os/exec names the program in its own error — as an exec.Error
		// for a bare name and a PathError for a path — so prefixing it
		// again gives the operator the command three times over: once in
		// the state's Name line, once here, and once inside the wrapped
		// error. The test is on the text rather than the type, because
		// which type it is depends on whether the name has a slash in
		// it, which is not a distinction worth encoding twice.
		if len(cmd.Argv) > 0 && strings.Contains(err.Error(), cmd.Argv[0]) {
			return res, fmt.Errorf("%w%s", err, migrationHint(cmd, err))
		}
		return res, fmt.Errorf("%s: %w%s", cmd.String(), err, migrationHint(cmd, err))
	}
	return res, nil
}

// migrationHint explains the one failure that an unconverted Salt state
// reliably produces: `name: some command with args` was a shell line in
// Salt and is a single program name here, so the exec fails with a
// "no such file" naming the whole line. SPEC section 15.2.
func migrationHint(cmd Command, err error) string {
	if cmd.Shell || len(cmd.Argv) == 0 {
		return ""
	}
	// Two different errors mean "that program is not there", and the
	// hint tested only one of them, so it never fired for the case it
	// was written for. A bare name that is not on PATH gives
	// exec.ErrNotFound; a path that does not exist gives fs.ErrNotExist.
	// A Salt state's `name: some command with args` has no slash in it,
	// so it takes the first branch every time.
	if !errors.Is(err, exec.ErrNotFound) && !errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if !strings.ContainsAny(cmd.Argv[0], " \t") {
		return ""
	}
	return "\n  the program name contains a space, so it was not split into arguments:" +
		"\n  this node has `cmd_default_shell: false`, so `name` is the program and" +
		"\n  `args` is the list of arguments. Pass the arguments in `args`, or set" +
		"\n  `shell: true` on this state, or remove `cmd_default_shell: false` to run" +
		"\n  through a shell as Salt does. See SPEC section 15.2."
}

// ctxRunError explains a run that ended because its context did. os/exec
// reports that as "signal: killed", which tells an operator nothing about
// why — a deadline reads the same as a segfault.
func ctxRunError(cmd Command, cerr error) error {
	if cerr == context.DeadlineExceeded {
		if cmd.Timeout > 0 {
			return fmt.Errorf("%s timed out after %s and was killed", cmd.String(), cmd.Timeout)
		}
		return fmt.Errorf("%s timed out and was killed", cmd.String())
	}
	return fmt.Errorf("%s was cancelled", cmd.String())
}

func asExitError(err error, target **exec.ExitError) bool {
	ee, ok := err.(*exec.ExitError)
	if ok {
		*target = ee
	}
	return ok
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// RecordingRunner records commands instead of running them, and answers
// from a scripted table. It is what lets the platform modules be tested on
// a machine that is not the platform.
type RecordingRunner struct {
	// Responses maps a command string to its result.
	Responses map[string]Result
	// Errors maps a command string to an error.
	Errors map[string]error
	// Ran records every command in order.
	Ran []Command
	// Default is returned for a command with no scripted response.
	Default Result
}

// Run implements CommandRunner.
func (r *RecordingRunner) Run(_ context.Context, cmd Command) (Result, error) {
	r.Ran = append(r.Ran, cmd)
	key := cmd.String()
	if err, ok := r.Errors[key]; ok {
		return r.Responses[key], err
	}
	if res, ok := r.Responses[key]; ok {
		return res, nil
	}
	return r.Default, nil
}

// RanCommands renders the recorded commands, for an assertion.
func (r *RecordingRunner) RanCommands() []string {
	out := make([]string, len(r.Ran))
	for i, c := range r.Ran {
		out[i] = c.String()
	}
	return out
}

// Run is the convenience wrapper a module uses.
func (c *Context) Run(cmd Command) (Result, error) {
	if c.Runner == nil {
		c.Runner = &OSRunner{}
	}
	if cmd.RunAs == "" {
		cmd.RunAs = c.RunAs
	}
	if cmd.Umask == "" {
		cmd.Umask = c.Umask
	}
	ctx := c.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return c.Runner.Run(ctx, cmd)
}

// RunArgv is the common case: an argument vector with no shell.
func (c *Context) RunArgv(argv ...string) (Result, error) {
	return c.Run(Command{Argv: argv})
}

// Which reports the path of a program, or the empty string.
func (c *Context) Which(name string) string {
	// Lookup, where a caller supplied one, so that a test can say which
	// programs the node has. Runner already lets a test say what a
	// command returns, and without this the two do not agree: a test
	// that scripts `npm ls` still fails on a machine with no npm, and
	// passes on one that has it for reasons nothing in the test states.
	if c.Lookup != nil {
		return c.Lookup(name)
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	return p
}

// PillarOrErr is this node's pillar, or why there is none.
//
// Every function that reads pillar goes through this, so that a pillar
// that did not compile is an error at the function that needed it and
// not at every function on the node.
func (c *Context) PillarOrErr() (*value.Map, error) {
	if c.PillarErr != nil {
		return nil, c.PillarErr
	}
	if c.Pillar == nil {
		return value.NewMap(0), nil
	}
	return c.Pillar, nil
}

// CleanEnv is the environment a spawned process receives unless a module
// says otherwise: no hub credentials, no pillar values, and an explicit
// PATH. SPEC section 25.4.
//
// What "explicit" costs differs by platform. A unix process needs PATH
// and nothing else; a Windows process cannot start without SystemRoot
// and cannot resolve a program name without PATHEXT, so the platform
// file passes those through by name.
func CleanEnv() []string { return cleanEnv() }

// waitDelay bounds how long Wait may block, after the child has been
// killed or has exited, for a pipe a descendant left open.
const waitDelay = 2 * time.Second
