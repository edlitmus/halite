package extension

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/halostat/halostat/ext"
	"github.com/halostat/halostat/internal/bridge"
	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/signature"
)

// Runtime holds the extensions a node has loaded and running.
//
// One pool per extension, started on first use rather than at load: a
// node with twenty extensions configured and two in use should not be
// running twenty processes.
type Runtime struct {
	// WorkDirFor gives an extension its working directory, which under
	// the sandbox is the only place it may write.
	WorkDirFor func(name string) string
	// RunAs and RunAsGroup are the account an extension that did not
	// declare `root` drops to.
	RunAs      string
	RunAsGroup string
	// Timeout bounds one call.
	Timeout time.Duration
	// PoolSize is how many processes one extension may have.
	PoolSize int
	// Log receives what an extension says.
	Log func(name, level, message string)
	// Event forwards an extension's event frames onto the node's bus.
	Event func(name, tag string, data json.RawMessage)
	// Observe reports one call: which extension, how long it took, and
	// whether it succeeded, failed, or ran out of time.
	//
	// SPEC 26.2 names three families over this — invocations, duration,
	// and timeouts — and the runtime is the only place that knows all
	// three. A hook rather than a registry, so that this package stays
	// something a one-shot command line can use without one.
	Observe func(name, result string, took time.Duration)

	mu     sync.Mutex
	loaded map[string]*Loaded
	order  []string
}

// Loaded is one extension the runtime knows about.
type Loaded struct {
	Bundle *Bundle
	// Functions are what it declared at handshake, once a process has
	// run. Empty until then.
	Functions []signature.Signature
	// Sandbox is what its processes are confined by.
	Sandbox *bridge.Sandbox

	pool     *bridge.Pool
	poolOnce sync.Once
	poolErr  error
	rt       *Runtime
	name     string
}

// Add registers a verified bundle.
//
// Nothing is started. The declarations in the manifest are what the
// sandbox is built from, and they are signed — an extension that asked
// for the network at handshake but not in its manifest is asking for
// something nobody signed off on. That was written before it was true:
// until DIVERGENCE 5.333 the signature covered the files and not the
// manifest, so `declares` could be rewritten under a valid signature.
// Manifest.SigningRoot is what makes the sentence hold.
func (r *Runtime) Add(bundle *Bundle) error {
	name := bundle.Manifest.Name
	sandbox, err := bridge.From(bundle.Manifest.Declares, r.RunAs, r.RunAsGroup)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.loaded == nil {
		r.loaded = map[string]*Loaded{}
	}
	if _, seen := r.loaded[name]; seen {
		return fmt.Errorf("%s is loaded twice", name)
	}
	r.loaded[name] = &Loaded{Bundle: bundle, Sandbox: sandbox, rt: r, name: name}
	r.order = append(r.order, name)
	sort.Strings(r.order)
	return nil
}

// Get answers with a loaded extension.
func (r *Runtime) Get(name string) (*Loaded, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.loaded[name]
	return l, ok
}

// Names is every loaded extension, in order.
func (r *Runtime) Names() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.order...)
}

// Close stops every process.
func (r *Runtime) Close() {
	r.mu.Lock()
	loaded := make([]*Loaded, 0, len(r.loaded))
	for _, l := range r.loaded {
		loaded = append(loaded, l)
	}
	r.mu.Unlock()
	for _, l := range loaded {
		if l.pool != nil {
			l.pool.Close()
		}
	}
}

// Start brings the extension up and completes the handshake, so its
// declared functions are known without calling one.
//
// The first cut probed with an empty function name and read the
// "no such function" answer as success. That worked until an extension
// parsed its arguments before looking at the function name, and then
// failed with "unexpected end of JSON input" — a message about nothing
// the operator had done.
func (l *Loaded) Start(ctx context.Context) error {
	_, err := l.ensure(ctx)
	return err
}

// Call invokes a function in an extension.
func (l *Loaded) Call(ctx context.Context, function string, args, kwargs any, callCtx *ext.CallContext) (json.RawMessage, error) {
	started := time.Now()
	pool, err := l.ensure(ctx)
	if err != nil {
		// A pool that will not start is a failed invocation, not an
		// absent one: an extension whose process cannot be spawned
		// would otherwise be counted nowhere at all.
		l.observe(started, err)
		return nil, err
	}
	out, err := pool.Call(ctx, function, args, kwargs, callCtx)
	l.observe(started, err)
	return out, err
}

// observe reports the outcome of one call.
func (l *Loaded) observe(started time.Time, err error) {
	if l.rt == nil || l.rt.Observe == nil {
		return
	}
	result := "succeeded"
	switch {
	case errors.Is(err, bridge.ErrTimeout):
		result = "timed_out"
	case err != nil:
		result = "failed"
	}
	l.rt.Observe(l.name, result, time.Since(started))
}

// Describe says what this extension is and what confines it, for
// `sys.list_extensions`.
func (l *Loaded) Describe() map[string]any {
	m := l.Bundle.Manifest
	out := map[string]any{
		"name":        m.Name,
		"version":     m.Version,
		"kind":        m.Kind,
		"description": m.Description,
		"declares":    m.Declares,
		"sandbox":     l.Sandbox.Describe(),
		"signed_by":   l.Bundle.SignedBy,
		"unsigned":    l.Bundle.Unsigned,
		"directory":   l.Bundle.Dir,
	}
	if root, err := l.Bundle.Root(); err == nil {
		// The value an operator copies into a pin.
		out["root"] = root
	}
	if fns := l.functionNames(); len(fns) > 0 {
		out["functions"] = fns
	}
	return out
}

func (l *Loaded) functionNames() []string {
	l.rt.mu.Lock()
	defer l.rt.mu.Unlock()
	out := make([]string, 0, len(l.Functions))
	for _, sig := range l.Functions {
		out = append(out, sig.Name())
	}
	sort.Strings(out)
	return out
}

// ensure starts the pool on first use.
func (l *Loaded) ensure(ctx context.Context) (*bridge.Pool, error) {
	l.poolOnce.Do(func() {
		exe, err := l.Bundle.Executable(Platform(runtime.GOOS, runtime.GOARCH))
		if err != nil {
			l.poolErr = err
			return
		}
		name := l.name
		// The working directory has to exist before the process starts.
		// Without this the failure is `fork/exec <executable>: no such
		// file or directory` — which names the executable, exists, and
		// sends whoever reads it to entirely the wrong place.
		//
		// An extension that drops to another account has to be able to
		// use it, and to reach and run its executable, as that account.
		// Neither was arranged, and the failure was the same misleading
		// `fork/exec <executable>: permission denied` (5.862). Checked
		// here, before the start, so the refusal names the directory.
		var acct *Account
		if l.Sandbox != nil && l.Sandbox.User != "" {
			if acct, err = LookupAccount(l.Sandbox.User, l.Sandbox.Group); err != nil {
				l.poolErr = fmt.Errorf("%s runs as %s: %w", name, l.Sandbox.User, err)
				return
			}
		}
		if dir := l.rt.workDir(name); dir != "" {
			prepare := func() error { return fileperm.MkdirAll(dir, 0o700) }
			if acct != nil {
				prepare = func() error { return prepareWorkDir(dir, acct) }
			}
			if err := prepare(); err != nil {
				l.poolErr = fmt.Errorf("the working directory for %s: %w", name, err)
				return
			}
			if acct != nil {
				if err := checkReachable(dir, acct, 0o7); err != nil {
					l.poolErr = fmt.Errorf("the working directory for %s: %w", name, err)
					return
				}
			}
		}
		if acct != nil {
			if err := checkReachable(exe, acct, 0o5); err != nil {
				l.poolErr = fmt.Errorf("the executable for %s: %w", name, err)
				return
			}
		}
		opts := bridge.Options{
			Path:    exe,
			Kind:    l.Bundle.Manifest.Kind,
			WorkDir: l.rt.workDir(name),
			// The whole environment, never the host's.
			Env:     []string{"PATH=/usr/bin:/bin", "HOME=" + l.rt.workDir(name)},
			Timeout: l.rt.timeout(),
			Sandbox: l.Sandbox,
			OnLog: func(level, message string) {
				if l.rt.Log != nil {
					l.rt.Log(name, level, message)
				}
			},
			OnEvent: func(tag string, data json.RawMessage) {
				if l.rt.Event != nil {
					l.rt.Event(name, tag, data)
				}
			},
			Stderr: func(line string) {
				if l.rt.Log != nil {
					l.rt.Log(name, "warn", line)
				}
			},
		}
		pool := bridge.NewPool(opts, l.rt.PoolSize)
		if err := pool.Warm(ctx); err != nil {
			pool.Close()
			l.poolErr = err
			return
		}
		if err := l.checkIdentity(pool); err != nil {
			pool.Close()
			l.poolErr = err
			return
		}
		l.pool = pool
		l.readSignatures()
	})
	if l.poolErr != nil {
		return nil, l.poolErr
	}
	return l.pool, nil
}

// checkIdentity refuses an executable that is not the extension its
// bundle was signed as.
//
// The manifest names a version, the pin names a version, and the hub
// checks those two against each other and against the bundle's
// `_ext/<name>/<version>/` path. The binary names a version as well, in
// its handshake, and nothing compared that one with any of them. So a
// 1.1.0 build signed with `--ext-version 1.0.0` loaded, and every
// operator-facing surface -- the pin, `sys.list_extensions`, which
// reports the manifest -- said 1.0.0 about code that was not 1.0.0. The
// signature is over the bytes, so this was never a way to run unsigned
// code. It was a way for the one label an operator pins by to be wrong
// about what it names, which is the failure a pin exists to prevent.
// DIVERGENCE 5.325.
//
// Checked once, when the pool first starts, because every process in
// it runs the same executable: a later handshake cannot answer
// differently without a different file, and a different file fails
// the bundle's digest before it is run.
func (l *Loaded) checkIdentity(pool *bridge.Pool) error {
	info, known := pool.Info()
	if !known {
		return fmt.Errorf("%s started but its handshake was not recorded, so it cannot be "+
			"checked against its manifest", l.name)
	}
	m := l.Bundle.Manifest
	if info.Name != m.Name || info.Version != m.Version {
		return fmt.Errorf("%s is signed as %s %s, but the executable says it is %s %s; "+
			"sign the bundle with the name and version the executable reports, "+
			"and move the pin to match",
			l.name, m.Name, m.Version, orNone(info.Name), orNone(info.Version))
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

// readSignatures records what the extension declared at handshake.
//
// A function whose signature will not parse is dropped rather than
// making the whole extension unusable: an extension that ships one
// malformed signature among twenty should lose the one.
func (l *Loaded) readSignatures() {
	info, known := l.pool.Info()
	if !known {
		return
	}
	var sigs []signature.Signature
	for _, raw := range info.Functions {
		sig, err := parseSignature(raw)
		if err != nil {
			if l.rt.Log != nil {
				l.rt.Log(l.name, "warn", "a function signature would not parse: "+err.Error())
			}
			continue
		}
		sigs = append(sigs, sig)
	}
	l.rt.mu.Lock()
	l.Functions = sigs
	l.rt.mu.Unlock()
}

// parseSignature applies the host's policy to a signature an extension
// declared.
//
// The shape itself is `ext.Signature`, which is the type the extension
// wrote and this reads — one definition, in the package both import.
// What is added here is what the host decides rather than what the
// extension said.
func parseSignature(raw ext.Signature) (signature.Signature, error) {
	if raw.Module == "" || raw.Function == "" {
		return signature.Signature{}, fmt.Errorf("a signature with no module or function")
	}
	sig := signature.FromWire(raw)
	// An extension cannot be taken at its word about test-mode honesty
	// -- the host has no way to check it -- so it is recorded as
	// unreliable. That makes a bare extension call a compilation
	// warning as a prereq target, which is the conservative reading and
	// the right one.
	sig.TestMode = signature.TestUnreliable
	// An extension is arbitrary code by construction, so a wildcard in
	// the RBAC policy never grants one: the role has to name it. SPEC
	// 23.5's rule, applied to the thing it most obviously covers.
	sig.ArbitraryCode = true
	return sig, nil
}

func (r *Runtime) workDir(name string) string {
	if r.WorkDirFor == nil {
		return ""
	}
	return r.WorkDirFor(name)
}

func (r *Runtime) timeout() time.Duration {
	if r.Timeout <= 0 {
		return bridge.DefaultTimeout
	}
	return r.Timeout
}
