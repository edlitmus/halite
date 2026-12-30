package template

import (
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/value"
)

// UndefinedMode selects what happens when a name does not resolve.
type UndefinedMode int

const (
	// Strict makes a reference to an undefined name an error naming the
	// file, the line, and the identifier. This is the default, and it is
	// the deliberate departure from Jinja described in SPEC section
	// 10.2.6: Salt's default renders an empty string and produces a state
	// that silently does the wrong thing.
	Strict UndefinedMode = iota
	// Permissive restores Salt's behaviour. Every resolution is reported
	// through Options.OnUndefined so it can be logged with its position.
	Permissive
)

// Options configure a render. The zero value is not usable; start from
// DefaultOptions.
type Options struct {
	Undefined UndefinedMode
	// OnUndefined is called for every permissive resolution, so that a
	// migration can run permissive, collect the warnings, fix them, and
	// then switch to strict.
	OnUndefined func(name string, pos Pos)

	Delimiters          Delimiters
	TrimBlocks          bool
	LstripBlocks        bool
	KeepTrailingNewline bool

	// The limits of SPEC section 10.2.8. Templates are attacker-adjacent
	// input, especially in a gitfs-backed tree.
	MaxOutput       int64
	MaxIterations   int64
	MaxDepth        int
	MaxIncludeDepth int
	Timeout         time.Duration

	// RandomSeed keys the random, shuffle, random_hash, rand_str and
	// gen_mac filters, so that a test=True run and the real run that
	// follows it draw the same values. It is a secret: whoever has it can
	// compute what every template draws. render derives it for each file
	// from the node's or hub's own key (render.UseRandomKey). An empty
	// seed draws from a fresh crypto/rand key -- unrepeatable, never
	// predictable; before DIVERGENCE 5.799 it meant SHA-256 of the
	// template name, which anyone could compute. Nondeterministic does
	// the same as an empty seed, and is Salt's behaviour.
	RandomSeed       string
	Nondeterministic bool
}

// DefaultOptions returns the limits and defaults SPEC section 10.2
// specifies.
func DefaultOptions() Options {
	return Options{
		Undefined:  Strict,
		Delimiters: DefaultDelimiters(),
		// Salt renders configuration files through this engine, so a
		// trailing newline is kept rather than swallowed.
		KeepTrailingNewline: true,
		MaxOutput:           64 << 20,
		MaxIterations:       10_000_000,
		MaxDepth:            100,
		MaxIncludeDepth:     25,
		Timeout:             60 * time.Second,
	}
}

// Loader resolves a template name reached through include, import, or
// extends. The file server supplies one on a node; a directory loader
// serves local development and the test suite.
type Loader interface {
	// Load returns the source of a template and the name to report in
	// diagnostics.
	Load(name string) (src string, displayName string, err error)
}

// ErrNotFound is what a Loader returns for a missing template, so that
// `{% include ... ignore missing %}` can tell absence from failure.
var ErrNotFound = fmt.Errorf("template not found")

// DirLoader loads templates from a directory tree, refusing any name that
// escapes the root.
type DirLoader struct{ Root string }

// Load implements Loader.
//
// The file is opened through os.Root, which resolves every component
// inside the root, symlinks included, and refuses one that leaves it.
// The containment check this replaced compared cleaned path strings, so
// a symlink under the root — `link.jinja -> /etc/shadow`, or a directory
// link to the parent — passed it, and os.ReadFile followed the link
// (DIVERGENCE 5.410). Only development and the tests use this loader; a
// node's templates come through the file server.
func (d DirLoader) Load(name string) (string, string, error) {
	clean := path.Clean("/" + strings.ReplaceAll(name, "\\", "/"))
	root, err := os.OpenRoot(d.Root)
	if err != nil {
		return "", "", err
	}
	defer root.Close()
	b, err := root.ReadFile(filepath.FromSlash(strings.TrimPrefix(clean, "/")))
	if err != nil {
		if os.IsNotExist(err) {
			return "", "", fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		return "", "", err
	}
	return string(b), name, nil
}

// Environment holds what is shared across the templates of one tree: the
// loader, the global names, the filter and test tables, and the options.
type Environment struct {
	Loader  Loader
	Globals map[string]any
	Opts    Options

	filters map[string]FilterFunc
	tests   map[string]TestFunc

	mu    sync.Mutex
	cache map[string]*Template
}

// NewEnvironment builds an environment with the standard filter and test
// tables installed.
func NewEnvironment(loader Loader, opts Options) *Environment {
	if opts.Delimiters.VarStart == "" {
		opts.Delimiters = DefaultDelimiters()
	}
	if opts.MaxOutput == 0 {
		d := DefaultOptions()
		opts.MaxOutput, opts.MaxIterations = d.MaxOutput, d.MaxIterations
		opts.MaxDepth, opts.MaxIncludeDepth = d.MaxDepth, d.MaxIncludeDepth
		opts.Timeout = d.Timeout
	}
	e := &Environment{
		Loader:  loader,
		Globals: map[string]any{},
		Opts:    opts,
		filters: standardFilters(),
		tests:   standardTests(),
		cache:   map[string]*Template{},
	}
	installGlobals(e)
	return e
}

// AddFilter registers or replaces a filter.
func (e *Environment) AddFilter(name string, fn FilterFunc) { e.filters[name] = fn }

// AddTest registers or replaces a test.
func (e *Environment) AddTest(name string, fn TestFunc) { e.tests[name] = fn }

// FilterNames lists every filter, for `lint` and for the migration report.
func (e *Environment) FilterNames() []string { return sortedKeysOf(e.filters) }

// TestNames lists every test.
func (e *Environment) TestNames() []string { return sortedKeysOf(e.tests) }

// Template is a parsed template.
type Template struct {
	Name string
	Src  string
	Body []Node
	env  *Environment
}

// Parse compiles a template source. Parsing is separate from rendering so
// that `lint` can check a tree without executing it.
func (e *Environment) Parse(src, name string) (t *Template, err error) {
	defer recoverInto(&err, name, "parsing")
	toks, err := lex(src, name, e.Opts.Delimiters, lexOptions{
		TrimBlocks:   e.Opts.TrimBlocks,
		LstripBlocks: e.Opts.LstripBlocks,
	})
	if err != nil {
		return nil, err
	}
	if !e.Opts.KeepTrailingNewline {
		trimTrailingNewline(toks)
	}
	body, err := parseTemplate(toks, name, e.Opts)
	if err != nil {
		return nil, err
	}
	return &Template{Name: name, Src: src, Body: body, env: e}, nil
}

func trimTrailingNewline(toks []token) {
	for i := len(toks) - 1; i >= 0; i-- {
		if toks[i].kind == tokText {
			toks[i].val = strings.TrimSuffix(toks[i].val, "\n")
			return
		}
		if toks[i].kind != tokEOF {
			return
		}
	}
}

// load fetches and parses a named template, caching the result.
func (e *Environment) load(name string) (*Template, error) {
	e.mu.Lock()
	if t, ok := e.cache[name]; ok {
		e.mu.Unlock()
		return t, nil
	}
	e.mu.Unlock()

	if e.Loader == nil {
		return nil, fmt.Errorf("no template loader is configured, so %q cannot be resolved", name)
	}
	src, display, err := e.Loader.Load(name)
	if err != nil {
		return nil, err
	}
	t, err := e.Parse(src, display)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.cache[name] = t
	e.mu.Unlock()
	return t, nil
}

// SourceMapEntry ties a line of rendered output back to the template
// position that produced it.
type SourceMapEntry struct {
	OutLine int
	Pos     Pos
}

// Result is a render's output and the source map that lets the YAML stage
// report an error at the line the operator wrote rather than at the line
// the renderer produced. SPEC section 10.1.4.
type Result struct {
	Output    string
	SourceMap []SourceMapEntry
}

// MapLine resolves a 1-based output line to its template position.
func (r Result) MapLine(outLine int) (Pos, bool) {
	var best Pos
	found := false
	for _, e := range r.SourceMap {
		if e.OutLine <= outLine {
			best, found = e.Pos, true
			continue
		}
		break
	}
	return best, found
}

// Render executes a template against a context.
func (t *Template) Render(ctx map[string]any) (res Result, err error) {
	defer recoverInto(&err, t.Name, "rendering")
	b := &budget{
		deadline:      time.Now().Add(t.env.Opts.Timeout),
		maxIterations: t.env.Opts.MaxIterations,
		maxOutput:     t.env.Opts.MaxOutput,
	}
	r := newRenderer(t.env, b)
	r.scope = newScope(nil)
	for k, v := range t.env.Globals {
		r.scope.set(k, v)
	}
	for k, v := range ctx {
		r.scope.set(k, v)
	}
	if err := r.seed(t.Name); err != nil {
		return Result{}, err
	}

	if err := r.renderRoot(t); err != nil {
		return Result{}, err
	}
	return Result{Output: r.out.String(), SourceMap: r.srcMap}, nil
}

// recoverInto turns a panic inside the engine into an ordinary error.
//
// It is a second line, not the fix: each panic a template has been found
// to cause is fixed where it happens, and has a test there. But a filter
// is a few dozen lines of arithmetic on values the template chose, the
// hub compiles pillar in its own process, and a panic that escapes a
// render takes down whatever called it, so one more such slip should
// cost one render rather than the process. A recovered panic says so in
// its message, because it is a defect to report rather than a template
// to fix.
//
// It cannot help with the two failures that matter most here. A Go stack
// overflow and an allocation the runtime cannot satisfy are fatal errors,
// not panics, and recover never sees them; those are bounded before they
// happen, by maxExprDepth, MaxDepth, and the checks in checkBytes and
// checkItems.
func recoverInto(err *error, name, doing string) {
	p := recover()
	if p == nil {
		return
	}
	*err = &Error{
		Pos: Pos{File: name},
		Msg: fmt.Sprintf("internal error %s the template (a halostat defect, please report it): %v", doing, p),
	}
}

// RenderString is the one-shot form: parse and render in one call.
func (e *Environment) RenderString(src, name string, ctx map[string]any) (Result, error) {
	t, err := e.Parse(src, name)
	if err != nil {
		return Result{}, err
	}
	return t.Render(ctx)
}

// budget is the shared resource accounting for one render operation,
// including the macros and includes it reaches.
type budget struct {
	// callDepth counts macro calls in progress. It lives here rather than
	// on the renderer because a macro is called through the renderer it
	// was *defined* in, whose depth never changes; the budget is the one
	// thing every sub-renderer of a render shares.
	callDepth     int
	deadline      time.Time
	iterations    int64
	maxIterations int64
	output        int64
	maxOutput     int64
	checks        int
	// materialised counts the items of lists built by range(), list
	// repetition, permutations and combinations across the whole render. The per-call limit alone let a template hold as many
	// 10M-item lists as it had variables: thirty `range(9000000)` calls
	// in one render allocated 6.2 GB, each call individually allowed.
	materialised int64
	// built counts the bytes of the strings the render made: what each
	// filter, method, global function and string operator returned that
	// it was not given. A limit per string alone let a template hold as
	// many of them as it could put in a list: 500 `l.append('a' * 900)`
	// under a 1,000-byte limit held 450,000 bytes, and with the default
	// limits that is a 64 MiB string per iteration.
	built int64
}

// build charges a string of n bytes, made during the render, to it.
// The error has no position; the callers add theirs.
func (b *budget) build(n int64) error {
	b.built += n
	if b.built > b.maxOutput {
		return fmt.Errorf("strings built in this render would hold more than %d bytes in all", b.maxOutput)
	}
	return nil
}

// chargeResult charges what an operation returned, if it is a string it
// may have made, rather than one of its inputs handed back: `|string` of
// a string, `|trim` of a string with nothing to trim and `|default(x)`
// cost nothing. The comparison is cheap when it matters, because Go
// compares a string with itself by its pointer and length before its
// bytes.
//
// It is charged where every filter, method and global function returns,
// rather than in each one, so that a filter added later is charged
// without anybody remembering to. The cost of that is the few that
// return a string they found rather than made, `first` or `d.get(k)`,
// which would be charged for every lookup; those are named in
// selectsExisting. Leaving one out of that list over-counts, which
// refuses a template early. Charging in each builder instead would make
// the failure the other way, a builder nobody charged, which is the one
// that ends the process.
//
// A container is not measured: the strings in it were charged when they
// were made, and its items by materialise where that applies.
func (r *renderer) chargeResult(out any, inputs []any, what string, pos Pos) error {
	s, ok := out.(string)
	if !ok || s == "" {
		return nil
	}
	for _, in := range inputs {
		if is, ok := in.(string); ok && is == s {
			return nil
		}
	}
	if err := r.budget.build(int64(len(s))); err != nil {
		return errorf(pos, "%s: %v", what, err)
	}
	return nil
}

// selectsExisting names the filters and methods whose string result is
// always one they were given or found in a container, so is not built.
// method_call is here because the method it calls was charged by
// callValue already.
var selectsExisting = map[string]bool{
	// filters
	"attr": true, "d": true, "default": true, "first": true, "last": true,
	"max": true, "min": true, "random": true, "traverse": true,
	"method_call": true,
	// methods
	"get": true, "pop": true, "setdefault": true,
}

// materialise charges n items of a freshly built list to the render and
// refuses the call that takes the total past the iteration limit.
func (b *budget) materialise(n int64, what string, pos Pos) error {
	b.materialised += n
	if b.materialised > b.maxIterations {
		return errorf(pos, "%s: lists built in this render would hold more than %d items in all", what, b.maxIterations)
	}
	return nil
}

func (b *budget) tick(pos Pos) error {
	b.checks++
	// Checking the clock on every statement would dominate the run, so it
	// is sampled.
	if b.checks%512 == 0 && time.Now().After(b.deadline) {
		return errorf(pos, "template rendering exceeded its deadline")
	}
	return nil
}

func (b *budget) iterate(pos Pos) error {
	b.iterations++
	if b.iterations > b.maxIterations {
		return errorf(pos, "template exceeded the limit of %d loop iterations", b.maxIterations)
	}
	return nil
}

func (b *budget) write(n int, pos Pos) error {
	b.output += int64(n)
	if b.output > b.maxOutput {
		return errorf(pos, "template output exceeded the limit of %d bytes", b.maxOutput)
	}
	return nil
}

// A value built in memory is not output, so it is not charged to the
// output count: a list that is built and then only measured with `length`
// would otherwise count against a limit it never reaches. But it has to
// be bounded by something, because an allocation the runtime cannot
// satisfy is a fatal error, not a panic, and the hub compiles pillar in
// its own process. There are two bounds. One string may be no larger
// than all the output a render may write, and one list may hold no more
// items than a render may iterate over; each is checked before the
// allocation, with the size worked out in a way that cannot overflow,
// by the functions below. And what a render builds is counted across
// it, against the same two limits: the strings it makes by budget.build
// and the lists range(), `*` and the combinatorics make by
// budget.materialise. This comment used to say that a value built in
// memory "is not charged to the budget", and that was the gap: a limit
// per value held nothing to the number of values (DIVERGENCE 5.562).

// checkBytes refuses a string of n bytes.
func (r *renderer) checkBytes(n int64, what string, pos Pos) error {
	if n < 0 || n > r.opts.MaxOutput {
		return errorf(pos, "%s would exceed the %d byte output limit", what, r.opts.MaxOutput)
	}
	return nil
}

// checkItems refuses a list of n items.
func (r *renderer) checkItems(n int64, what string, pos Pos) error {
	if n < 0 || n > r.opts.MaxIterations {
		return errorf(pos, "%s would produce more than %d items", what, r.opts.MaxIterations)
	}
	return nil
}

// chargeList is for a list about to be built of n items: checkItems, and
// then the render's materialise budget, as range() and the combinatorics
// are charged. checkItems alone bounds one list; a render could build as
// many as it liked and hold them all, which is how list concatenation,
// append and extend held tens of gigabytes, and zip built nine million
// rows with no check at all (findings 54, 57 and 59 of the 2026-12-10
// audit, DIVERGENCE 5.895).
//
// Every copy is charged whole, because each is a new list the render may
// keep. A list grown one append at a time is therefore charged the sum of
// its lengths, which under the default ten million is about 4,400 items
// built that way in one render.
func (r *renderer) chargeList(n int64, what string, pos Pos) error {
	if err := r.checkItems(n, what, pos); err != nil {
		return err
	}
	return r.budget.materialise(n, what, pos)
}

// mulWithin reports whether a*b <= limit, for non-negative a and b,
// without computing a product that could wrap. 'ab' * (1 << 62) wraps
// to a small number when multiplied out, which is how a length check
// written as a multiplication let an allocation through.
func mulWithin(a, b, limit int64) bool {
	if a < 0 || b < 0 {
		return false
	}
	if a == 0 || b == 0 {
		return true
	}
	return a <= limit/b
}

// replaceWithin reports whether strings.Replace(s, old, nw, n) would be
// no longer than limit, without building it. The result grows by
// len(nw)-len(old) at each replacement, and the template chooses both
// strings and, through an empty old string, which matches between every
// character, almost the count too: replacing the empty string in a
// 1 MiB string with 200 bytes was 210 MB against a 64 MiB limit.
// strings.Count counts exactly the matches Replace makes, empty matches
// included, and a negative n is every match in both.
func replaceWithin(s, old, nw string, n int, limit int64) bool {
	grow := int64(len(nw)) - int64(len(old))
	if grow <= 0 {
		return true
	}
	count := int64(strings.Count(s, old))
	if n >= 0 && int64(n) < count {
		count = int64(n)
	}
	return mulWithin(count, grow, limit-int64(len(s)))
}

// joinWithin reports whether strings.Join(parts, sep) would be no longer
// than limit, without building it. The separator is repeated once
// between each pair of items, so its length is multiplied by a count
// the template chose, and the product is checked by division for the
// reason mulWithin gives.
func joinWithin(parts []string, sep string, limit int64) bool {
	var total int64
	for _, p := range parts {
		total += int64(len(p))
		if total > limit {
			return false
		}
	}
	if len(parts) < 2 {
		return true
	}
	return mulWithin(int64(len(sep)), int64(len(parts)-1), limit-total)
}

// rangeLen is the number of items range(start, stop, step) produces,
// worked out in unsigned arithmetic: stop - start overflows int64 for
// range(-9223372036854775807, 9223372036854775807), and the old
// expression went negative, was clamped to zero, and passed the item
// limit, leaving the loop to append some 1.8e19 items (the audit's
// reading of the code; not run, because running it is the failure). ok
// is false when the count does not fit in an int64, which is past any
// limit anyway.
func rangeLen(start, stop, step int64) (n int64, ok bool) {
	var span, by uint64
	switch {
	case step > 0 && start < stop:
		span, by = uint64(stop)-uint64(start), uint64(step)
	case step < 0 && start > stop:
		// -step overflows for the most negative step, so negate in
		// unsigned arithmetic.
		span, by = uint64(start)-uint64(stop), uint64(-(step+1))+1
	default:
		return 0, true
	}
	c := span / by
	if span%by != 0 {
		c++
	}
	if c > math.MaxInt64 {
		return 0, false
	}
	return int64(c), true
}

// seed keys the random source of SPEC section 10.2.4 for one template:
// repeatable for a given seed and name, and unpredictable without the
// seed (randomStream, DIVERGENCE 5.799).
func (r *renderer) seed(name string) error {
	s, err := newRandomStream(r.env.Opts.RandomSeed, name, r.env.Opts.Nondeterministic)
	if err != nil {
		return err
	}
	r.rnd = s
	return nil
}

func sortedKeysOf[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sortStrings(out)
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// installGlobals adds the callables Jinja exposes without an import.
func installGlobals(e *Environment) {
	e.Globals["range"] = funcValue{"range", func(args []any, _ map[string]any) (any, error) {
		var start, stop, step int64 = 0, 0, 1
		switch len(args) {
		case 1:
			stop, _ = asInt(args[0])
		case 2:
			start, _ = asInt(args[0])
			stop, _ = asInt(args[1])
		case 3:
			start, _ = asInt(args[0])
			stop, _ = asInt(args[1])
			step, _ = asInt(args[2])
		default:
			return nil, fmt.Errorf("range() takes one to three arguments")
		}
		if step == 0 {
			return nil, fmt.Errorf("range() step cannot be zero")
		}
		// The result is materialised, so it is bounded by the same limit
		// that bounds a loop.
		n, ok := rangeLen(start, stop, step)
		if !ok {
			return nil, fmt.Errorf("range() would produce more items than an int64 can count, past the limit of %d", e.Opts.MaxIterations)
		}
		if n > e.Opts.MaxIterations {
			return nil, fmt.Errorf("range() would produce %d items, past the limit of %d", n, e.Opts.MaxIterations)
		}
		// Each item is computed from its index rather than by stepping a
		// counter, because the counter overflows on the way past stop
		// when stop is within one step of the int64 limit, wraps, and is
		// below stop again: range(9223372036854775800,
		// 9223372036854775807, 5) had not ended after a minute, appending
		// all the while, when it was tried against the old code. start + i*step for i < n
		// lies between start and stop, so even where i*step on its own
		// wraps, Go's wrapping arithmetic lands the sum on that value.
		out := make([]any, n)
		for i := int64(0); i < n; i++ {
			out[i] = start + i*step
		}
		return out, nil
	}}

	// dict is Python's: a mapping, or a sequence of pairs, then keywords
	// over the top. It read only a mapping and returned {} for anything
	// else, without a word, so `dict([('a', 1)])` -- the usual way to build
	// a mapping from a loop -- rendered an empty one (issue 321, M-52).
	// The errors are Python's, captured from jinja2 3.1.2. Keywords arrive
	// here as a Go map, so they go in sorted where Python keeps the order
	// they were written; that difference is still open.
	e.Globals["dict"] = funcValue{"dict", func(args []any, kwargs map[string]any) (any, error) {
		if len(args) > 1 {
			return nil, fmt.Errorf("dict expected at most 1 argument, got %d", len(args))
		}
		m := value.NewMap(len(kwargs))
		if len(args) == 1 {
			// The pairs' first items become keys (see the dict literal
			// in eval.go for why a key is measured).
			if err := checkValueBytes(args[0], "dict()", e.Opts.MaxOutput); err != nil {
				return nil, err
			}
			if err := dictUpdate(m, args[0]); err != nil {
				return nil, err
			}
		}
		for _, k := range sortedKeysOf(kwargs) {
			m.Set(k, kwargs[k])
		}
		return m, nil
	}}

	e.Globals["namespace"] = funcValue{"namespace", func(args []any, kwargs map[string]any) (any, error) {
		ns := newNamespace()
		if len(args) == 1 {
			if src, ok := args[0].(*value.Map); ok {
				for _, en := range src.Entries() {
					ns.m.Set(en.Key, en.Val)
				}
			}
		}
		for _, k := range sortedKeysOf(kwargs) {
			ns.m.Set(k, kwargs[k])
		}
		return ns, nil
	}}

	e.Globals["lipsum"] = funcValue{"lipsum", func([]any, map[string]any) (any, error) {
		return nil, fmt.Errorf("lipsum() is not supported")
	}}
}

// dictUpdate is the positional half of Python's dict(): a mapping is
// copied, and any other sequence must hold pairs, each a two-element list,
// tuple or string.
func dictUpdate(m *value.Map, src any) error {
	var items []any
	switch v := src.(type) {
	case *value.Map:
		for _, en := range v.Entries() {
			m.Set(en.Key, en.Val)
		}
		return nil
	case []any:
		items = v
	case Tuple:
		items = v
	default:
		return fmt.Errorf("dict() takes a mapping or a list of pairs, not %s", typeName(src))
	}
	for i, it := range items {
		var pair []any
		switch p := it.(type) {
		case []any:
			pair = p
		case Tuple:
			pair = p
		case string:
			for _, r := range p {
				pair = append(pair, string(r))
			}
		default:
			return fmt.Errorf("cannot convert dictionary update sequence element #%d to a sequence", i)
		}
		if len(pair) != 2 {
			return fmt.Errorf("dictionary update sequence element #%d has length %d; 2 is required", i, len(pair))
		}
		m.Set(pair[0], pair[1])
	}
	return nil
}
