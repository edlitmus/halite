// Package target evaluates a target expression against a node.
//
// Targeting is evaluated on the hub, against the last-known grains,
// pillar, and connection state of each node. Salt evaluates most target
// types on the managed endpoint instead, which means every endpoint sees
// every job, and a compromised one learns the target expression and
// arguments of jobs meant for others. Here a node receives only the jobs
// it matched. SPEC section 8.
//
// The same matchers evaluate a top file, which is why this package is
// shared by the state compiler and the pillar compiler.
package target

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/halostat/halostat/internal/fnmatch"
	"github.com/halostat/halostat/internal/regexcompat"
	"github.com/halostat/halostat/internal/value"
)

// Kind names a target type. The flags are Salt's, so operator muscle
// memory transfers.
type Kind int

const (
	// Glob matches the node ID with Salt's glob, fnmatch. The default.
	Glob Kind = iota
	// List is an exact set of node IDs, flag -L.
	List
	// Regex matches the node ID, flag -E. RE2 only.
	Regex
	// Grain matches a colon-delimited grain path, flag -G.
	Grain
	// GrainRegex matches a grain with a pattern, flag -P.
	GrainRegex
	// Pillar matches compiled pillar, flag -I.
	Pillar
	// PillarRegex matches compiled pillar with a pattern, flag -J.
	PillarRegex
	// Subnet matches an address or a CIDR against the ipv4 and ipv6
	// grains, flag -S.
	Subnet
	// Nodegroup names a compound expression from configuration, flag -N.
	Nodegroup
	// Compound is the full expression grammar, flag -C.
	Compound
)

// String is the name a kind is written by: the long form of the flag,
// so that a job record says `grain` rather than a number nobody can
// read six months later.
func (k Kind) String() string {
	switch k {
	case Glob:
		return "glob"
	case List:
		return "list"
	case Regex:
		return "pcre"
	case Grain:
		return "grain"
	case GrainRegex:
		return "grain_pcre"
	case Pillar:
		return "pillar"
	case PillarRegex:
		return "pillar_pcre"
	case Subnet:
		return "ipcidr"
	case Nodegroup:
		return "nodegroup"
	case Compound:
		return "compound"
	}
	return "unknown"
}

// kindLetters map the compound-expression type sigils to kinds.
var kindLetters = map[string]Kind{
	"G": Grain,
	"P": GrainRegex,
	"I": Pillar,
	"J": PillarRegex,
	"L": List,
	"S": Subnet,
	"E": Regex,
	"N": Nodegroup,
}

// KindFromFlag resolves a CLI flag letter to a kind.
func KindFromFlag(flag string) (Kind, bool) {
	switch flag {
	case "", "glob":
		return Glob, true
	case "L", "list":
		return List, true
	case "E", "pcre":
		return Regex, true
	case "G", "grain":
		return Grain, true
	case "P", "grain_pcre":
		return GrainRegex, true
	case "I", "pillar":
		return Pillar, true
	case "J", "pillar_pcre":
		return PillarRegex, true
	case "S", "ipcidr":
		return Subnet, true
	case "N", "nodegroup":
		return Nodegroup, true
	case "C", "compound":
		return Compound, true
	}
	return Glob, false
}

// Node is everything a matcher may read about one node.
type Node struct {
	ID     string
	Grains *value.Map
	Pillar *value.Map
	// LoadPillar, when set, supplies the pillar the first time a pillar
	// leaf asks for it, and Pillar is not read.
	//
	// It exists because the hub has no pillar for a node until it
	// compiles one, and compiling is the expensive part of a target: a
	// render of the node's whole pillar tree, external sources and GPG
	// included. Filling Pillar in up front would compile it for every
	// candidate of every target with a pillar term anywhere in it, even
	// `L@web1 and I@role:web`, where only one node's answer can depend on
	// pillar at all. A loader is asked only by a leaf that is actually
	// evaluated, and `and`/`or` short-circuit, so a node decided by a
	// cheaper term first is never compiled for.
	//
	// A loader that cannot produce a pillar returns nil, which reads as
	// an empty one -- and an empty pillar is a wrong answer under `not`,
	// so the caller that installed the loader has to remember the
	// failure and refuse to use this node's result. The matcher cannot
	// do that itself: Match answers a boolean, and "undecided" is not
	// one.
	LoadPillar func() *value.Map
	// GrainsStale marks a node whose cached grains are older than
	// grain_stale_after, so a caller can annotate the result rather than
	// hide the hazard. SPEC section 8.3.
	GrainsStale bool
}

// Term is one leaf of a compiled target: what it consults, and by what
// key where it has one.
//
// It exists because a caller that has to *judge* a target cannot judge the
// text it was written as. `internal/pillar` enforces SPEC 12.4 -- a
// pillar top file may target only on trusted grains, and never on pillar
// -- and it did that by scanning the expression for `G@`, `I@` and `J@`.
// Two things escaped the scan.
//
// A nodegroup: `N@dbservers` carries no sigil of its own, and the
// expansion happens in here, after the scan. So `dbservers: G@role:db`
// made an untrusted grain target that the rule never saw. The worst shape
// of it was a negation -- `not G@role:db` inside a nodegroup -- because a
// pillar target evaluates against the trusted grains alone, so the term
// is always false, the negation is always true, and the secret intended
// for everything *except* the database hosts went to them with no
// diagnostic at all. DIVERGENCE 5.136.
//
// And a closing parenthesis: the scan ended a grain name at `:` or a
// space, so `not (G@fips_mode)` named the grain `fips_mode)`, which is in
// nobody's allowlist, and a legitimate expression was refused.
//
// A term is recorded where it is compiled, so an expansion is included by
// construction and a name is whatever the parser decided it was rather
// than whatever a second reader of the text guessed.
type Term struct {
	Kind Kind
	// Key is the grain or pillar path for the kinds that read one, and
	// empty for the kinds that match the node's identity.
	Key string
}

// Nodegroups resolves a nodegroup name to its expression. A nodegroup may
// reference another with N@name, to a depth of 10, and a cycle is a
// configuration error detected at load rather than at use.
type Nodegroups map[string]string

// Error is an unparseable or unusable expression. It names the offending
// token and its column, because a target expression that degrades into a
// broader match is how a job reaches a host it was never meant for.
type Error struct {
	Expr string
	Col  int
	Msg  string
}

func (e *Error) Error() string {
	if e.Col > 0 {
		return fmt.Sprintf("target expression %q: column %d: %s", e.Expr, e.Col, e.Msg)
	}
	return fmt.Sprintf("target expression %q: %s", e.Expr, e.Msg)
}

// Matcher is a compiled target expression.
type Matcher struct {
	kind  Kind
	expr  string
	ast   node
	group Nodegroups
	// terms is every leaf the expression compiled to, nodegroups
	// expanded. See Term.
	terms []Term
	// named is the IDs of an expression that is only a list, and isNamed
	// says whether it is. See Named.
	named   []string
	isNamed bool
}

// MaxExprLen bounds a target expression, of any kind.
//
// 5.291 left length uncapped on purpose, reasoning that once nesting was
// bounded a long target cost time and memory in a straight line and
// max_body bounded it. The line is steeper than that. Measured on
// darwin/arm64 with go1.27.3, compiling a 4 MiB target allocated some 32
// bytes a byte for an or-chain of names, bare or as `L@` terms, and some
// 8 for a `-L` list. At the 64 MiB a request body may be, that is some
// 2 GB for one request; with 5.501's globs compiled to regexps and kept,
// it was far worse (DIVERGENCE 5.559).
//
// 1 MiB is some 32 MB to compile at the steepest measured. It holds some
// fifty thousand names of twenty characters, or four thousand of the
// longest a node ID may be (pki.ValidateNodeID's 253), which is a larger
// estate than one hub serves. A long target is a list of names, and this
// is the bound on that; a glob in it is bounded far lower, by
// fnmatch.MaxPatternLen and maxPatternBytes.
const MaxExprLen = 1 << 20

// Compile prepares a target expression of the given kind. Compilation is
// separate from matching so that a bad expression is an error before any
// node is considered, and so that a top file with many entries compiles
// each one once.
func Compile(kind Kind, expr string, groups Nodegroups) (*Matcher, error) {
	if len(expr) > MaxExprLen {
		return nil, &Error{Expr: elide(expr), Msg: fmt.Sprintf(
			"the expression is %d bytes; the limit is %d", len(expr), MaxExprLen)}
	}
	m := &Matcher{kind: kind, expr: expr, group: groups}
	b := &budget{left: maxPatternBytes}
	switch kind {
	case Compound:
		p := &parser{src: expr, groups: groups, budget: b}
		ast, err := p.parse()
		if err != nil {
			return nil, err
		}
		m.ast, m.terms = ast, p.terms
		m.named, m.isNamed = p.named()
		return m, nil

	case Nodegroup:
		resolved, err := resolveNodegroup(expr, groups, 0, nil)
		if err != nil {
			return nil, err
		}
		p := &parser{src: resolved, groups: groups, budget: b}
		ast, err := p.parse()
		if err != nil {
			return nil, err
		}
		m.ast, m.terms = ast, p.terms
		m.named, m.isNamed = p.named()
		return m, nil

	default:
		leaf, err := compileLeaf(kind, expr, b)
		if err != nil {
			return nil, err
		}
		m.ast, m.terms = leaf, []Term{{Kind: kind, Key: leafKey(kind, expr)}}
		switch {
		case kind == List:
			m.named, m.isNamed = ListIDs(expr), true
		case kind == Glob && fnmatch.IsLiteral(expr):
			m.named, m.isNamed = []string{expr}, true
		}
		return m, nil
	}
}

// leafKey is the grain or pillar path a leaf consults, or empty.
func leafKey(kind Kind, expr string) string {
	switch kind {
	case Grain, GrainRegex, Pillar, PillarRegex:
		key, _, err := splitKeyValue(expr)
		if err != nil {
			return ""
		}
		return key
	}
	return ""
}

// CompileAuto guesses the kind from the expression, which is how a top
// file entry is written: a bare glob unless it carries a compound sigil.
func CompileAuto(expr string, groups Nodegroups) (*Matcher, error) {
	if looksCompound(expr) {
		return Compile(Compound, expr, groups)
	}
	return Compile(Glob, expr, groups)
}

// looksCompound reports whether an expression uses the compound grammar.
func looksCompound(expr string) bool {
	if strings.ContainsAny(expr, "()") {
		return true
	}
	for word := range strings.FieldsSeq(expr) {
		switch word {
		case "and", "or", "not":
			return true
		}
		if i := strings.Index(word, "@"); i > 0 {
			if _, ok := kindLetters[word[:i]]; ok {
				return true
			}
		}
	}
	return false
}

// Match evaluates the expression against a node.
func (m *Matcher) Match(n Node) bool {
	if m.ast == nil {
		return false
	}
	return m.ast.match(n)
}

// Named is the node IDs this target can match, when it is nothing but a
// list of them, or one name with no wildcard in it: `-L a,b`, `L@a,b`,
// `web1`, or a nodegroup that expands to one of those. A glob without
// `*?[` matches only itself (fnmatch.IsLiteral).
//
// The second result is false for every other target, and then the IDs
// are not an answer, because a glob, a grain or a `not` can reach nodes
// the expression never names.
//
// It exists so that a caller deciding which nodes to look at does not
// have to look at all of them to find the one a list names. The
// dispatcher evaluated a one-node target against every node in the
// estate, for every job, which is what held a reaction to a few hundred
// jobs a second on a hub with 8,000 nodes. The caller must still ask
// Match about each: this says where to look, not what matches.
func (m *Matcher) Named() ([]string, bool) {
	if !m.isNamed {
		return nil, false
	}
	return slices.Clone(m.named), true
}

// Expr returns the source expression, for a diagnostic.
func (m *Matcher) Expr() string { return m.expr }

// Terms is every leaf this matcher compiled to, with nodegroups already
// expanded. See Term: a caller that has to decide whether a target is
// permitted must read this rather than the expression's text.
func (m *Matcher) Terms() []Term {
	out := make([]Term, len(m.terms))
	copy(out, m.terms)
	return out
}

// ReadsPillar says whether any leaf of this target, nodegroups expanded,
// is a pillar term (`I@`, `J@`, or the pillar kinds). Whoever evaluates
// such a target reads the compiled pillar of every node it is tested
// against, and which nodes match tells the caller what that pillar
// holds; so the hub asks this before it lets a caller write one
// (DIVERGENCE 5.824, 5.839). Like IdentityOnly it reads the leaves
// rather than the text, so a term behind `N@` or `not` counts.
func (m *Matcher) ReadsPillar() bool {
	for _, term := range m.terms {
		if term.Kind == Pillar || term.Kind == PillarRegex {
			return true
		}
	}
	return false
}

// IdentityOnly says whether this target's answer for a node depends on
// nothing but the node's ID: every leaf, nodegroups expanded, is a glob,
// a list or a regex of IDs. `*`, `web*`, `L@a,b` and `not E@^db` are;
// anything with a grain, pillar or subnet term anywhere in it is not,
// even where short-circuiting would never reach that term.
//
// It exists so that a caller can match such a target without fetching
// what it holds about each node. The dispatcher read every node's cached
// grains to evaluate `*`, and on a hub whose cache directory was being
// written -- 20,000 nodes connecting for the first time, on UFS -- those
// reads waited behind the writes, and the first job took about 100 s
// to resolve a target that reads no grains (DIVERGENCE 5.797).
//
// It is decided from Terms, which every leaf records where it is
// compiled, rather than from the text, for the reasons Term gives.
func (m *Matcher) IdentityOnly() bool {
	if len(m.terms) == 0 {
		return false
	}
	for _, t := range m.terms {
		switch t.Kind {
		case Glob, List, Regex:
		default:
			return false
		}
	}
	return true
}

// resolveNodegroup expands a nodegroup name into its expression, following
// N@ references and refusing a cycle.
func resolveNodegroup(name string, groups Nodegroups, depth int, seen []string) (string, error) {
	const maxDepth = 10
	if depth > maxDepth {
		return "", &Error{Expr: name, Msg: fmt.Sprintf("nodegroup references nest deeper than %d levels", maxDepth)}
	}
	for _, s := range seen {
		if s == name {
			return "", &Error{
				Expr: name,
				Msg:  fmt.Sprintf("nodegroup cycle: %s -> %s", strings.Join(seen, " -> "), name),
			}
		}
	}
	expr, ok := groups[name]
	if !ok {
		return "", &Error{Expr: name, Msg: fmt.Sprintf("nodegroup %q is not defined", name)}
	}

	seen = append(seen, name)
	var out strings.Builder
	for i := 0; i < len(expr); i++ {
		if !strings.HasPrefix(expr[i:], "N@") {
			out.WriteByte(expr[i])
			continue
		}
		j := i + 2
		for j < len(expr) && expr[j] != ' ' && expr[j] != ')' && expr[j] != '(' {
			j++
		}
		inner, err := resolveNodegroup(expr[i+2:j], groups, depth+1, seen)
		if err != nil {
			return "", err
		}
		out.WriteString("( " + inner + " )")
		i = j - 1
	}
	return out.String(), nil
}

// ValidateNodegroups checks every nodegroup at load rather than at use, so
// that a cycle or a missing reference is a configuration error the
// operator sees at start.
func ValidateNodegroups(groups Nodegroups) error {
	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	sortStrings(names)
	for _, name := range names {
		expanded, err := resolveNodegroup(name, groups, 0, nil)
		if err != nil {
			return err
		}
		// A budget of its own, as Compile gives a group named alone, so
		// that a group which passes here passes when it is used.
		p := &parser{src: expanded, groups: groups, budget: &budget{left: maxPatternBytes}}
		if _, err := p.parse(); err != nil {
			return fmt.Errorf("nodegroup %q: %w", name, err)
		}
	}
	return nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// ---- leaf matchers ----

type node interface{ match(Node) bool }

type funcNode func(Node) bool

func (f funcNode) match(n Node) bool { return f(n) }

// maxPatternBytes bounds the globs and regular expressions one target
// expression compiles, counted together and nodegroups included.
//
// fnmatch.MaxPatternLen bounds one glob, which is not enough by itself:
// an expression is many terms, and before this a request of 64 MiB could
// be 64,000 globs of 1 KiB each at some 0.6 MB apiece to compile. Measured
// on darwin/arm64 with go1.27.3, the dearest glob shape cost some 570
// bytes a character to compile and kept some 120. A regular expression
// costs less: 32 KiB of `.*a` allocated some 440 a character and kept 83,
// and an alternation of names 51 and 2. So 32 KiB is at most some 20 MB of
// work and 4 MB held while the job is dispatched. It is spent only by what is compiled:
// a node name, or any term with no `*?[`, is a literal and costs nothing,
// so the long targets 5.291 kept -- lists of names -- are untouched.
// 32 KiB is some three hundred 100-byte globs in one expression, or an
// `E@` alternation of a thousand short names. DIVERGENCE 5.559.
const maxPatternBytes = 32 << 10

// budget is what is left of maxPatternBytes for one expression.
type budget struct{ left int }

func (b *budget) spend(expr string, n int) error {
	if n > b.left {
		return &Error{Expr: elide(expr), Msg: fmt.Sprintf(
			"the expression's globs and regular expressions exceed the budget of %d bytes for one target", maxPatternBytes)}
	}
	b.left -= n
	return nil
}

// elide shortens an expression quoted in an error, which for the
// expressions these limits refuse is long by definition, and goes to a
// log line and an API response.
func elide(expr string) string {
	const keep = 64
	if len(expr) <= keep {
		return expr
	}
	return fmt.Sprintf("%s... (%d bytes)", expr[:keep], len(expr))
}

// compileGlob compiles one glob of an expression, spending the budget on
// it unless it is a literal. `*` is every node, and costs nothing.
func compileGlob(expr, pattern string, b *budget) (func(string) bool, error) {
	if pattern == "*" {
		return func(string) bool { return true }, nil
	}
	// fnmatch.Compile refuses a glob over fnmatch.MaxPatternLen. It runs
	// before the budget is spent so that an over-long glob is reported as
	// that rather than as the budget. It costs at most one glob's compile
	// past the budget, because the first term over it ends the parse.
	p, err := fnmatch.Compile(pattern)
	if err != nil {
		return nil, &Error{Expr: elide(expr), Msg: err.Error()}
	}
	if !fnmatch.IsLiteral(pattern) {
		if err := b.spend(expr, len(pattern)); err != nil {
			return nil, err
		}
	}
	return p.Match, nil
}

func compileLeaf(kind Kind, expr string, b *budget) (node, error) {
	switch kind {
	case Glob:
		match, err := compileGlob(expr, expr, b)
		if err != nil {
			return nil, err
		}
		return funcNode(func(n Node) bool { return match(n.ID) }), nil

	case List:
		ids := map[string]bool{}
		for _, id := range ListIDs(expr) {
			ids[id] = true
		}
		return funcNode(func(n Node) bool { return ids[n.ID] }), nil

	case Regex:
		if err := b.spend(expr, len(expr)); err != nil {
			return nil, err
		}
		re, err := regexcompat.Compile(expr)
		if err != nil {
			return nil, &Error{Expr: expr, Msg: err.Error()}
		}
		return funcNode(func(n Node) bool { return re.MatchString(n.ID) }), nil

	case Grain, Pillar:
		cands, err := splitCandidates(expr)
		if err != nil {
			return nil, err
		}
		// Every reading is compiled here, once, rather than at each
		// match. Each is a pattern of its own, so each spends the
		// budget: a target of n colons is n patterns, and their lengths
		// add up to the square of n.
		for i := range cands {
			if cands[i].glob, err = compileGlob(expr, cands[i].pattern, b); err != nil {
				return nil, err
			}
		}
		pick := pickGrains
		if kind == Pillar {
			pick = pickPillar
		}
		walk := alongPath(expr, cands)
		return funcNode(func(n Node) bool {
			return walk(pick(n), func(c keyValue, v any) bool {
				return matchScalarOrList(v, c.glob)
			})
		}), nil

	case GrainRegex, PillarRegex:
		cands, err := splitCandidates(expr)
		if err != nil {
			return nil, err
		}
		// The last split is the one that has always been read, so its
		// pattern is the one whose error is reported. A pattern from an
		// earlier split that does not compile is a split that does not
		// apply, not a mistake in the expression.
		for i := range cands {
			if err := b.spend(expr, len(cands[i].pattern)); err != nil {
				return nil, err
			}
			re, err := regexcompat.Compile(cands[i].pattern)
			if err != nil {
				if i == 0 {
					return nil, &Error{Expr: expr, Msg: err.Error()}
				}
				continue
			}
			cands[i].re = re
		}
		pick := pickGrains
		if kind == PillarRegex {
			pick = pickPillar
		}
		walk := alongPath(expr, cands)
		return funcNode(func(n Node) bool {
			return walk(pick(n), func(c keyValue, v any) bool {
				return c.re != nil && matchScalarOrList(v, c.re.MatchString)
			})
		}), nil

	case Subnet:
		return compileSubnet(expr)
	}
	return nil, &Error{Expr: expr, Msg: "unsupported target type"}
}

func pickGrains(n Node) any {
	if n.Grains == nil {
		return value.NewMap(0)
	}
	return n.Grains
}

func pickPillar(n Node) any {
	if n.LoadPillar != nil {
		if m := n.LoadPillar(); m != nil {
			return m
		}
		return value.NewMap(0)
	}
	if n.Pillar == nil {
		return value.NewMap(0)
	}
	return n.Pillar
}

// splitKeyValue divides `os_family:Debian` into its parts. A grain target
// without a value matches the grain's presence.
func splitKeyValue(expr string) (key, pattern string, err error) {
	i := strings.LastIndex(expr, ":")
	if i < 0 {
		return expr, "*", nil
	}
	key, pattern = expr[:i], expr[i+1:]
	if key == "" {
		return "", "", &Error{Expr: expr, Msg: "the grain or pillar name is empty"}
	}
	return key, pattern, nil
}

// keyValue is one way of reading `a:b:c` as a grain path and a pattern.
type keyValue struct {
	key, pattern string
	re           *regexp.Regexp
	glob         func(string) bool
}

// splitCandidates is every reading of a grain or pillar target as a path
// and a pattern, the last colon first.
//
// Splitting at the last colon alone made a value that contains one
// unreachable: `G@hwaddr_interfaces:eth0:aa:bb:cc:dd:ee:ff` looked for the
// path `hwaddr_interfaces:eth0:aa:bb:cc:dd:ee` and the value `ff`, which
// no node has, so a MAC address, an IPv6 address or a host:port value
// could not be targeted. Salt's subdict_match tries each split point and
// matches if any does, which is what this does. A reading that names an
// empty path is skipped. DIVERGENCE 5.537.
func splitCandidates(expr string) ([]keyValue, error) {
	if !strings.Contains(expr, ":") {
		return []keyValue{{key: expr, pattern: "*"}}, nil
	}
	var out []keyValue
	for i := len(expr) - 1; i >= 0; i-- {
		if expr[i] != ':' || i == 0 {
			continue
		}
		out = append(out, keyValue{key: expr[:i], pattern: expr[i+1:]})
	}
	if len(out) == 0 {
		return nil, &Error{Expr: expr, Msg: "the grain or pillar name is empty"}
	}
	return out, nil
}

// alongPath returns a walk that tries every candidate reading of expr
// against one node's data, as Traverse of each candidate's path would,
// but walking the path once.
//
// Every candidate's path is a prefix of expr's `:`-separated parts, so
// the candidate whose path has d parts is tried when the walk is d steps
// down, and the walk stops at the first part the data does not have.
// Calling Traverse for each candidate scanned the whole path again for
// each: a pillar target of a 1 MiB path and a few hundred trailing
// colons read a gigabyte per node (finding 89 of the 2026-12-10 audit,
// DIVERGENCE 5.903). Now it is one pass of the path per node.
func alongPath(expr string, cands []keyValue) func(root any, try func(keyValue, any) bool) bool {
	parts := strings.Split(expr, ":")
	at := make([]int, len(parts)+1)
	for i := range at {
		at[i] = -1
	}
	deepest := 0
	for i, c := range cands {
		// An empty path is the root itself, as Traverse has it, not a
		// lookup of the key "".
		d := 0
		if c.key != "" {
			d = strings.Count(c.key, ":") + 1
		}
		at[d] = i
		deepest = max(deepest, d)
	}
	return func(root any, try func(keyValue, any) bool) bool {
		if i := at[0]; i >= 0 && try(cands[i], root) {
			return true
		}
		cur := root
		for d := 1; d <= deepest; d++ {
			next, ok := value.Step(cur, parts[d-1])
			if !ok {
				return false
			}
			cur = next
			if i := at[d]; i >= 0 && try(cands[i], cur) {
				return true
			}
		}
		return false
	}
}

// matchScalarOrList applies a predicate to a value, or to any member when
// the value is a list. Salt's ipv4 and roles grains are lists, and a target
// that only matched scalars would silently miss them.
func matchScalarOrList(v any, pred func(string) bool) bool {
	switch t := v.(type) {
	case []any:
		for _, item := range t {
			if pred(value.KeyString(item)) {
				return true
			}
		}
		return false
	case *value.Map:
		return false
	default:
		return pred(value.KeyString(v))
	}
}

// ListIDs splits a list target, flag -L, into the node IDs it names:
// comma-separated, each trimmed, empty elements dropped.
//
// Exported because authorization has to read a list exactly as dispatch
// does. The policy authorizes each element as one node, and a policy
// that split on commas but not on surrounding spaces -- or dropped empty
// elements where dispatch kept them -- would be deciding about a
// different set of nodes from the one the job reaches. One function is
// the only way the two cannot drift. DIVERGENCE 5.296.
func ListIDs(expr string) []string {
	var out []string
	for _, id := range strings.Split(expr, ",") {
		if id = strings.TrimSpace(id); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// MatchGlob reports whether a node ID matches a glob, by the same rule
// the fleet is targeted with.
//
// Exported so that a bootstrap token's node scope and a job's target
// cannot come to disagree about what `web*.example` means.
func MatchGlob(pattern, nodeID string) bool { return globMatch(pattern, nodeID) }

// globMatch is Salt's glob, Python's fnmatch, over the whole string.
//
// It was path.Match, whose `[!1]` is a set of `!` and `1` and whose negation
// is `[^1]`, the reverse of fnmatch and of a shell: `web[!1]*` reached web1 and
// skipped web2. Its `*` also stops at `/`, which a grain value can hold
// (`-G 'shell:*sh'` against `/bin/sh`). A node ID holds no `/`, so for IDs only
// the brackets differ. DIVERGENCE 5.501.
//
// It is for a pattern from configuration -- a policy's target, a token's
// node scope, a relay's globs -- and goes through fnmatch.Match, which
// caches. A target in a request is compiled by compileGlob, which bounds
// it and keeps nothing once the job is dispatched. DIVERGENCE 5.559.
func globMatch(pattern, s string) bool {
	if pattern == "*" {
		return true
	}
	return fnmatch.Match(pattern, s)
}

// compileSubnet matches an address or a CIDR against the node's address
// grains, the way Salt's ipcidr matcher does
// (salt/matchers/ipcidr_match.py, 3007.1). Issue 614 found three places it
// did not (DIVERGENCE 5.614), and asking Salt showed the issue's own
// expectation was wrong about one of them; the answers are in
// testdata/ipcidr-salt3007.json, which the tests hold this to.
//
// The rules, as Salt runs them:
//
//   - The expression's family picks the grain. An IPv4 expression reads
//     only `ipv4` and an IPv6 one only `ipv6`, and an IPv4-mapped address
//     (`::ffff:10.0.0.1`) is IPv6. So `-S ::ffff:10.0.0.1` does not reach
//     the grain `10.0.0.1`, and `-S 10.0.0.2` does not reach the mapped
//     grain `::ffff:10.0.0.2`. This used to read both grains and unmap
//     every address, which gave the second of those a match Salt never
//     gives, and the mapped expression no match at all, because it was
//     compared still mapped against grains that had been unmapped.
//
//   - An address is compared as a string: the expression's canonical form
//     against each grain as it is written. A zone is part of both, so
//     `fe80::1%eth0` matches that grain and `fe80::1` does not. netip's
//     String and CPython's str agree on the canonical form -- the longest
//     run of zero groups compressed, the first on a tie, a single zero
//     group left alone, a mapped address dotted -- and the capture has a
//     row for each of those that a grain could spell differently.
//     A grain written in a non-canonical form, which halostat's own grain
//     collector never writes, is therefore not found by address, only by
//     network; that is what Salt does too.
//
//   - A network is a containment test on the parsed grain, and a zone does
//     not keep an address out: Salt's `fe80::/10` matches `fe80::1%eth0`.
//     netip's Prefix.Contains says no to any zoned address, so the zone
//     is dropped before asking. This is the row that made a link-local
//     grain unreachable by any network.
//
// One difference is kept on purpose and is not this function's to settle:
// Salt parses a network strictly, so `10.0.0.1/24` (host bits set) is an
// invalid target there and matches nothing, where here it is masked to
// `10.0.0.0/24`. The capture records Salt's answer; the test names the
// exception.
func compileSubnet(expr string) (node, error) {
	// Salt tries an address first and a network second, and so does
	// this: `fe80::1%eth0` is an address, and no prefix parses it.
	if addr, err := netip.ParseAddr(expr); err == nil {
		key := addressGrain(addr)
		want := addr.String()
		return funcNode(func(n Node) bool {
			return anyGrainAddress(n, key, func(s string) bool { return s == want })
		}), nil
	}
	prefix, err := netip.ParsePrefix(expr)
	if err != nil {
		return nil, &Error{Expr: expr, Msg: fmt.Sprintf("%q is neither an address nor a network", expr)}
	}
	p := prefix.Masked()
	return funcNode(func(n Node) bool {
		return anyGrainAddress(n, addressGrain(p.Addr()), func(s string) bool {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return false
			}
			return p.Contains(a.WithZone(""))
		})
	}), nil
}

// addressGrain is the grain an expression of a's family is matched
// against. An IPv4-mapped address is IPv6 here, as it is to Python's
// ipaddress: Is4 is false for it.
func addressGrain(a netip.Addr) string {
	if a.Is4() {
		return "ipv4"
	}
	return "ipv6"
}

// anyGrainAddress reports whether any string in the node's list grain
// key satisfies pred.
func anyGrainAddress(n Node, key string, pred func(string) bool) bool {
	if n.Grains == nil {
		return false
	}
	v, ok := n.Grains.Get(key)
	if !ok {
		return false
	}
	list, ok := v.([]any)
	if !ok {
		return false
	}
	for _, item := range list {
		if s, ok := item.(string); ok && pred(s) {
			return true
		}
	}
	return false
}
