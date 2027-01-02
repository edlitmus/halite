package hub

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// A 503 carrying CodeInternal is what transport.Unreachable reads as "the
// hub is away, try again", and a node that reads it that way keeps
// retrying or serves what it last had. That is right for a hub that is
// stopping, and wrong for a hub answering "I do not do this": a hub with
// no file_roots said so with CodeInternal, and its nodes waited on it for
// good (issue 1297, DIVERGENCE 5.1015). The fix gave that answer its own
// code. Nothing stopped the next "not configured" 503 from being written
// the old way.
//
// So every such site is listed here with the reason no node misreads it,
// and a new one fails until somebody writes its reason down, or gives the
// answer a code of its own as files (CodeNoFiles) and pillar
// (CodeNoPillar) have. Keyed by file and enclosing function, with a count,
// so that a second 503 added beside a listed one is caught too.
//
// The reasons were traced by reading the code on 2027-01-01 (the comment
// on issue 1297), not by running a hub without each store.
var internalUnavailable = map[string]struct {
	count  int
	reason string
}{
	// Read by nodes.
	"anchors.go evidenceAnchor": {2, "the anchor store: serve opens it or exits, so it is never nil on a running hub. No enrollment CA only precedes " +
		"serve's first start, and the node's anchorFailed logs the hub's sentence once and never asks Unreachable"},
	"events.go events":     {1, "the event bus: serve opens it or exits, so it is never nil on a running hub"},
	"grains.go grainsPush": {1, "the node cache: serve opens it or exits, so it is never nil on a running hub"},
	"jobs.go returned":     {1, "the job cache: serve opens it or exits, so it is never nil on a running hub"},
	"mine.go minePublish":  {1, "the mine store: serve opens it or exits, so it is never nil on a running hub"},
	"inflight.go track": {1, "the hub is stopping: transient, and Unreachable is right to say so " +
		"(transport's unreachable_test, the hub-stopping row)"},

	// Behind s.operator: no node can call them.
	"events.go eventStream": {1, "operator-only (`event listen`); the event bus is never nil on a running hub"},
	"jobs.go jobStatus":     {1, "operator-only; the job cache is never nil on a running hub"},
	"jobs.go kill":          {1, "operator-only; the job cache is never nil on a running hub"},
	"jobs.go resume":        {1, "operator-only; the job cache is never nil on a running hub"},
	"metrics_endpoint.go metricsExposition": {1, "operator-only, and `metrics: false` is a setting, not an outage: " +
		"Prometheus sees no series, which is what alerting on `up` expects"},
}

func TestEveryInternal503IsOneNoNodeReadsAsAnOutage(t *testing.T) {
	found := internal503Sites(t)

	var keys []string
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		want, listed := internalUnavailable[k]
		switch {
		case !listed:
			t.Errorf("%s answers 503 with CodeInternal, which a node reads as the hub being away. "+
				"If the hub is saying it does not do something, give it a code of its own "+
				"(as CodeNoFiles, issue 1297); otherwise list it here with why no node misreads it",
				k)
		case want.count != found[k]:
			t.Errorf("%s answers 503 with CodeInternal %d times, and %d are listed; "+
				"each one needs its reason", k, found[k], want.count)
		}
	}
	for k := range internalUnavailable {
		if found[k] == 0 {
			t.Errorf("%s is listed but no longer answers 503 with CodeInternal; take it out", k)
		}
	}
}

// internal503Sites counts, per "file function", the calls
// transport.WriteError(_, http.StatusServiceUnavailable, transport.CodeInternal, _)
// in this package's non-test source.
func internal503Sites(t *testing.T) map[string]int {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	fset := token.NewFileSet()
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		src, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, p, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if ok && isSelector(call.Fun, "transport", "WriteError") && len(call.Args) == 4 &&
					isSelector(call.Args[1], "http", "StatusServiceUnavailable") &&
					isSelector(call.Args[2], "transport", "CodeInternal") {
					found[p+" "+fn.Name.Name]++
				}
				return true
			})
		}
	}
	if len(found) == 0 {
		t.Fatal("no 503 sites found at all: the audit is not reading the source it thinks it is")
	}
	return found
}

func isSelector(e ast.Expr, pkg, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg
}
