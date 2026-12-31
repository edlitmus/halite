package specaudit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/repotree"
)

// SPEC 31's Integration row, held to the scenario that exercises it.
//
// The row names eight capabilities. Each is claimed by a step function of
// internal/integration whose comment carries the capability's marker on a
// line of its own, and this audit checks three things of every claim:
// the row still names the capability (and names nothing this table does
// not know), the marked function is referenced by a Test function in the
// same file, so the step runs rather than merely exists, and the function
// is not trivially small. The shape is upgrade_test.go's, with the
// substance measured per step rather than per file, because here one
// file holds every step and a file-wide count would let any one of them
// be emptied while the others carried it.
//
// What this cannot check, and does not claim: the row's first clause.
// "Containerized hub plus nodes across every tier 1 platform" is the
// later steps of plan.md item 36; the scenario is one host on loopback,
// and DIVERGENCE says so.
var integrationCapabilities = []struct {
	// Capability is SPEC 31's own word for it, matched against the row.
	Capability string
	// Marker is what a step function writes on a line of its comment.
	Marker string
}{
	{"enrollment", "integration:enrollment"},
	{"highstate", "integration:highstate"},
	{"pillar", "integration:pillar"},
	{"beacons", "integration:beacons"},
	{"reactors", "integration:reactors"},
	{"orchestration", "integration:orchestration"},
	{"agentless mode", "integration:agentless"},
	{"the API", "integration:api"},
}

// minIntegrationStepNodes is what a marked step's body must at least parse
// to. Every real step is several hundred nodes; a body emptied to a
// t.Log or a single call falls far under it.
const minIntegrationStepNodes = 80

// Every capability SPEC 31's Integration row names has a step that runs
// and does something, and no step claims a capability SPEC does not name.
func TestEveryIntegrationCapabilityHasAStep(t *testing.T) {
	inSpec := integrationRowCapabilities(t)
	known := map[string]string{}
	for _, c := range integrationCapabilities {
		known[c.Capability] = c.Marker
	}
	for _, name := range inSpec {
		if _, ok := known[name]; !ok {
			t.Errorf("SPEC 31's Integration row names %q and this audit has no marker for it. "+
				"A capability the specification names and no step exercises is a row nobody built.", name)
		}
	}
	for _, c := range integrationCapabilities {
		found := false
		for _, name := range inSpec {
			found = found || name == c.Capability
		}
		if !found {
			t.Errorf("SPEC 31's Integration row no longer names %q; the row's capabilities are now %q",
				c.Capability, inSpec)
		}
	}

	steps := integrationSteps(t)
	for _, c := range integrationCapabilities {
		claims := steps[c.Marker]
		if len(claims) == 0 {
			t.Errorf("no step exercises %q. SPEC 31 names it; a step function claims it by writing %s "+
				"on a line of its comment, in internal/integration.", c.Capability, c.Marker)
			continue
		}
		for _, s := range claims {
			switch {
			case !s.referenced:
				t.Errorf("%s claims %q in %s and no Test function in that file refers to it, so it never runs. "+
					"A step that exists and is not run is the coverage this audit is here to refuse.",
					s.function, c.Capability, s.file)
			case s.nodes < minIntegrationStepNodes:
				t.Errorf("%s claims %q in %s and its body parses to %d node(s), under %d. The marker is a "+
					"claim that the capability is exercised; a body emptied down to it is not.",
					s.function, c.Capability, s.file, s.nodes, minIntegrationStepNodes)
			default:
				t.Logf("%s: %s in %s (%d nodes)", c.Capability, s.function, s.file, s.nodes)
			}
		}
	}
	for marker, claims := range steps {
		if !knownMarker(marker) {
			for _, s := range claims {
				t.Errorf("%s in %s carries %s, which names no capability of SPEC 31's Integration row",
					s.function, s.file, marker)
			}
		}
	}
}

func knownMarker(marker string) bool {
	for _, c := range integrationCapabilities {
		if c.Marker == marker {
			return true
		}
	}
	return false
}

// integrationRowCapabilities is the list after "exercising" in SPEC 31's
// Integration row, split on its commas and its final "and".
func integrationRowCapabilities(t *testing.T) []string {
	t.Helper()
	row := testingLayerRow(t, "Integration")
	_, list, ok := strings.Cut(row, "exercising ")
	if !ok {
		t.Fatalf("SPEC 31's Integration row no longer says what it exercises; it reads:\n  %s", row)
	}
	list = strings.TrimSuffix(strings.TrimSpace(list), ".")
	list = strings.Replace(list, ", and ", ", ", 1)
	var out []string
	for _, item := range strings.Split(list, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// testingLayerRow is the second cell of one row of SPEC 31's table.
func testingLayerRow(t *testing.T, layer string) string {
	t.Helper()
	for _, line := range strings.Split(repoFile(t, specFile), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "| "+layer+" ") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) != 2 {
			t.Fatalf("SPEC 31's %s row has %d cells; this audit expects two", layer, len(cells))
		}
		return strings.TrimSpace(cells[1])
	}
	t.Fatalf("SPEC 31 has no %s row; this audit is reading the wrong table", layer)
	return ""
}

// integrationStep is one marked function.
type integrationStep struct {
	file, function string
	nodes          int
	referenced     bool
}

// integrationMarkerLine is a marker alone on a comment line.
var integrationMarkerLine = regexp.MustCompile(`(?m)^\s*integration:([a-z-]+)\s*$`)

// integrationSteps finds every function in a test file whose comment
// carries an integration marker, keyed by marker.
func integrationSteps(t *testing.T) map[string][]integrationStep {
	t.Helper()
	root := filepath.Join("..", "..")
	out := map[string][]integrationStep{}
	err := repotree.Walk(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		// Not this file: it holds every marker as data.
		if strings.HasSuffix(path, "integration_test.go") && strings.Contains(path, "specaudit") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !strings.Contains(string(b), "integration:") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		for marker, steps := range markedSteps(t, path, b) {
			for _, s := range steps {
				s.file = filepath.ToSlash(rel)
				out[marker] = append(out[marker], s)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, steps := range out {
		sort.Slice(steps, func(i, j int) bool { return steps[i].function < steps[j].function })
	}
	return out
}

// markedSteps parses one file and returns its marked functions, with
// whether a Test function in the file refers to each.
func markedSteps(t *testing.T, path string, src []byte) map[string][]integrationStep {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	referenced := map[string]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "Test") {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				referenced[id.Name] = true
			}
			return true
		})
	}
	out := map[string][]integrationStep{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Doc == nil || fn.Body == nil {
			continue
		}
		for _, m := range integrationMarkerLine.FindAllStringSubmatch(fn.Doc.Text(), -1) {
			nodes := 0
			ast.Inspect(fn.Body, func(ast.Node) bool { nodes++; return true })
			out["integration:"+m[1]] = append(out["integration:"+m[1]], integrationStep{
				function:   fn.Name.Name,
				nodes:      nodes,
				referenced: referenced[fn.Name.Name],
			})
		}
	}
	return out
}
