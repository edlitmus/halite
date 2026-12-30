package buildpolicy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ci.yml's "what changed" job decides whether a change is documentation
// only, and so runs two legs instead of twenty, with one grep pattern. It
// read only docs/*.md, so a change to the handbook (docs/handbook/) or a
// proposal (docs/proposals/) ran every leg (DIVERGENCE 5.706). This reads
// the pattern out of the workflow and holds it to paths of both kinds, in
// both directions: a documentation path must be documentation, and a
// workflow, a Go file or a non-Markdown file under docs/ must stay code,
// because a skipped leg that should have run is the invisible failure.
func TestADocumentationChangeRunsOnlyTheDocLegs(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`grep -qvE '([^']+)'`).FindSubmatch(b)
	if m == nil {
		t.Fatal("ci.yml has no `grep -qvE '...'` deciding what is documentation; this test needs updating with it")
	}
	// grep -E and Go's regexp agree on this pattern's syntax: anchors,
	// bracket negation, alternation, `.*` and an escaped dot.
	doc := regexp.MustCompile(string(m[1]))

	for _, c := range []struct {
		path string
		doc  bool
	}{
		{"README.md", true},
		{"CHANGELOG.md", true},
		{"SPEC.md", true},
		{"docs/DIVERGENCE.md", true},
		{"docs/handbook/27-http-api.md", true},
		{"docs/proposals/765-signed-orchestration.md", true},
		{"docs/audits/2026-10-issue-321-second-pass.md", true},
		{"docs/handbook/CONTENTS", false},
		{".github/PULL_REQUEST_TEMPLATE.md", false},
		{".github/workflows/ci.yml", false},
		{"internal/hub/orch.go", false},
		{"contrib/tofu/README.md", false},
		{"cmd/halostat-node/README.md", false},
	} {
		if got := doc.MatchString(c.path); got != c.doc {
			kind := map[bool]string{true: "documentation", false: "code"}
			t.Errorf("%s reads as %s; want %s", c.path, kind[got], kind[c.doc])
		}
	}
	if strings.Contains(string(m[1]), "docs/[^/]*") {
		t.Errorf("the pattern reads only the top of docs/ again: %s", m[1])
	}
}

// The pattern can be right and the line around it still wrong. Under the
// step's `set -euo pipefail`, `echo "$files" | grep -q` read a 1,778-file
// change as documentation: grep exits at its first match, echo dies of
// SIGPIPE when the list outgrows the pipe, and pipefail makes the test
// false (DIVERGENCE 5.1007). This runs the workflow's own condition line
// in bash, as the step does, on a list far bigger than any pipe buffer
// whose first path is code.
func TestALargeChangeIsStillCode(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash here to run the workflow's condition in")
	}
	b, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*if (.*grep -qvE '[^']+'.*); then$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("ci.yml has no `if ... grep -qvE '...' ...; then` line deciding what is documentation; this test needs updating with it")
	}
	script := "set -euo pipefail\nfiles=$(cat)\nif " + string(m[1]) + "; then echo true; else echo false; fi\n"

	var docs strings.Builder
	for i := 0; i < 20000; i++ {
		docs.WriteString("docs/handbook/a-long-enough-chapter-name.md\n")
	}
	for _, c := range []struct {
		name  string
		files string
		want  string
	}{
		{"code first, then a large list of documentation", "internal/hub/orch.go\n" + docs.String(), "true"},
		{"a large list of documentation only", docs.String(), "false"},
	} {
		cmd := exec.Command(bash, "-c", script)
		cmd.Stdin = strings.NewReader(c.files)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := strings.TrimSpace(string(out)); got != c.want {
			t.Errorf("%s: the step says code=%s; want %s (%d bytes of paths)", c.name, got, c.want, len(c.files))
		}
	}
}
