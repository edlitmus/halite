package specaudit

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/repotree"
)

// TestLedgerTestCitationsResolve holds the ledger to naming tests that
// exist.
//
// It cited `TestSingleLetterBooleansStayStrings` as the evidence for
// divergence 1.1; the test is called `TestSingleLetterYNStayStrings`.
// A citation is the whole of the argument that a divergence is
// deliberate rather than a bug, so one pointing at nothing is worse than
// no citation at all — a reader who goes looking finds an empty result
// and cannot tell whether the test was renamed or never written.
func TestLedgerTestCitationsResolve(t *testing.T) {
	ledger := repoFile(t, ledgerFile)

	defined := map[string]bool{}
	root := filepath.Join("..", "..")
	funcName := regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]+)\(`)
	err := repotree.Walk(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range funcName.FindAllStringSubmatch(string(body), -1) {
			defined[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(defined) == 0 {
		t.Fatal("no test functions were found; this check has stopped checking")
	}

	// A bare backticked `TestSomething` is read as naming a test. The
	// `signature` package's own constants are spelled the same way --
	// TestReliable, TestUnreliable, TestNotApplicable, TestMode -- so the
	// ledger writes those qualified, as `signature.TestUnreliable`, which
	// this pattern deliberately does not match. Prose about test mode
	// would otherwise be reported as a citation of tests that do not
	// exist.
	//
	// A `-run` prefix is the second thing that looks like a citation and
	// is not. The ledger writes those with a trailing star --
	// `TestLiveModprobe*` -- which reads correctly as a family and does
	// not match here, since a star is not a word character. See 5.147,
	// where three of them appear.
	cited := regexp.MustCompile("`(Test[A-Za-z0-9_]+)`")
	checked := 0
	for i, line := range strings.Split(ledger, "\n") {
		for _, m := range cited.FindAllStringSubmatch(line, -1) {
			checked++
			if !defined[m[1]] {
				t.Errorf("%s:%d cites %s, which no test defines", ledgerFile, i+1, m[1])
			}
		}
	}
	if checked == 0 {
		t.Error("no test citations were checked")
	}
	t.Logf("checked %d test citations", checked)
}

// TestLedgerMetricGapMatchesTheBuild holds section 5.23's arithmetic to
// the source.
//
// It says SPEC 26.2 names thirty-two families and this build registers
// twenty-one, and lists the eleven that are missing. Every number there
// is a count someone did once, and each is wrong the moment a family is
// registered — at which point the ledger claims a gap that is filled,
// which is the failure this package exists to prevent.
func TestLedgerMetricGapMatchesTheBuild(t *testing.T) {
	spec := repoFile(t, specFile)
	start := strings.Index(spec, "### 26.2 Metrics")
	if start < 0 {
		t.Fatal("SPEC.md has no 26.2; this check is reading the wrong file")
	}
	end := strings.Index(spec[start:], "26.3")
	if end < 0 {
		t.Fatal("SPEC 26.2 has no end")
	}

	// A family is written with its label set; the name is what matters.
	named := regexp.MustCompile("`(halostat_[a-z0-9_]+)(?:\\{[^}]*\\})?`")
	inSpec := map[string]bool{}
	for _, m := range named.FindAllStringSubmatch(spec[start:start+end], -1) {
		inSpec[m[1]] = true
	}
	if len(inSpec) == 0 {
		t.Fatal("no families were read out of SPEC 26.2")
	}

	registered := registeredMetricFamilies(t)
	var missing []string
	for name := range inSpec {
		if !registered[name] {
			missing = append(missing, name)
		}
	}

	ledger := repoFile(t, ledgerFile)
	for _, name := range missing {
		if !strings.Contains(ledger, "`"+name+"`") {
			t.Errorf("%s does not record %s, which SPEC 26.2 names and this "+
				"build does not register", ledgerFile, name)
		}
	}
	// And the other direction: a family the ledger calls missing that
	// has since been registered.
	// Bounded at the next heading, not at section 6: the entries after
	// it name registered families in prose while explaining what goes
	// missing without them.
	section := ledger[strings.Index(ledger, "### 5.23"):]
	if cut := strings.Index(section[len("### 5.23"):], "\n### "); cut > 0 {
		section = section[:len("### 5.23")+cut]
	}
	for _, m := range regexp.MustCompile("`(halostat_[a-z0-9_]+)`").
		FindAllStringSubmatch(section, -1) {
		if registered[m[1]] {
			t.Errorf("5.23 records %s as not registered, and it is", m[1])
		}
	}

	t.Logf("SPEC 26.2 names %d families, %d registered, %d missing",
		len(inSpec), len(inSpec)-len(missing), len(missing))
}

// registeredMetricFamilies is every metric name the build names outside
// its tests, which is the set an exposition can contain.
func registeredMetricFamilies(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	name := regexp.MustCompile(`"(halostat_[a-z0-9_]+)"`)
	root := filepath.Join("..", "..")
	err := repotree.Walk(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range name.FindAllStringSubmatch(string(body), -1) {
			out[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("no metric families were found; this check has stopped checking")
	}
	return out
}

// Every divergence number this ledger cites is a section that exists.
//
// The sibling test above holds `Test...` citations to tests that are
// defined, for a stated reason: a citation is the whole of the argument
// that something was deliberate, so one pointing at nothing is worse
// than none. The same is true of "(5.74)", and nothing checked it --
// two such citations were written and shipped before the sections they
// named existed, found by hand rather than by this suite.
//
// Only backreferences are checked. A row may legitimately point forward
// to a section added in the same change, so the rule is that the number
// resolves, not that it precedes the citation.
func TestLedgerDivergenceCitationsResolve(t *testing.T) {
	ledger := repoFile(t, ledgerFile)

	// The headings that exist: "### 5.74 ..." and "#### 5.74 ...", plus the
	// "#### 5.665.1 ..." subsections, which the first version of this
	// pattern could not see at all.
	heading := regexp.MustCompile(`(?m)^#{2,4} (\d+\.\d+(?:\.\d+)?[a-z]?) `)
	defined := map[string]bool{}
	for _, m := range heading.FindAllStringSubmatch(ledger, -1) {
		defined[m[1]] = true
	}
	if len(defined) == 0 {
		t.Fatal("no section headings were found; this check has stopped checking")
	}

	// A citation takes one of three forms, matched left to right so that a
	// parenthesised one is consumed whole and not counted twice:
	//
	//	(5.74), (see 5.31), (DIVERGENCE 4.5)   a two-part number in brackets
	//	(see 5.665.1), (DIVERGENCE 5.164.1)    three parts, marker required
	//	DIVERGENCE 5.664                       marked, brackets or not
	//
	// The third form was unchecked until a marked reference to a number no
	// section uses was planted in the ledger's prose and passed this whole
	// package: the marker makes the intent unambiguous, so there was never a
	// reason to catch it only inside brackets. The planted number is not
	// written out here, because spelled out it is a citation by this very
	// rule -- which is how the first draft of this comment failed.
	//
	// The second form requires the marker because a bare three-part number
	// in brackets is almost always a version -- widening it without that
	// condition flagged `Copilot CLI cask (1.0.90)` and `aws-secrets
	// (1.1.0)` on the first run. "(3.2 GB)" is excluded from the first form
	// for the same reason, by requiring the bracket to close straight after.
	//
	// What is deliberately still not checked is a *bare* unparenthesised
	// number -- `5.327 is the nearest shape`, the form that cost 5.665.1 a
	// wrong citation. It cannot be told from a version string: this file
	// holds 1,204 bare ledger-shaped numbers that name no section, nearly
	// all of them releases like 24.04 and 3008.3. `tools/ledger cites`
	// reads a branch's own added lines instead, where a person can judge.
	cited := regexp.MustCompile(
		`\((?:see |DIVERGENCE )?(\d+\.\d+[a-z]?)\)` +
			`|\((?:see |DIVERGENCE )(\d+\.\d+\.\d+[a-z]?)\)` +
			`|DIVERGENCE (\d+\.\d+(?:\.\d+)?[a-z]?)`)
	checked := 0
	for i, line := range strings.Split(ledger, "\n") {
		for _, m := range cited.FindAllStringSubmatch(line, -1) {
			label := m[1] + m[2] + m[3] // exactly one group matched
			checked++
			if !defined[label] {
				t.Errorf("%s:%d cites %s, which is not a section in this file",
					ledgerFile, i+1, label)
			}
		}
	}
	if checked == 0 {
		t.Error("no divergence citations were checked")
	}
	t.Logf("checked %d divergence citations against %d sections", checked, len(defined))
}
