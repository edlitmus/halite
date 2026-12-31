package buildpolicy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// frozenName is every place the project's old name is a format identifier
// rather than a name: bytes that are signed, hashed, negotiated, or
// written into something that already exists.
//
// They look like leftovers of the rename in DIVERGENCE 5.1008, and
// "finishing" it here breaks what a build cannot see: every issued
// certificate loses its identity, every signature stops verifying, and
// peers of two builds refuse each other at the handshake. Changing one is
// a format change, with a new version and a plan for what exists, and
// never an edit to spelling.
var frozenName = []struct{ file, literal, breaks string }{
	{"internal/transport/tls.go", `"halite/1"`, "the handshake between builds"},
	{"internal/transport/tls.go", `"halite/1+ml-dsa-87"`, "which CA chain a node is shown"},
	{"internal/pki/pki.go", `URIScheme = "halite"`, "the identity in every issued certificate"},
	{"internal/jobsign/jobsign.go", `"halite-job-v2\x00"`, "job signatures"},
	{"internal/treesign/treesign.go", `"halite-tree-v1\x00"`, "tree signatures"},
	{"internal/treesign/treesign.go", `"halite.tree/1"`, "signed tree manifests"},
	{"internal/treesign/treesign.go", `"_halite"`, "where a signed tree keeps its manifest"},
	{"internal/extension/manifest.go", `"halite-extension-root-v3\x00"`, "extension signatures and pins"},
	{"internal/extension/manifest.go", `"halite-extension-manifest-v2\x00"`, "extension signatures and pins"},
	{"internal/extension/trust.go", `"halite-extension-bundle-v3\x00"`, "extension signatures"},
	{"internal/nodeevidence/receipt.go", `"halite evidence anchor receipt v1\n"`, "receipts already issued"},
	{"internal/nodeevidence/evidence.go", `"halite.evidence/1"`, "evidence logs on nodes"},
	{"internal/pillarstore/pillarstore.go", `"halite pillar cache v1"`, "the last known good pillar on nodes"},
	{"internal/job/model.go", `"halite.job/1"`, "stored jobs"},
	{"internal/job/model.go", `"halite.job/2"`, "stored jobs"},
	{"internal/job/model.go", `"halite.job/3"`, "stored jobs"},
	{"internal/job/model.go", `"halite.ret/1"`, "stored returns"},
	{"internal/eventbus/event.go", `"halite.event/1"`, "the event log"},
	{"internal/orchplan/orchplan.go", `"halite.orch-plan/1"`, "stored orchestration plans"},
}

func TestTheFormatIdentifiersKeepTheOldName(t *testing.T) {
	root := repoRoot(t)
	for _, f := range frozenName {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.file)))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), f.literal) {
			t.Errorf("%s no longer holds %s. It is a format identifier, not the project's name, "+
				"and changing it breaks %s. See DIVERGENCE 5.1008.", f.file, f.literal, f.breaks)
		}
	}
}

// oldNameAllowed is what may still say halite in a shipped source file.
var oldNameAllowed = regexp.MustCompile(
	`halite/1\b|URIScheme = "halite"|halite://(node|operator|pq-key)|_halite\b|` +
		`halite-(job|tree|extension-(root|manifest|bundle))-v\d|` +
		`halite evidence anchor receipt v1|halite pillar cache v1|` +
		`halite\.(event|ret|job|evidence|orch-plan|tree|migrate)/|` +
		`halite-(rpm-record-end|no-such-cert|shadow-|fw-|selinux-test|cap|probe-rcvar)|halitecf|` +
		`renamed from halite-ext-`)

// A shipped source file that says halite anywhere else is one the rename
// missed, or a branch from before it, merged without noticing. The second
// is the likely one: such a merge compiles.
func TestNothingShippedStillUsesTheOldName(t *testing.T) {
	root := repoRoot(t)
	cmd := exec.Command("git", "ls-files", "-z", "cmd", "internal", "ext", "contrib", "Makefile")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("the file list needs a git checkout: %v", err)
	}
	old := regexp.MustCompile(`(?i)halite`)
	files := 0
	for _, f := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if strings.HasSuffix(f, "_test.go") || strings.Contains(f, "/testdata/") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
		if err != nil {
			continue // deleted in the working tree
		}
		files++
		if old.MatchString(f) {
			t.Errorf("%s still has the old name in its path", f)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if old.MatchString(oldNameAllowed.ReplaceAllString(line, "")) {
				t.Errorf("%s:%d still says halite: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
	if files < 500 {
		t.Errorf("read %d files; this check has stopped checking", files)
	}
}
