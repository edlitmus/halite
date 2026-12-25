package pki

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// legacyHub and legacyNode are the files the old flat layout held for each
// role, with the mode each was made with. Names come from the constants and
// from what cmd/ writes, not from the classifier under test.
var legacyHub = map[string]os.FileMode{
	CAKeyFile: 0o600, CANextKeyFile: 0o600, CANextCertFile: 0o644, CAPrevKeyFile: 0o600,
	CARotationFile: 0o600, PQCAKeyFile: 0o600, PQCACertFile: 0o644,
	HubKeyFile: 0o600, HubCertFile: 0o644, HubPQKeyFile: 0o600, HubPQCertFile: 0o644,
	"hub.key.replaced.20260101T000000": 0o600,
	"operator-alice.crt":               0o644, "operator-alice.key": 0o600,
	"extension-ci.key": 0o600, "signer-jobs.key": 0o600, "signer-jobs.pub": 0o644,
}

var legacyNode = map[string]os.FileMode{
	NodeKeyFile: 0o600, NodeCertFile: 0o644,
	NodeKeyFile + ".pending": 0o600, NodeCertFile + ".new": 0o644,
	NodeKeyFile + ".renewed.20260101T000000": 0o600,
}

var legacyShared = map[string]os.FileMode{
	CACertFile: 0o644, CARetiredFile: 0o644, randomKeyFile: 0o600,
}

func lay(t *testing.T, root string, sets ...map[string]os.FileMode) {
	t.Helper()
	for _, set := range sets {
		for name, mode := range set {
			path := filepath.Join(root, name)
			if err := os.WriteFile(path, []byte("content of "+name), mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func keysOf(sets ...map[string]os.FileMode) []string {
	var out []string
	for _, set := range sets {
		for name := range set {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func open(t *testing.T, root string, role Role) Files {
	t.Helper()
	var said []string
	files, err := OpenRole(root, role, func(s string) { said = append(said, s) })
	if err != nil {
		t.Fatal(err)
	}
	_ = said
	return files
}

func sameNames(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("%s:\n got  %v\n want %v", what, got, want)
	}
}

func TestAHubOnlyHostMovesEveryHubFileIncludingTheSharedOnesIntoHub(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyHub, legacyShared)

	files := open(t, root, RoleHub)

	sameNames(t, "top level", names(t, root), []string{"hub"})
	sameNames(t, "hub dir", names(t, files.Dir), keysOf(legacyHub, legacyShared))
}

func TestANodeOnlyHostMovesEveryNodeFileAndTheTrustCopyIntoNode(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyNode, legacyShared)

	files := open(t, root, RoleNode)

	sameNames(t, "top level", names(t, root), []string{"node"})
	sameNames(t, "node dir", names(t, files.Dir), keysOf(legacyNode, legacyShared))
}

func TestOnASharedHostTheHubStartingFirstLeavesTheNodeItsTrustCopy(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyHub, legacyNode, legacyShared)

	hub := open(t, root, RoleHub)
	sameNames(t, "top level after the hub", names(t, root),
		keysOf(legacyNode, legacyShared, map[string]os.FileMode{"hub": 0}))
	sameNames(t, "hub dir", names(t, hub.Dir), keysOf(legacyHub, legacyShared))

	node := open(t, root, RoleNode)
	sameNames(t, "top level after the node", names(t, root), []string{"hub", "node"})
	sameNames(t, "node dir", names(t, node.Dir), keysOf(legacyNode, legacyShared))
	assertSameBytes(t, filepath.Join(hub.Dir, CACertFile), filepath.Join(node.Dir, CACertFile))
}

func TestOnASharedHostTheNodeStartingFirstLeavesTheHubItsBundle(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyHub, legacyNode, legacyShared)

	node := open(t, root, RoleNode)
	sameNames(t, "top level after the node", names(t, root),
		keysOf(legacyHub, legacyShared, map[string]os.FileMode{"node": 0}))
	sameNames(t, "node dir", names(t, node.Dir), keysOf(legacyNode, legacyShared))

	hub := open(t, root, RoleHub)
	sameNames(t, "top level after the hub", names(t, root), []string{"hub", "node"})
	sameNames(t, "hub dir", names(t, hub.Dir), keysOf(legacyHub, legacyShared))
	assertSameBytes(t, filepath.Join(hub.Dir, CACertFile), filepath.Join(node.Dir, CACertFile))
}

func assertSameBytes(t *testing.T, a, b string) {
	t.Helper()
	x, err := os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := os.ReadFile(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(x) != string(y) {
		t.Errorf("%s and %s differ", a, b)
	}
}

func TestMigratingAMigratedDirectoryChangesNothing(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyHub, legacyNode, legacyShared)
	open(t, root, RoleHub)
	open(t, root, RoleNode)
	before := names(t, filepath.Join(root, "hub"))

	var said []string
	for _, role := range []Role{RoleHub, RoleNode} {
		if _, err := OpenRole(root, role, func(s string) { said = append(said, s) }); err != nil {
			t.Fatal(err)
		}
	}

	if len(said) != 0 {
		t.Errorf("a second start reported work: %v", said)
	}
	sameNames(t, "hub dir", names(t, filepath.Join(root, "hub")), before)
}

func TestAFreshHostCreatesNothingUntilSomethingIsWritten(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pki")

	open(t, root, RoleHub)

	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Errorf("opening a role on a host with no key directory made %s", root)
	}
}

func TestMovedAndCopiedFilesKeepTheirMode(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyHub, legacyNode, legacyShared)
	hub := open(t, root, RoleHub)
	node := open(t, root, RoleNode)

	for dir, set := range map[string][]map[string]os.FileMode{
		hub.Dir:  {legacyHub, legacyShared},
		node.Dir: {legacyNode, legacyShared},
	} {
		for _, files := range set {
			for name, want := range files {
				info, err := os.Stat(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				// Windows has no permission bits to keep: Go reports 0666 for
				// any writable file there, so the comparison says nothing.
				if runtime.GOOS != "windows" && info.Mode().Perm() != want {
					t.Errorf("%s/%s is %v, was %v", dir, name, info.Mode().Perm(), want)
				}
			}
		}
	}
}

func TestAFileAtTheTopLevelThatDiffersFromTheRoleCopyRefusesAndMovesNothing(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyHub)
	if err := os.Mkdir(filepath.Join(root, "hub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{CAKeyFile, HubKeyFile} {
		if err := os.WriteFile(filepath.Join(root, "hub", name), []byte("a different key"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	_, err := OpenRole(root, RoleHub, nil)

	if err == nil {
		t.Fatal("a half-moved directory with conflicting keys was accepted")
	}
	for _, name := range []string{CAKeyFile, HubKeyFile} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("the refusal does not name %s: %v", name, err)
		}
	}
	if _, statErr := os.Stat(filepath.Join(root, HubCertFile)); statErr != nil {
		t.Errorf("a refused migration still moved %s: %v", HubCertFile, statErr)
	}
}

func TestAMigrationInterruptedBetweenFilesIsFinishedByTheNextStart(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyHub)
	// What a crash after two renames leaves: those two are in hub/, the rest
	// still at the top level.
	if err := os.Mkdir(filepath.Join(root, "hub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{CAKeyFile, HubKeyFile} {
		if err := os.Rename(filepath.Join(root, name), filepath.Join(root, "hub", name)); err != nil {
			t.Fatal(err)
		}
	}

	files := open(t, root, RoleHub)

	sameNames(t, "top level", names(t, root), []string{"hub"})
	sameNames(t, "hub dir", names(t, files.Dir), keysOf(legacyHub))
	got, err := os.ReadFile(files.Path(CAKeyFile))
	if err != nil || string(got) != "content of "+CAKeyFile {
		t.Errorf("the key moved before the crash was lost or changed: %q, %v", got, err)
	}
}

func TestAFileCopiedThenInterruptedBeforeTheOriginalWentIsRemovedNotRefused(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyHub)
	if err := os.Mkdir(filepath.Join(root, "hub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "hub", CAKeyFile), []byte("content of "+CAKeyFile), 0o600); err != nil {
		t.Fatal(err)
	}

	files := open(t, root, RoleHub)

	sameNames(t, "top level", names(t, root), []string{"hub"})
	if !files.Exists(CAKeyFile) {
		t.Error("the key is gone")
	}
}

func TestAFileTheMigrationDoesNotRecogniseIsLeftWhereItIs(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyHub, map[string]os.FileMode{"notes.txt": 0o644})

	open(t, root, RoleHub)

	sameNames(t, "top level", names(t, root), []string{"hub", "notes.txt"})
}

// The whole defect: with one directory a node's renewal replaced the hub's
// ca.crt. Each role writing into its own directory cannot.
func TestANodeWritingItsCABundleCannotReplaceTheHubsOnOneRoot(t *testing.T) {
	root := t.TempDir()
	hub := open(t, root, RoleHub)
	node := open(t, root, RoleNode)
	for _, f := range []Files{hub, node} {
		if err := f.Ensure(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(hub.Path(CACertFile), []byte("the hub's bundle"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(node.Path(CACertFile), []byte("a bundle with a duplicate"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(hub.Path(CACertFile))
	if err != nil || string(got) != "the hub's bundle" {
		t.Errorf("the hub's ca.crt is now %q (%v)", got, err)
	}
}

func TestEveryClassifiedNameIsOneThisPackageWrites(t *testing.T) {
	want := map[string]ownership{
		CAKeyFile: ownedByHub, HubKeyFile: ownedByHub, HubCertFile: ownedByHub,
		NodeKeyFile: ownedByNode, NodeCertFile: ownedByNode,
		CACertFile: sharedByBoth, CARetiredFile: sharedByBoth,
		CANextKeyFile: ownedByHub, CAPrevKeyFile: ownedByHub, CARotationFile: ownedByHub,
		PQCAKeyFile: ownedByHub, HubPQKeyFile: ownedByHub,
		PQCACertFile: ownedByHub, HubPQCertFile: ownedByHub,
		NodePQKeyFile: ownedByNode, NodePQCertFile: ownedByNode,
		"stray": ownedByNobody,
	}
	for name, who := range want {
		if got := whoOwns(name); got != who {
			t.Errorf("%s is owned by %d, want %d", name, got, who)
		}
	}
}

// A node rolled back with `undo-pki-layout` and then started on a new build
// again has its ML-DSA-87 pair at the top level as well as its P-384 one.
// The migration moved node.* and left node-mldsa87.* behind, so doctor saw
// no ML-DSA-87 certificate (the 0.2.0 upgrade run in the lab, 2026-12-24).
func TestANodesMLDSA87PairMovesWithTheRestOfItsFiles(t *testing.T) {
	root := t.TempDir()
	names := []string{NodeKeyFile, NodeCertFile, NodePQKeyFile, NodePQCertFile}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(root, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	files := open(t, root, RoleNode)

	for _, name := range names {
		if got, err := os.ReadFile(files.Path(name)); err != nil || string(got) != name {
			t.Errorf("%s in %s: %q (%v), want it moved there", name, files.Dir, got, err)
		}
		if _, err := os.Lstat(filepath.Join(root, name)); err == nil {
			t.Errorf("%s is still at the top of %s", name, root)
		}
	}
}
