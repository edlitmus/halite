package pki

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// treeOf is every file under root with its contents and mode, so a test can
// say "nothing changed" rather than check the files it thought of.
func treeOf(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			tree[rel+"/"] = ""
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		tree[rel] = info.Mode().String() + " " + string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func undo(t *testing.T, root string) UndoReport {
	t.Helper()
	report, err := UndoLayout(root, false)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func migratedSharedHost(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	lay(t, root, legacyHub, legacyNode, legacyShared)
	open(t, root, RoleHub)
	open(t, root, RoleNode)
	return root
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestUndoingAHubOnlyHostRestoresTheFlatLayoutByteForByte(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyHub, legacyShared)
	before := treeOf(t, root)
	open(t, root, RoleHub)

	undo(t, root)

	if got := treeOf(t, root); !reflect.DeepEqual(got, before) {
		t.Errorf("the flat layout was not restored:\n got  %v\n want %v", got, before)
	}
}

func TestUndoingANodeOnlyHostRestoresTheFlatLayoutByteForByte(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyNode, legacyShared)
	before := treeOf(t, root)
	open(t, root, RoleNode)

	undo(t, root)

	if got := treeOf(t, root); !reflect.DeepEqual(got, before) {
		t.Errorf("the flat layout was not restored:\n got  %v\n want %v", got, before)
	}
}

// The modes are in treeOf's comparison too, but this says so on its own,
// and is skipped where there are no permission bits to compare.
func TestUndoKeepsEveryFilesMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows reports 0666 for any writable file")
	}
	root := migratedSharedHost(t)
	undo(t, root)
	for name, want := range legacyHub {
		info, err := os.Stat(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s is %v, was %v", name, info.Mode().Perm(), want)
		}
	}
}

func TestOnASharedHostTheHubsCABundleWinsTheTopLevel(t *testing.T) {
	root := migratedSharedHost(t)
	write(t, filepath.Join(root, "hub", CACertFile), "the hub's bundle")
	write(t, filepath.Join(root, "node", CACertFile), "the node's trust copy")
	write(t, filepath.Join(root, "hub", CARetiredFile), "the hub's retired")
	write(t, filepath.Join(root, "node", CARetiredFile), "the node's retired")

	report := undo(t, root)

	for name, want := range map[string]string{CACertFile: "the hub's bundle", CARetiredFile: "the hub's retired"} {
		got, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("top-level %s is %q, want %q: the node's copy won", name, got, want)
		}
	}
	// The node's differing copies are kept, and said.
	sameNames(t, "node dir", names(t, filepath.Join(root, "node")), []string{CARetiredFile, CACertFile})
	if len(report.KeptDirs) != 1 || len(report.Left) != 2 {
		t.Errorf("want node/ kept for two differing copies, got kept %v left %v", report.KeptDirs, report.Left)
	}
	sameNames(t, "hub dir is gone", names(t, filepath.Join(root, "hub")), nil)
}

func TestOnASharedHostIdenticalCopiesOfTheSharedFilesLeaveNoDirectoryBehind(t *testing.T) {
	root := migratedSharedHost(t)

	report := undo(t, root)

	sameNames(t, "top level", names(t, root), keysOf(legacyHub, legacyNode, legacyShared))
	if len(report.RemovedDirs) != 2 || len(report.Left) != 0 {
		t.Errorf("both directories should have gone: %+v", report)
	}
}

func TestAHostWithNoHubUsesTheNodesCABundle(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyNode, legacyShared)
	open(t, root, RoleNode)
	write(t, filepath.Join(root, "node", CACertFile), "the node's trust copy")

	undo(t, root)

	got, _ := os.ReadFile(filepath.Join(root, CACertFile))
	if string(got) != "the node's trust copy" {
		t.Errorf("top-level ca.crt is %q", got)
	}
}

func TestADifferingTopLevelFileRefusesNamesEveryOneAndMovesNothing(t *testing.T) {
	root := migratedSharedHost(t)
	write(t, filepath.Join(root, CAKeyFile), "a CA the older hub made")
	write(t, filepath.Join(root, CACertFile), "its certificate")
	write(t, filepath.Join(root, HubKeyFile), "its hub key")
	before := treeOf(t, root)

	_, err := UndoLayout(root, false)

	var conflict *UndoConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("want a conflict, got %v", err)
	}
	sameNames(t, "conflicting files", conflict.Files, []string{CACertFile, CAKeyFile, HubKeyFile})
	for _, name := range conflict.Files {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("the message does not name %s: %v", name, err)
		}
	}
	if got := treeOf(t, root); !reflect.DeepEqual(got, before) {
		t.Errorf("a refused undo changed the tree:\n got  %v\n want %v", got, before)
	}
}

func TestAnIdenticalTopLevelFileIsAnInterruptedRunAndIsFinished(t *testing.T) {
	root := migratedSharedHost(t)
	write(t, filepath.Join(root, CAKeyFile), "content of "+CAKeyFile)

	undo(t, root)

	sameNames(t, "top level", names(t, root), keysOf(legacyHub, legacyNode, legacyShared))
}

// The crash this is for is in the middle of the renames. The shared file is
// the case that can go wrong on a re-plan: the hub's ca.crt is already up,
// and the node's, which differs, must not be taken for a conflict.
func TestARunInterruptedAfterTheHubsCABundleMovedIsFinishedWithoutRefusing(t *testing.T) {
	root := migratedSharedHost(t)
	write(t, filepath.Join(root, "node", CACertFile), "the node's trust copy")
	for _, name := range []string{CACertFile, CAKeyFile} {
		if err := os.Rename(filepath.Join(root, "hub", name), filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}

	report := undo(t, root)

	got, _ := os.ReadFile(filepath.Join(root, CACertFile))
	if string(got) != "content of "+CACertFile {
		t.Errorf("top-level ca.crt is %q, the hub's was overwritten", got)
	}
	sameNames(t, "node dir", names(t, filepath.Join(root, "node")), []string{CACertFile})
	if len(report.KeptDirs) != 1 {
		t.Errorf("node/ should be kept for its differing copy: %+v", report)
	}
}

func TestEveryPrefixOfAnInterruptedRunCompletesOnTheNextOne(t *testing.T) {
	probe := migratedSharedHost(t)
	plan, err := planUndo(probe)
	if err != nil {
		t.Fatal(err)
	}
	want := func() map[string]string {
		root := migratedSharedHost(t)
		undo(t, root)
		return treeOf(t, root)
	}()
	for done := range plan.steps {
		root := migratedSharedHost(t)
		partial, _ := planUndo(root)
		for _, s := range partial.steps[:done] {
			from := RoleFiles(root, s.Role).Path(s.Name)
			if s.Kind == "moved" {
				if err := os.Rename(from, filepath.Join(root, s.Name)); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Remove(from); err != nil {
				t.Fatal(err)
			}
		}
		undo(t, root)
		if got := treeOf(t, root); !reflect.DeepEqual(got, want) {
			t.Errorf("interrupted after %d of %d steps, the rerun left:\n got  %v\n want %v", done, len(plan.steps), got, want)
		}
	}
}

func TestASecondUndoOnAFlatDirectoryDoesNothing(t *testing.T) {
	root := migratedSharedHost(t)
	undo(t, root)
	before := treeOf(t, root)

	report := undo(t, root)

	if !report.Nothing() {
		t.Errorf("a flat directory should need nothing: %+v", report)
	}
	if got := treeOf(t, root); !reflect.DeepEqual(got, before) {
		t.Errorf("a second undo changed the tree")
	}
}

func TestADotfileIsLeftReportedAndKeepsItsDirectory(t *testing.T) {
	root := migratedSharedHost(t)
	write(t, filepath.Join(root, "hub", ".stray"), "something")

	report := undo(t, root)

	sameNames(t, "hub dir", names(t, filepath.Join(root, "hub")), []string{".stray"})
	if len(report.KeptDirs) != 1 || len(report.Left) != 1 || !strings.Contains(report.Left[0], ".stray") {
		t.Errorf("the dotfile was not reported: %+v", report)
	}
	sameNames(t, "top level", names(t, root), keysOf(legacyHub, legacyNode, legacyShared, map[string]os.FileMode{"hub": 0}))
}

func TestADryRunChangesNothingAndSaysWhatItWouldDo(t *testing.T) {
	root := migratedSharedHost(t)
	before := treeOf(t, root)

	report, err := UndoLayout(root, true)
	if err != nil {
		t.Fatal(err)
	}

	if got := treeOf(t, root); !reflect.DeepEqual(got, before) {
		t.Errorf("a dry run changed the tree")
	}
	if len(report.Steps) == 0 || len(report.RemovedDirs) != 2 {
		t.Errorf("a dry run should report the plan: %+v", report)
	}
}

func TestAMissingRootIsAlreadyFlat(t *testing.T) {
	report, err := UndoLayout(filepath.Join(t.TempDir(), "absent"), false)
	if err != nil || !report.Nothing() {
		t.Errorf("got %+v, %v", report, err)
	}
}
