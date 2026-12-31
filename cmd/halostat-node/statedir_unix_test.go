//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/config"
)

// recorder collects what a stateMove says, so a test can read it.
type recorder struct{ info, warn []string }

func (r *recorder) move(from, to string) stateMove {
	return stateMove{
		From: from, To: to,
		Info: func(msg string, kv ...any) { r.info = append(r.info, fmt.Sprint(append([]any{msg}, kv...)...)) },
		Warn: func(msg string, kv ...any) { r.warn = append(r.warn, fmt.Sprint(append([]any{msg}, kv...)...)) },
	}
}

func mkdirMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func writeMode(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// The node's own entries leave the shared directory; the hub's stay;
// the two the node and the hub both used are copied, so the hub keeps
// its own. DIVERGENCE 5.853.
func TestTheNodesStateLeavesTheSharedDirectoryOnce(t *testing.T) {
	shared := filepath.Join(t.TempDir(), "halostat")
	own := filepath.Join(t.TempDir(), "halostat-node")
	mkdirMode(t, shared, 0o755)
	mkdirMode(t, filepath.Join(shared, "signed-jobs"), 0o700)
	writeMode(t, filepath.Join(shared, "signed-jobs", "seen"), "job-1\n", 0o600)
	mkdirMode(t, filepath.Join(shared, "evidence"), 0o700)
	writeMode(t, filepath.Join(shared, "returns.ndjson"), "{}\n", 0o600)
	mkdirMode(t, filepath.Join(shared, "keys"), 0o700) // the hub's
	mkdirMode(t, filepath.Join(shared, "ext", "bundle", "1.0.0"), 0o700)
	writeMode(t, filepath.Join(shared, "ext", "bundle", "1.0.0", "manifest.json"), "{}", 0o644)

	// Made by `make install`, empty, before the node first starts.
	mkdirMode(t, own, 0o700)

	var r recorder
	if err := r.move(shared, own).run(); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(own)
	if err != nil {
		t.Fatalf("the node's own directory was not made: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("the node's directory is %#o, want 0700", info.Mode().Perm())
	}
	for _, name := range []string{"signed-jobs/seen", "evidence", "returns.ndjson", "ext/bundle/1.0.0/manifest.json"} {
		if _, err := os.Lstat(filepath.Join(own, name)); err != nil {
			t.Errorf("%s is not in the node's directory: %v", name, err)
		}
	}
	for _, name := range []string{"signed-jobs", "evidence", "returns.ndjson"} {
		if _, err := os.Lstat(filepath.Join(shared, name)); err == nil {
			t.Errorf("%s is still in the shared directory: it was copied, not moved", name)
		}
	}
	for _, name := range []string{"keys", "ext/bundle/1.0.0/manifest.json"} {
		if _, err := os.Lstat(filepath.Join(shared, name)); err != nil {
			t.Errorf("the hub's %s left the shared directory: %v", name, err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(own, "signed-jobs", "seen")); string(b) != "job-1\n" {
		t.Errorf("the replay record moved as %q", b)
	}
	if len(r.info) != 1 {
		t.Errorf("the move said %d things, want one line: %q", len(r.info), r.info)
	}

	// Once: an entry made in the shared directory afterwards -- which
	// the hub's account can still do -- is never read.
	mkdirMode(t, filepath.Join(shared, "pillar-cache"), 0o700)
	if err := r.move(shared, own).run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(own, "pillar-cache")); err == nil {
		t.Error("a second start moved an entry made after the first: the old directory is still a way in")
	}
}

// What the node did not leave is not taken: a symlink, a hard link to a
// file somewhere else, and anything its group or others could write.
func TestAnEntryTheNodeDidNotLeaveIsNotMoved(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "pwd.db")
	writeMode(t, outside, "root:*:0:0::0:0:Charlie &:/root:/bin/csh\n", 0o600)

	cases := []struct {
		name  string
		plant func(t *testing.T, path string)
		says  string
	}{
		{"a hard link", func(t *testing.T, path string) {
			if err := os.Link(outside, path); err != nil {
				t.Fatal(err)
			}
		}, "hard links"},
		{"a symlink", func(t *testing.T, path string) {
			if err := os.Symlink(outside, path); err != nil {
				t.Fatal(err)
			}
		}, "symlink"},
		{"group-writable", func(t *testing.T, path string) {
			writeMode(t, path, "{}\n", 0o620)
		}, "writable by its group"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			shared := filepath.Join(t.TempDir(), "halostat")
			own := filepath.Join(t.TempDir(), "halostat-node")
			mkdirMode(t, shared, 0o755)
			c.plant(t, filepath.Join(shared, "returns.ndjson"))
			mkdirMode(t, filepath.Join(shared, "evidence"), 0o700)

			var r recorder
			if err := r.move(shared, own).run(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(filepath.Join(own, "returns.ndjson")); err == nil {
				t.Fatalf("%s was moved into the node's state, where the node appends to it", c.name)
			}
			if _, err := os.Lstat(filepath.Join(own, "evidence")); err != nil {
				t.Errorf("the entry beside it did not move: %v", err)
			}
			if !strings.Contains(strings.Join(r.warn, "\n"), c.says) {
				t.Errorf("the warning does not say why (%q): %q", c.says, r.warn)
			}
		})
	}
}

// A rename that fails stops the node: starting without the replay record
// would forget which signed jobs it has run.
func TestAMoveThatFailsIsAnError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root renames out of a directory it cannot write, so this cannot make the rename fail")
	}
	shared := filepath.Join(t.TempDir(), "halostat")
	own := filepath.Join(t.TempDir(), "halostat-node")
	mkdirMode(t, filepath.Join(shared, "signed-jobs"), 0o700)
	if err := os.Chmod(shared, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(shared, 0o755) })

	var r recorder
	err := r.move(shared, own).run()
	if err == nil {
		t.Fatal("a rename that failed was not an error; the node would start without its replay record")
	}
	if !strings.Contains(err.Error(), "state_dir: "+shared) {
		t.Errorf("the error does not say how to keep the old directory: %v", err)
	}
}

// A failure part of the way through puts back what had moved, so the
// next start finds the node's directory empty and tries again, rather
// than running without the rest.
func TestAMoveThatFailsHalfwayIsPutBack(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root renames out of a directory it cannot write, so this cannot make the rename fail")
	}
	shared := filepath.Join(t.TempDir(), "halostat")
	own := filepath.Join(t.TempDir(), "halostat-node")
	// signed-jobs moves; evidence cannot, because it is a directory and
	// its own directory is not writable, so renaming it fails.
	mkdirMode(t, filepath.Join(shared, "signed-jobs"), 0o700)
	mkdirMode(t, filepath.Join(shared, "evidence"), 0o700)
	writeMode(t, filepath.Join(shared, "evidence", "seg"), "x", 0o600)
	if err := os.Chmod(filepath.Join(shared, "evidence"), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(filepath.Join(shared, "evidence"), 0o700) })

	var r recorder
	if err := r.move(shared, own).run(); err == nil {
		t.Fatal("a move that failed halfway was not an error")
	}
	if entries, _ := os.ReadDir(own); len(entries) != 0 {
		t.Errorf("the node's directory holds %d entries after a failed move; the next start would not try again", len(entries))
	}
	if _, err := os.Lstat(filepath.Join(shared, "signed-jobs")); err != nil {
		t.Errorf("what had moved was not put back: %v", err)
	}
}

// A copy that meets a symlink inside the shared extension cache stops,
// and leaves no half of it behind.
func TestACopyWithASymlinkInItIsNotMade(t *testing.T) {
	shared := filepath.Join(t.TempDir(), "halostat")
	own := filepath.Join(t.TempDir(), "halostat-node")
	mkdirMode(t, filepath.Join(shared, "ext", "bundle"), 0o700)
	writeMode(t, filepath.Join(shared, "ext", "bundle", "a"), "a", 0o600)
	if err := os.Symlink("/etc", filepath.Join(shared, "ext", "bundle", "z")); err != nil {
		t.Fatal(err)
	}
	var r recorder
	if err := r.move(shared, own).run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(own, "ext")); err == nil {
		t.Error("part of a copy that failed was left in the node's state")
	}
	if len(r.warn) == 0 {
		t.Error("a copy that failed said nothing")
	}
}

// Nothing happens where there is nothing to do: no shared directory, the
// node's directory already holding something, the two the same, or a
// node's directory that another account could write.
func TestTheMoveDoesNothingWhenThereIsNothingToMove(t *testing.T) {
	dir := t.TempDir()
	var r recorder
	mkdirMode(t, filepath.Join(dir, "evidence"), 0o700)
	full := t.TempDir()
	writeMode(t, filepath.Join(full, "x"), "", 0o600)
	open := filepath.Join(t.TempDir(), "open")
	mkdirMode(t, open, 0o777)
	for _, m := range []stateMove{
		r.move(filepath.Join(dir, "absent"), filepath.Join(dir, "node")),
		r.move(dir, dir),
		r.move(dir, full),
		r.move(dir, open),
	} {
		if m.pending() {
			t.Errorf("%+v is pending with nothing to move", m)
		}
		if err := m.run(); err != nil {
			t.Error(err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "node")); err == nil {
		t.Error("the node's directory was made with nothing to put in it")
	}
}

// The startup warning and doctor read the same list.
func TestAStateDirectoryOthersCanWriteIsReported(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	mkdirMode(t, state, 0o777)
	cache := filepath.Join(t.TempDir(), "cache")
	mkdirMode(t, cache, 0o700)
	path := filepath.Join(t.TempDir(), "node.yaml")
	writeMode(t, path, "state_dir: "+state+"\ncache_dir: "+cache+"\n", 0o644)
	cfg, err := config.Load(config.Node, config.LoadOptions{Path: path, Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	problems := stateDirProblems(cfg)
	if len(problems) != 1 || !strings.Contains(problems[0], state) {
		t.Errorf("problems = %q, want one naming %s", problems, state)
	}
}

// A configured state_dir is where the operator said the state is, and
// nothing is moved into or out of it.
func TestAConfiguredStateDirIsNotMoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.yaml")
	writeMode(t, path, "state_dir: /srv/halostat\n", 0o644)
	cfg, err := config.Load(config.Node, config.LoadOptions{Path: path, Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if m := (&node{cfg: cfg}).sharedStateMove(); m.From != "" || m.To != "" {
		t.Errorf("a configured state_dir planned a move: %+v", m)
	}
	cfg, err = config.Load(config.Node, config.LoadOptions{Root: t.TempDir(), AllowMissing: true})
	if err != nil {
		t.Fatal(err)
	}
	m := (&node{cfg: cfg}).sharedStateMove()
	if m.From != config.DefaultStateDir || m.To != config.DefaultNodeStateDir {
		t.Errorf("an unconfigured node plans %s -> %s, want %s -> %s",
			m.From, m.To, config.DefaultStateDir, config.DefaultNodeStateDir)
	}
}

// What another account owns is not moved, and nothing is moved into a
// node directory another account owns. Needs root, to make a file that
// is not root's; the unprivileged half of the rule is in the tests above.
// Run in a FreeBSD jail for DIVERGENCE 5.853.
func TestAnEntryAnotherAccountOwnsIsNotMovedAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, to give an entry to another account; run as root to cover the ownership half of the rule")
	}
	const nobody = 65534
	shared := filepath.Join(t.TempDir(), "halostat")
	own := filepath.Join(t.TempDir(), "halostat-node")
	mkdirMode(t, shared, 0o700)
	mkdirMode(t, filepath.Join(shared, "evidence"), 0o700)
	mkdirMode(t, filepath.Join(shared, "signed-jobs"), 0o700)
	if err := os.Chown(filepath.Join(shared, "signed-jobs"), nobody, nobody); err != nil {
		t.Fatal(err)
	}

	var r recorder
	if err := r.move(shared, own).run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(own, "signed-jobs")); err == nil {
		t.Error("a replay record another account owns was moved into the node's state")
	}
	if _, err := os.Lstat(filepath.Join(own, "evidence")); err != nil {
		t.Errorf("root's entry beside it did not move: %v", err)
	}
	if !strings.Contains(strings.Join(r.warn, "\n"), "owned by uid 65534") {
		t.Errorf("the warning does not name the owner: %q", r.warn)
	}

	// A node directory another account owns is not moved into.
	shared2 := filepath.Join(t.TempDir(), "halostat")
	theirs := filepath.Join(t.TempDir(), "halostat-node")
	mkdirMode(t, filepath.Join(shared2, "evidence"), 0o700)
	mkdirMode(t, theirs, 0o700)
	if err := os.Chown(theirs, nobody, nobody); err != nil {
		t.Fatal(err)
	}
	var r2 recorder
	if err := r2.move(shared2, theirs).run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(theirs, "evidence")); err == nil {
		t.Error("the node's state was moved into a directory another account owns")
	}
}
