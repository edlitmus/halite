package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/fileperm"
)

// nodeStateDir and nodeCacheDir are the one way this binary reads
// `state_dir` and `cache_dir`. Their defaults are the node's own,
// config.DefaultNodeStateDir and DefaultNodeCacheDir, and not the
// hub's: the hub runs as a service account that owns the shared
// directory, and the node runs as root and trusts what it keeps there
// (DIVERGENCE 5.853). A nil configuration, which a node built by hand in
// a test carries, reads the default.
func nodeStateDir(cfg *config.Config) string {
	if cfg == nil {
		return config.DefaultNodeStateDir
	}
	return cfg.String("state_dir", config.DefaultNodeStateDir)
}

func nodeCacheDir(cfg *config.Config) string {
	if cfg == nil {
		return config.DefaultNodeCacheDir
	}
	return cfg.String("cache_dir", config.DefaultNodeCacheDir)
}

// nodeOwnState names what the node kept in the shared state directory
// and nothing else did: the hub and the API use none of these names
// (cmd/halostat-hub's are keys, jobs, events, mine, orch, relay-spool,
// evidence-anchors and reactor.offset; the API's is tokens). They are
// moved, because they are the node's alone and two copies of a replay
// record or an evidence chain are worse than one.
var nodeOwnState = []string{
	"signed-jobs",
	"evidence",
	"pillar-cache",
	"return-spool",
	"beacon-spool",
	"tree-revisions",
	"returns.ndjson",
	"returner-spool",
	pillarQuiesceFile,
}

// nodeSharedState names what the node and the hub both kept under one
// name: the extension cache and the extensions' working directories.
// On a host that ran both they were one directory, so the node cannot
// tell its half from the hub's, and moving it would take the hub's
// extensions away. They are copied. The bundles in `ext` are verified on
// every load (extension.Store), so a copy is trusted exactly as much as
// the original was.
var nodeSharedState = []string{"ext", "ext-work"}

// stateMove is the one-time move of the node's state out of the
// directory it used to share with the hub.
type stateMove struct {
	From, To string
	Info     func(msg string, kv ...any)
	Warn     func(msg string, kv ...any)
}

// run moves what it can and says what it did.
//
// # Once, and only into a directory with nothing in it
//
// The move runs only while To is absent or empty -- `make install` makes
// it empty, root's and 0700 -- and To is not empty afterwards. After the
// first start that moved anything it never runs again, so the old
// directory, which the hub's account owns and can still write, is not a
// way to put files into the node's state later. An entry made there
// afterwards is never read. A To that exists and another account could
// write is not moved into at all.
//
// # Only what root could have left
//
// The node ran as root and made its entries 0700 or 0600, so an entry
// it made is root's and nobody else can write it. One that is not --
// another owner, group or world write, a symlink, a regular file with a
// second hard link -- was not made by the node, or not left as it made
// it, and is left where it is with a warning. The hard link is the case
// that matters most: an account that can write the old directory can
// link a root-owned file it cannot write, the password database say, as
// returns.ndjson, and a node that moved it and then appended its returns
// would write into that file.
//
// The entry is checked again after the rename, by identity, because the
// old directory's owner could swap one entry for another between the
// check and the rename. A swapped entry is put back.
//
// # A failure stops the node
//
// A rename that fails -- the two directories on different filesystems
// is the likely reason -- is an error, and the caller refuses to start.
// Starting without signed-jobs would forget which signed jobs this node
// has already run, which is the replay protection of SPEC 6.3, and
// starting without evidence would begin a second chain. The message
// says what to do instead, and what had moved is put back, so that the
// next start tries again rather than finding the directory not empty.
//
// # What it cannot tell
//
// The hub's account could rearrange the old directory before the
// upgrade: rename root's `ext` to `signed-jobs`, or take `signed-jobs`
// away. Those entries are still root's, so they pass, and the move
// carries whatever the directory held. That is the exposure this closes,
// not one it can undo: it stops the account writing the node's state
// from now on.
func (m stateMove) run() error {
	moving, copying := m.plan(true)
	if len(moving) == 0 && len(copying) == 0 {
		return nil
	}
	if err := fileperm.MkdirAll(m.To, 0o700); err != nil {
		return fmt.Errorf("the node's state moves from %s to %s, which could not be made: %v", m.From, m.To, err)
	}
	for i, name := range moving {
		if err := m.move(name); err != nil {
			// Put back what moved, so the node's directory is empty again
			// and the next start tries the whole move again. Left half
			// done, it would not be empty, and the next start would run
			// without the rest and say nothing.
			for _, done := range moving[:i] {
				_ = atomicfile.Rename(filepath.Join(m.To, done), filepath.Join(m.From, done))
			}
			return err
		}
	}
	for _, name := range copying {
		if err := m.copy(name); err != nil {
			m.Warn("the node's copy of a directory it shared with the hub was not made; it starts without it",
				"from", filepath.Join(m.From, name), "error", err.Error())
		}
	}
	m.Info("the node's state moved to a directory of its own",
		"from", m.From, "to", m.To, "moved", moving, "copied", copying)
	return nil
}

// plan is what run would move and copy, warning (when warn is set)
// about each entry it leaves behind.
func (m stateMove) plan(warn bool) (moving, copying []string) {
	if m.From == "" || m.To == "" || filepath.Clean(m.From) == filepath.Clean(m.To) {
		return nil, nil
	}
	// Absent, or empty and the node's: `make install` makes it, root's
	// and 0700, before the node has ever started.
	switch entries, err := os.ReadDir(m.To); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil || len(entries) > 0:
		return nil, nil
	default:
		info, err := os.Lstat(m.To)
		if err != nil {
			return nil, nil
		}
		if err := stateEntryTrusted(m.To, info); err != nil {
			if warn {
				m.Warn("the node's state was not moved into a directory another account can write",
					"error", err.Error())
			}
			return nil, nil
		}
	}
	if info, err := os.Lstat(m.From); err != nil || !info.IsDir() {
		return nil, nil
	}
	for _, name := range nodeOwnState {
		if m.trusted(name, warn) {
			moving = append(moving, name)
		}
	}
	for _, name := range nodeSharedState {
		if m.trusted(name, warn) {
			copying = append(copying, name)
		}
	}
	return moving, copying
}

// pending reports whether run would do anything, without doing it or
// warning: doctor's question.
func (m stateMove) pending() bool {
	moving, copying := m.plan(false)
	return len(moving)+len(copying) > 0
}

// trusted reports whether the named entry exists and could only have
// been left by root or this process, warning about one that exists and
// could not.
func (m stateMove) trusted(name string, warn bool) bool {
	path := filepath.Join(m.From, name)
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if err := stateEntryTrusted(path, info); err != nil {
		if !warn {
			return false
		}
		m.Warn("an entry in the old shared state directory was left where it is", "error", err.Error())
		return false
	}
	return true
}

func (m stateMove) move(name string) error {
	from, to := filepath.Join(m.From, name), filepath.Join(m.To, name)
	before, err := os.Lstat(from)
	if err != nil {
		return nil
	}
	if err := atomicfile.Rename(from, to); err != nil {
		return fmt.Errorf("%s could not be moved to %s: %v; move it by hand, or set state_dir: %s to keep the old directory",
			from, to, err, m.From)
	}
	after, err := os.Lstat(to)
	if err != nil || !os.SameFile(before, after) || stateEntryTrusted(to, after) != nil {
		// Swapped between the check and the rename. Put back, and the
		// node starts without it rather than with somebody else's.
		_ = atomicfile.Rename(to, from)
		m.Warn("an entry in the old shared state directory changed while it was moved, and was put back",
			"path", from)
	}
	return nil
}

// copy copies a directory tree of directories and regular files. Anything
// else -- a symlink, a device -- stops it, and the partial copy is
// removed: a copy that silently dropped part of an extension would load
// as a different extension.
func (m stateMove) copy(name string) error {
	from, to := filepath.Join(m.From, name), filepath.Join(m.To, name)
	err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(to, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case info.IsDir():
			return fileperm.MkdirAll(dst, info.Mode().Perm())
		case info.Mode().IsRegular():
			return copyRegular(path, dst, info.Mode().Perm())
		default:
			return fmt.Errorf("%s is neither a directory nor a regular file", path)
		}
	})
	if err != nil {
		_ = os.RemoveAll(to)
	}
	return err
}

func copyRegular(from, to string, mode os.FileMode) error {
	src, err := os.Open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := fileperm.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return err
	}
	return dst.Close()
}

// sharedStateMove is the move as this node would run it: only when
// state_dir is not configured, because a configured one is where the
// operator said the state is, and only from the shared default. An empty
// move, which does nothing, otherwise.
func (n *node) sharedStateMove() stateMove {
	if _, set := n.cfg.Get("state_dir"); set {
		return stateMove{}
	}
	return stateMove{
		From: config.DefaultStateDir,
		To:   config.DefaultNodeStateDir,
		Info: func(msg string, kv ...any) { n.log.Info(msg, append(kv, "component", "state")...) },
		Warn: func(msg string, kv ...any) { n.log.Warn(msg, append(kv, "component", "state")...) },
	}
}

// moveSharedState runs it at startup, and a move that fails stops the
// node: see stateMove.run.
func (n *node) moveSharedState() {
	if err := n.sharedStateMove().run(); err != nil {
		cli.Fatalf("%v", err)
	}
}

// stateDirProblems says, for each of the node's own directories that
// exists, why somebody other than root could write it. The node runs as
// root and reads back what it keeps there -- a pillar, the record of
// which signed jobs it has run -- so a directory another account can
// write is one that account can rewrite those in.
func stateDirProblems(cfg *config.Config) []string {
	var out []string
	seen := map[string]bool{}
	for _, dir := range []string{nodeStateDir(cfg), nodeCacheDir(cfg)} {
		if seen[dir] {
			continue
		}
		seen[dir] = true
		info, err := os.Stat(dir)
		if err != nil {
			continue
		}
		if err := stateEntryTrusted(dir, info); err != nil {
			out = append(out, err.Error())
		}
	}
	return out
}

// warnStateDirs says the same at startup, once per problem.
func (n *node) warnStateDirs() {
	for _, p := range stateDirProblems(n.cfg) {
		n.log.Warn("a directory this node trusts can be written by another account",
			"component", "state", "problem", p)
	}
}
