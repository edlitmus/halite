package builtin

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

func newCtx(test bool) *exec.Context {
	return &exec.Context{
		Ctx:    context.Background(),
		Grains: value.MapOf("os", "Ubuntu", "os_family", "Debian", "halostatversion", "0.0.0-dev"),
		Pillar: value.NewMap(0),
		Config: value.NewMap(0),
		NodeID: "test.node",
		Env:    "base",
		Test:   test,
		Runner: &exec.RecordingRunner{},
	}
}

func run(t *testing.T, r *Registries, name string, args *value.Map, test bool) states.Result {
	t.Helper()
	res, err := r.States.Call(newCtx(test), name, args)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res
}

// ---- the test-mode conformance harness, SPEC section 11.6 ----

func TestFileStatesConformToTestMode(t *testing.T) {
	r := New()
	dir := t.TempDir()

	// A file server, because `file.recurse` needs one and a local tree is
	// one.
	//
	// It refuses without `exec.FileLister`, saying it needs "a tree, which
	// a node running against a hub or its own roots has" -- and the second
	// half of that is `fileserver.Fetcher`, which implements ListUnder over
	// a local tree. So this needs no hub and no machine: a roots directory
	// the test writes is a file server, and `file.recurse` is reachable
	// in-process. DIVERGENCE 5.157.
	roots := t.TempDir()
	if err := os.MkdirAll(filepath.Join(roots, "tree", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		filepath.Join(roots, "tree", "one.conf"):           "one\n",
		filepath.Join(roots, "tree", "nested", "two.conf"): "two\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	files := fileserver.NewFetcher(fileserver.NewRoots(map[string][]string{"base": {roots}}))
	withFiles := func(test bool) *exec.Context {
		c := newCtx(test)
		c.Files = files
		return c
	}

	// A probe reports the observable state of a path, so the harness can
	// check directly that test mode touched nothing rather than inferring
	// it from the module's own answers.
	probePath := func(path string) func() (string, error) {
		return func() (string, error) {
			info, err := os.Lstat(path)
			if os.IsNotExist(err) {
				return "absent", nil
			}
			if err != nil {
				return "", err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				target, err := os.Readlink(path)
				return "symlink -> " + target, err
			}
			if info.IsDir() {
				return "dir " + formatMode(info.Mode()), nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("file %s %q %d", formatMode(info.Mode()), b, info.ModTime().UnixNano()), nil
		}
	}

	// probeTree reports every file under a root and what it holds, so a
	// copy that loses a nested entry fails rather than passing on the top
	// level alone.
	probeTree := func(root string) func() (string, error) {
		return func() (string, error) {
			var seen []string
			err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					if os.IsNotExist(err) && path == root {
						return nil
					}
					return err
				}
				rel, _ := filepath.Rel(root, path)
				if d.IsDir() {
					seen = append(seen, "dir "+rel)
					return nil
				}
				info, err := d.Info()
				if err != nil {
					return err
				}
				body, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				seen = append(seen, fmt.Sprintf("file %s %s %q", rel, formatMode(info.Mode()), body))
				return nil
			})
			if err != nil {
				return "", err
			}
			sort.Strings(seen)
			return strings.Join(seen, "\n"), nil
		}
	}

	cases := []states.Conformance{
		{
			Name:  "file.managed",
			Probe: probePath(filepath.Join(dir, "managed.conf")),
			Args: value.MapOf(
				"name", filepath.Join(dir, "managed.conf"),
				"contents", "hello\n",
				"mode", "0640",
			),
			Setup: func() error { return os.RemoveAll(filepath.Join(dir, "managed.conf")) },
		},
		{
			Name:  "file.directory",
			Probe: probePath(filepath.Join(dir, "adir")),
			Args:  value.MapOf("name", filepath.Join(dir, "adir"), "mode", "0750"),
			Setup: func() error { return os.RemoveAll(filepath.Join(dir, "adir")) },
		},
		{
			Name:  "file.symlink",
			Probe: probePath(filepath.Join(dir, "alink")),
			Args:  value.MapOf("name", filepath.Join(dir, "alink"), "target", "/etc/hosts"),
			Setup: func() error { return os.RemoveAll(filepath.Join(dir, "alink")) },
		},
		{
			Name:  "file.touch",
			Probe: probePath(filepath.Join(dir, "touched")),
			Args:  value.MapOf("name", filepath.Join(dir, "touched")),
			Setup: func() error { return os.RemoveAll(filepath.Join(dir, "touched")) },
		},
		{
			Name:  "file.absent",
			Probe: probePath(filepath.Join(dir, "doomed")),
			Args:  value.MapOf("name", filepath.Join(dir, "doomed")),
			Setup: func() error {
				return os.WriteFile(filepath.Join(dir, "doomed"), []byte("x"), 0o644)
			},
		},
		{
			Name:  "x509.private_key_managed",
			Args:  value.MapOf("name", filepath.Join(dir, "conf.key"), "algo", "ec", "keysize", int64(384)),
			Probe: probePath(filepath.Join(dir, "conf.key")),
			Setup: func() error { return os.RemoveAll(filepath.Join(dir, "conf.key")) },
		},
		{
			Name: "test.succeed_with_changes",
			Args: value.MapOf("name", "synthetic"),
			// The synthetic state reports a change every time by design,
			// which is exactly what makes it useful for exercising watch.
			SkipIdempotence:       true,
			SkipIdempotenceReason: "this state exists to report a change on every run, for exercising watch and onchanges",
		},

		// ---- The rest of `file`, which is reachable because every one of
		// them is confined to a path this test owns.
		//
		// The harness applies the state for real, twice, so a case can only
		// exist for a function whose whole effect lands inside a directory
		// the test made. That is why this list is `file` and not the other
		// forty-odd modules: `pkg.installed` and `service.running` would
		// apply to the machine running the suite, which on this project is
		// a host the fleet manages. See TestEveryStateIsCoveredOrExcused
		// for the accounting. DIVERGENCE 5.157.
		{
			Name:  "file.append",
			Probe: probePath(filepath.Join(dir, "append.conf")),
			Args: value.MapOf(
				"name", filepath.Join(dir, "append.conf"),
				"text", []any{"appended"},
			),
			Setup: func() error {
				return os.WriteFile(filepath.Join(dir, "append.conf"), []byte("first\n"), 0o644)
			},
		},
		{
			Name:  "file.prepend",
			Probe: probePath(filepath.Join(dir, "prepend.conf")),
			Args: value.MapOf(
				"name", filepath.Join(dir, "prepend.conf"),
				"text", []any{"prepended"},
			),
			Setup: func() error {
				return os.WriteFile(filepath.Join(dir, "prepend.conf"), []byte("body\n"), 0o644)
			},
		},
		{
			Name:  "file.line",
			Probe: probePath(filepath.Join(dir, "line.conf")),
			Args: value.MapOf(
				"name", filepath.Join(dir, "line.conf"),
				"content", "PermitRootLogin no",
				"mode", "ensure",
				"before", "# end",
			),
			Setup: func() error {
				return os.WriteFile(filepath.Join(dir, "line.conf"), []byte("# start\n# end\n"), 0o644)
			},
		},
		{
			Name:  "file.replace",
			Probe: probePath(filepath.Join(dir, "replace.conf")),
			Args: value.MapOf(
				"name", filepath.Join(dir, "replace.conf"),
				"pattern", "^level = .*$",
				"repl", "level = warn",
			),
			Setup: func() error {
				return os.WriteFile(filepath.Join(dir, "replace.conf"), []byte("level = info\n"), 0o644)
			},
		},
		{
			Name:  "file.comment",
			Probe: probePath(filepath.Join(dir, "comment.conf")),
			Args: value.MapOf(
				"name", filepath.Join(dir, "comment.conf"),
				"regex", "^enabled",
			),
			Setup: func() error {
				return os.WriteFile(filepath.Join(dir, "comment.conf"), []byte("enabled = yes\n"), 0o644)
			},
		},
		{
			Name:  "file.uncomment",
			Probe: probePath(filepath.Join(dir, "uncomment.conf")),
			Args: value.MapOf(
				"name", filepath.Join(dir, "uncomment.conf"),
				"regex", "^enabled",
			),
			Setup: func() error {
				return os.WriteFile(filepath.Join(dir, "uncomment.conf"), []byte("#enabled = yes\n"), 0o644)
			},
		},
		{
			Name:  "file.blockreplace",
			Probe: probePath(filepath.Join(dir, "block.conf")),
			Args: value.MapOf(
				"name", filepath.Join(dir, "block.conf"),
				"marker_start", "# HALOSTAT START",
				"marker_end", "# HALOSTAT END",
				"content", "managed = true\n",
				"append_if_not_found", true,
			),
			Setup: func() error {
				return os.WriteFile(filepath.Join(dir, "block.conf"), []byte("untouched\n"), 0o644)
			},
		},
		{
			Name:  "file.copy",
			Probe: probePath(filepath.Join(dir, "copied.conf")),
			Args: value.MapOf(
				"name", filepath.Join(dir, "copied.conf"),
				"source", filepath.Join(dir, "copy-source.conf"),
			),
			Setup: func() error {
				if err := os.WriteFile(filepath.Join(dir, "copy-source.conf"),
					[]byte("source body\n"), 0o644); err != nil {
					return err
				}
				return os.RemoveAll(filepath.Join(dir, "copied.conf"))
			},
		},
		{
			Name:  "file.serialize",
			Probe: probePath(filepath.Join(dir, "serialized.json")),
			Args: value.MapOf(
				"name", filepath.Join(dir, "serialized.json"),
				"dataset", value.MapOf("key", "value"),
				"serializer", "json",
			),
			Setup: func() error { return os.RemoveAll(filepath.Join(dir, "serialized.json")) },
		},
		{
			Name: "file.recurse",
			// The whole tree, not one file: recurse's business is the
			// nested entry, and a probe that read only the top would pass
			// on a copy that lost it.
			Probe: probeTree(filepath.Join(dir, "recursed")),
			Args: value.MapOf(
				"name", filepath.Join(dir, "recursed"),
				"source", "salt://tree",
			),
			Setup: func() error { return os.RemoveAll(filepath.Join(dir, "recursed")) },
		},
		{
			Name:  "file.rename",
			Probe: probePath(filepath.Join(dir, "renamed.conf")),
			Args: value.MapOf(
				"name", filepath.Join(dir, "renamed.conf"),
				"source", filepath.Join(dir, "rename-source.conf"),
			),
			Setup: func() error {
				if err := os.RemoveAll(filepath.Join(dir, "renamed.conf")); err != nil {
					return err
				}
				return os.WriteFile(filepath.Join(dir, "rename-source.conf"),
					[]byte("to be renamed\n"), 0o644)
			},
		},
	}

	for _, cf := range cases {
		t.Run(cf.Name, func(t *testing.T) {
			failures := cf.Check(r.States, withFiles)
			for _, f := range failures {
				t.Errorf("%s", f)
			}
		})
	}

	// The cases that need more than the shared context: commands that
	// really run, a module dispatcher, or the git binary. They live in
	// conformance_reach_test.go and are counted by the same accounting
	// below, so there is still one answer to "what is covered".
	reach := reachableConformanceCases(t, r, withFiles)
	// And the ones that need the node's own configuration, which reaches a
	// module through hooks on the context: SaveConfig, Beacons, Events and
	// their neighbours, pointed at a directory this test owns.
	reach = append(reach, nodeConformanceCases(t)...)
	// `win_dacl` acts on a path this test owns, so it belongs here rather
	// than in the live list; it runs on the windows-2022 legs of ci.yml.
	reach = append(reach, winDACLCases()...)
	for _, cc := range reach {
		name := cc.Label
		if name == "" {
			name = cc.Name
		}
		t.Run(name, func(t *testing.T) {
			if len(cc.platforms) > 0 {
				ok := false
				for _, p := range cc.platforms {
					if p == runtime.GOOS {
						ok = true
					}
				}
				if !ok {
					t.Skipf("%s is for %s and this is %s", cc.Name,
						strings.Join(cc.platforms, " or "), runtime.GOOS)
				}
			}
			if cc.Requires != "" {
				if _, err := osexec.LookPath(cc.Requires); err != nil {
					t.Skipf("%s needs %s, which is not on this machine", cc.Name, cc.Requires)
				}
			}
			ctx := withFiles
			if cc.Context != nil {
				ctx = cc.Context
			}
			for _, f := range cc.Check(r.States, ctx) {
				t.Errorf("%s", f)
			}
		})
	}

	// And the accounting, here rather than in a test of its own so that it
	// reads the very list that just ran. Two lists of what is covered
	// would disagree; this repository has found that three times in a week.
	t.Run("every state is covered or excused", func(t *testing.T) {
		covered := map[string]bool{}
		for _, cf := range cases {
			covered[cf.Name] = true
		}
		for _, cc := range reach {
			covered[cc.Name] = true
		}
		// And the machine-level ones, whose cases live in
		// live_conformance_test.go and run only where a machine has been
		// offered up.
		//
		// A live case must be *constructed* on every platform and gated by
		// its `platforms` field, never omitted. One was built inside
		// `if key != ""` and so vanished on Windows, where there is no
		// harmless sysctl to name -- and `sysctl.present` then read as
		// having no case at all. This accounting is what caught it, on the
		// windows-2022 leg, which is the argument for running it on every
		// platform rather than once: coverage measured only where the audit
		// happens to run is not coverage. Their *names* are read here so that a state with a
		// live case does not read as uncovered; whether the case ran is a
		// different question, and the live suite counts that itself and
		// fails when nothing ran. Building the list is side-effect free by
		// construction -- see liveRoot.
		liveCovered := map[string]bool{}
		for _, lc := range liveConformanceCases() {
			covered[lc.Name] = true
			liveCovered[lc.Name] = true
		}
		var missing []string
		for _, name := range r.States.Signatures().Names() {
			if covered[name] || unconformed[name] != "" {
				continue
			}
			missing = append(missing, name)
		}
		sort.Strings(missing)
		for _, name := range missing {
			t.Errorf("%s has no conformance case and no entry in `unconformed`. "+
				"SPEC 11.6's harness is what checks that a state makes no change in "+
				"test mode, predicts what it would change, and converges -- and "+
				"`internal/states`'s own package comment says every state module must "+
				"pass it. Add a case, or say in `unconformed` why this one cannot have "+
				"one.", name)
		}
		// The other direction: an excuse for a function that no longer
		// exists is an exemption nobody granted, covering whatever takes
		// that name next.
		real := map[string]bool{}
		for _, name := range r.States.Signatures().Names() {
			real[name] = true
		}
		for name, why := range unconformed {
			if !real[name] {
				t.Errorf("`unconformed` excuses %s, which is not a state function", name)
			}
			if strings.TrimSpace(why) == "" {
				t.Errorf("`unconformed` excuses %s with no reason", name)
			}
			if covered[name] {
				t.Errorf("%s has a conformance case and is also excused; delete the excuse", name)
			}
		}
		// Counted rather than written down, because a number in prose is a
		// number that drifts: `plan.md` said 6 when it was 7, and this
		// file's own comment said eleven when it was six.
		unchangingOnly := map[string]bool{}
		for _, cc := range reach {
			if cc.Unchanging {
				unchangingOnly[cc.Name] = true
			}
		}
		for _, cc := range reach {
			if !cc.Unchanging {
				delete(unchangingOnly, cc.Name)
			}
		}
		for _, cf := range cases {
			delete(unchangingOnly, cf.Name)
		}
		t.Logf("%d of %d state functions have a conformance case (%d of them only on a "+
			"live machine); %d are excused; %d have a case only because the harness can "+
			"express a state that changes nothing",
			len(covered), len(r.States.Signatures().Names()), len(liveCovered),
			len(unconformed), len(unchangingOnly))
	})
}

// ---- file.managed behaviour ----

func TestFileManagedCreatesWithModeAndContents(t *testing.T) {
	r := New()
	dir := t.TempDir()
	path := filepath.Join(dir, "nginx.conf")

	args := value.MapOf("name", path, "contents", "worker_processes 4;\n", "mode", "0644")
	res := run(t, r, "file.managed", args, false)
	if !res.Succeeded() || !res.HasChanges() {
		t.Fatalf("result = %+v", res)
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "worker_processes 4;\n" {
		t.Errorf("contents = %q", b)
	}
	// The mode is checked where a mode is what decides permissions.
	// Windows has none: os.Stat synthesises 0666 for anything writable,
	// so this assertion read 0666 and said nothing about the file. What
	// the state does with a mode there is covered by
	// TestAModeThatCannotBeCarriedOutIsSaidSoOnceAndConverges.
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(path)
		if formatMode(info.Mode()) != "0644" {
			t.Errorf("mode = %s", formatMode(info.Mode()))
		}
	}
}

func TestFileManagedTestModeWritesNothing(t *testing.T) {
	r := New()
	dir := t.TempDir()
	path := filepath.Join(dir, "absent.conf")

	res := run(t, r, "file.managed", value.MapOf("name", path, "contents", "x\n"), true)
	if res.Result != nil {
		t.Errorf("test mode must return a nil result when it would change, got %v", res.ResultString())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("test mode created the file")
	}
}

func TestFileManagedShowsADiff(t *testing.T) {
	r := New()
	dir := t.TempDir()
	path := filepath.Join(dir, "app.conf")
	if err := os.WriteFile(path, []byte("port = 80\ndebug = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res := run(t, r, "file.managed", value.MapOf("name", path, "contents", "port = 8080\ndebug = false\n"), true)
	diff, _ := res.Changes.Get("diff")
	text, _ := diff.(string)
	if !strings.Contains(text, "-port = 80") || !strings.Contains(text, "+port = 8080") {
		t.Errorf("diff should show the change:\n%s", text)
	}
	if strings.Contains(text, "-debug") {
		t.Errorf("the diff should not show unchanged lines:\n%s", text)
	}
}

// A binary file is named, not diffed. Replacing a 17 MB halostat-node from
// the tree on a FreeBSD node made a 60 MB return of its line diff, which
// the hub refused, so the job that upgraded the node was never answered
// (DIVERGENCE 5.623). The size the hub would see is what is checked: the
// diff must not grow with the file.
func TestFileManagedNamesABinaryReplacementRatherThanDiffingIt(t *testing.T) {
	r := New()
	dir := t.TempDir()
	// Two "executables": a NUL in the header, then a megabyte of lines
	// that differ throughout, which is what a line diff of two builds
	// of one program looks like.
	binary := func(tag string) []byte {
		var b strings.Builder
		b.WriteString("\x7fELF\x02\x01\x01\x00")
		for i := 0; i < 1<<15; i++ {
			fmt.Fprintf(&b, "%s line %d of a program\n", tag, i)
		}
		return []byte(b.String())
	}
	src := filepath.Join(dir, "halostat-node.new")
	if err := os.WriteFile(src, binary("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	text := filepath.Join(dir, "text.conf")
	if err := os.WriteFile(text, []byte("port = 80\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		current []byte // nil: the file does not exist
		source  string
		want    string
	}{
		{"binary over binary", binary("old"), src, "Replace binary file"},
		{"binary over text", []byte("port = 80\n"), src, "Replace text file with binary file"},
		{"text over binary", binary("old"), text, "Replace binary file with text file"},
		{"binary where there was none", nil, src, "New binary file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "halostat-node")
			if tc.current != nil {
				if err := os.WriteFile(path, tc.current, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, test := range []bool{true, false} {
				res := run(t, r, "file.managed", value.MapOf("name", path, "source", tc.source), test)
				diff, _ := res.Changes.Get("diff")
				if diff != tc.want {
					got := fmt.Sprint(diff)
					if len(got) > 200 {
						got = fmt.Sprintf("%.200s… (%d bytes)", got, len(got))
					}
					t.Errorf("test=%v: diff = %q, want %q", test, got, tc.want)
				}
			}
			b, _ := os.ReadFile(path)
			want, _ := os.ReadFile(tc.source)
			if string(b) != string(want) {
				t.Error("the file was not replaced")
			}
		})
	}

	// file.copy and file.diff share the diff and say the same.
	dst := filepath.Join(dir, "copy")
	if err := os.WriteFile(dst, binary("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := run(t, r, "file.copy", value.MapOf("name", dst, "source", src), true)
	if diff, _ := res.Changes.Get("diff"); diff != "Replace binary file" {
		t.Errorf("file.copy diff = %.200v", diff)
	}
}

func TestFileManagedIsIdempotent(t *testing.T) {
	r := New()
	dir := t.TempDir()
	path := filepath.Join(dir, "same.conf")
	args := value.MapOf("name", path, "contents", "unchanged\n", "mode", "0600")

	first := run(t, r, "file.managed", args, false)
	if !first.HasChanges() {
		t.Fatal("the first run should have created the file")
	}
	second := run(t, r, "file.managed", args, false)
	if second.HasChanges() {
		t.Errorf("the second run reported changes: %+v", second.Changes)
	}
	if !strings.Contains(second.Comment, "already") {
		t.Errorf("comment = %q", second.Comment)
	}
}

func TestFileManagedVerifiesSourceHash(t *testing.T) {
	r := New()
	dir := t.TempDir()
	src := filepath.Join(dir, "source.txt")
	if err := os.WriteFile(src, []byte("payload\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	digest, err := hashBytes([]byte("payload\n"), "sha256")
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "dest.txt")

	// The right digest is accepted.
	res := run(t, r, "file.managed", value.MapOf(
		"name", dst, "source", src, "source_hash", "sha256="+digest), false)
	if !res.Succeeded() {
		t.Fatalf("a correct source_hash was rejected: %s", res.Comment)
	}

	// The wrong digest is refused before anything is written.
	dst2 := filepath.Join(dir, "dest2.txt")
	res = run(t, r, "file.managed", value.MapOf(
		"name", dst2, "source", src, "source_hash", "sha256="+strings.Repeat("0", 64)), false)
	if res.Succeeded() {
		t.Error("a wrong source_hash must fail the state")
	}
	if _, err := os.Stat(dst2); !os.IsNotExist(err) {
		t.Error("the file was written despite a failed hash check")
	}
}

func TestFileManagedContentsFromPillar(t *testing.T) {
	r := New()
	dir := t.TempDir()
	path := filepath.Join(dir, "frompillar.conf")

	c := newCtx(false)
	c.Pillar = value.MapOf("app", value.MapOf("banner", "welcome"))
	res, err := r.States.Call(c, "file.managed", value.MapOf("name", path, "contents_pillar", "app:banner"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Succeeded() {
		t.Fatalf("result: %s", res.Comment)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "welcome\n" {
		t.Errorf("contents = %q", b)
	}

	// A pillar key that is not there is an error naming the key, not an
	// empty file.
	res, err = r.States.Call(c, "file.managed", value.MapOf("name", path+"2", "contents_pillar", "app:absent"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Succeeded() || !strings.Contains(res.Comment, "app:absent") {
		t.Errorf("a missing pillar key should fail by name: %s", res.Comment)
	}
}

func TestFileManagedRefusesUnquotedMode(t *testing.T) {
	r := New()
	_, err := r.States.Call(newCtx(false), "file.managed",
		value.MapOf("name", "/tmp/x", "mode", int64(420)))
	if err == nil || !strings.Contains(err.Error(), "quoted") {
		t.Errorf("an integer mode must be refused with advice, got %v", err)
	}
}

func TestWriteAtomicLeavesNoPartialFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "atomic.conf")
	if err := writeAtomic(path, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(path, []byte("second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The temporary file must be gone: a directory littered with
	// half-written configuration is exactly what atomic writes prevent.
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".halostat-") {
			t.Errorf("a temporary file survived: %s", e.Name())
		}
	}
	b, _ := os.ReadFile(path)
	if string(b) != "second\n" {
		t.Errorf("contents = %q", b)
	}
}

// ---- cmd ----

func TestCmdDefaultsToNoShell(t *testing.T) {
	// Salt's default of a shell for cmd.run is the root of most of its
	// injection findings, and inverting it is deliberate. SPEC 15.2.
	r := New()
	rec := &exec.RecordingRunner{}
	c := newCtx(false)
	c.Runner = rec

	if _, err := r.States.Call(c, "cmd.run", value.MapOf("name", "/bin/echo", "args", []any{"hello"})); err != nil {
		t.Fatal(err)
	}
	if len(rec.Ran) != 1 {
		t.Fatalf("ran %d commands", len(rec.Ran))
	}
	if rec.Ran[0].Shell {
		t.Error("cmd.run used a shell by default")
	}
	if len(rec.Ran[0].Argv) != 2 || rec.Ran[0].Argv[0] != "/bin/echo" {
		t.Errorf("argv = %v", rec.Ran[0].Argv)
	}
}

func TestCmdShellIsOptIn(t *testing.T) {
	r := New()
	rec := &exec.RecordingRunner{}
	c := newCtx(false)
	c.Runner = rec
	var logged []string
	c.Log = func(level, msg string) { logged = append(logged, level+": "+msg) }

	if _, err := r.States.Call(c, "cmd.run", value.MapOf("name", "echo a | wc -l", "shell", true)); err != nil {
		t.Fatal(err)
	}
	if !rec.Ran[0].Shell {
		t.Error("shell: true was not honoured")
	}
	// Opting into a shell is logged, so the decision is visible.
	found := false
	for _, l := range logged {
		if strings.Contains(l, "shell") {
			found = true
		}
	}
	if !found {
		t.Errorf("using a shell should be logged, got %v", logged)
	}
}

func TestCmdTestModeRunsNothing(t *testing.T) {
	r := New()
	rec := &exec.RecordingRunner{}
	c := newCtx(true)
	c.Runner = rec

	res, err := r.States.Call(c, "cmd.run", value.MapOf("name", "/bin/false"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Ran) != 0 {
		t.Errorf("test mode ran %d commands", len(rec.Ran))
	}
	if res.Result != nil {
		t.Errorf("test mode should report that it would run the command, got %s", res.ResultString())
	}
}

func TestCmdWaitOnlyRunsOnWatch(t *testing.T) {
	r := New()
	rec := &exec.RecordingRunner{}
	c := newCtx(false)
	c.Runner = rec

	res, err := r.States.Call(c, "cmd.wait", value.MapOf("name", "/bin/true"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Ran) != 0 || res.HasChanges() {
		t.Error("cmd.wait ran on its own")
	}

	if _, err := r.States.CallWatch(c, "cmd.wait", value.MapOf("name", "/bin/true")); err != nil {
		t.Fatal(err)
	}
	if len(rec.Ran) != 1 {
		t.Error("cmd.wait did not run when its watch fired")
	}
}

// ---- pkg, exercised through a recorded package manager ----

func TestPkgInstalledPlansAndReports(t *testing.T) {
	r := New()
	rec := &exec.RecordingRunner{
		Responses: map[string]exec.Result{
			`dpkg-query -W "-f=\${Package}\\t\${Architecture}\\t\${Version}\\t\${Status}\\n"`: {
				Stdout: "curl\tamd64\t7.81.0\tinstall ok installed\n",
			},
		},
	}
	c := newCtx(true)
	c.Runner = rec

	// The apt provider is only chosen when its binaries are present, so a
	// node without them reports that plainly rather than guessing.
	res, err := r.States.Call(c, "pkg.installed", value.MapOf("name", "nginx"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Succeeded() && res.Result != nil && *res.Result {
		// On a host that has no package manager the state reports why.
		if !strings.Contains(res.Comment, "package") {
			t.Errorf("comment = %q", res.Comment)
		}
	}
}

func TestPackageSpecsReadsBothForms(t *testing.T) {
	// `pkgs` as a plain list.
	names, versions, _ := packageSpecs(value.MapOf("pkgs", []any{"curl", "jq"}))
	if len(names) != 2 || len(versions) != 0 {
		t.Errorf("names=%v versions=%v", names, versions)
	}
	// `pkgs` carrying pinned versions, which is Salt's
	// list-of-single-key-mappings form.
	names, versions, _ = packageSpecs(value.MapOf("pkgs", []any{
		value.MapOf("nginx", "1.24.0"),
		value.MapOf("curl", nil),
	}))
	if len(names) != 2 || versions["nginx"] != "1.24.0" {
		t.Errorf("names=%v versions=%v", names, versions)
	}
	// A bare name plus a version.
	names, versions, _ = packageSpecs(value.MapOf("name", "nginx", "version", "1.24.*"))
	if len(names) != 1 || versions["nginx"] != "1.24.*" {
		t.Errorf("names=%v versions=%v", names, versions)
	}
}

func TestVersionSatisfies(t *testing.T) {
	cases := []struct {
		installed, want string
		ok              bool
	}{
		{"1.24.0", "1.24.0", true},
		{"1.24.0", "1.24.*", true},
		{"1.25.0", "1.24.*", false},
		{"1.24.0", "", true},
		{"1.24.0", "1.23.0", false},
	}
	for _, c := range cases {
		if got := versionSatisfies(nil, c.installed, c.want, false); got != c.ok {
			t.Errorf("versionSatisfies(%q, %q) = %v", c.installed, c.want, got)
		}
	}
}

// An allow_updates pin without a release is a floor that the installed
// package, which rpm always reports with one, still clears. CompareRPM
// used to reach this through "an absent release matches any" (0); since it
// follows rpm 4.16 it reaches it through "a present release sorts after an
// absent one" (1), and `>= 0` is true either way. A pin one version above
// is still not met (DIVERGENCE 5.177).
func TestVersionSatisfiesAnRPMFloorWithoutARelease(t *testing.T) {
	c := newCtx(false)
	c.Grains = value.MapOf("os_family", "RedHat")
	for _, tc := range []struct {
		installed, want string
		ok              bool
	}{
		{"1.0-1.el9", "1.0", true},
		{"1.1-1.el9", "1.0", true},
		{"1.0-1.el9", "1.0-2.el9", false},
		{"1.0-1.el9", "1.1", false},
	} {
		if got := versionSatisfies(c, tc.installed, tc.want, true); got != tc.ok {
			t.Errorf("allow_updates: installed %q, pin %q: satisfied = %v, want %v", tc.installed, tc.want, got, tc.ok)
		}
	}
}

// ---- sys ----

func TestSysDocReadsTheBuildTimeSignatures(t *testing.T) {
	r := New()
	out, err := r.Exec.Call(newCtx(false), "sys.doc", value.MapOf("name", "cmd.run"))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(*value.Map)
	doc, ok := m.Get("cmd.run")
	if !ok {
		t.Fatal("cmd.run has no documentation")
	}
	text := doc.(string)
	for _, want := range []string{"cmd.run", "arbitrary code", "must be granted by name"} {
		if !strings.Contains(text, want) {
			t.Errorf("sys.doc output is missing %q:\n%s", want, text)
		}
	}
}

// TestArbitraryCodeIsMarked holds the functions that can run whatever the
// caller asks to being declared as such, because the RBAC rule of SPEC
// section 23.5 refuses to grant them by wildcard and can only do that if
// the signature says so.
func TestArbitraryCodeIsMarked(t *testing.T) {
	r := New()
	// `schedule.add` and `schedule.modify` are on this list for the same
	// reason `schedule.run_job` always was: they name the function a job
	// will run. The delay does not change what they can do -- it only
	// means the arbitrary code runs a minute later, from the scheduler,
	// which does not check SPEC 25.6's signature because it runs the
	// node's own configuration.
	for _, name := range []string{
		"cmd.run", "cmd.run_all", "cmd.run_stdout", "cmd.retcode",
		"schedule.add", "schedule.modify", "schedule.run_job",
	} {
		sig, ok := r.Exec.Signatures().Lookup(name)
		if !ok {
			t.Errorf("%s is missing", name)
			continue
		}
		if !sig.ArbitraryCode {
			t.Errorf("%s must declare arbitrary_code", name)
		}
	}
	// A function that does not run arbitrary code must not claim to.
	for _, name := range []string{"test.ping", "file.read", "sys.doc", "schedule.list", "schedule.delete"} {
		sig, ok := r.Exec.Signatures().Lookup(name)
		if !ok {
			t.Errorf("%s is missing", name)
			continue
		}
		if sig.ArbitraryCode {
			t.Errorf("%s should not declare arbitrary_code", name)
		}
	}
}

// TestEveryFunctionThatRunsCallerCodeIsMarked reads the execution
// registry alone, which is what a node computes `require_job_signature:
// [arbitrary_code]` from (cmd/halostat-node/jobsignature.go).
//
// The check DIVERGENCE 5.16 added asked the hub's set, and the hub merges
// the execution and state registries by name. The state module
// `cmd.script` declared arbitrary_code, so the name `cmd.script` was in
// the hub's set and the check passed — while the execution function of
// the same name, the one a job actually runs, did not declare it, and a
// node read it as an ordinary mutating function. That was the blind
// spot, and three more code-running functions (`cmd.script_retcode`,
// `cmd.exec_code`, `cmd.run_bg`) sat in it because no list named them.
// DIVERGENCE 5.297.
//
// So there are three rules here, and only the first is a list:
//
//   - the named functions, looked up in the execution registry;
//   - a state function that declares arbitrary_code makes its execution
//     twin declare it too, because the hub's merge would otherwise make
//     the two daemons disagree about the twin;
//   - every mutating function in the `cmd` module declares it, because
//     running something the caller names is what that module is for. A
//     new `cmd.*` function arrives covered or fails here; it does not
//     depend on somebody adding it to the list.
func TestEveryFunctionThatRunsCallerCodeIsMarked(t *testing.T) {
	r := New()
	execs := r.Exec.Signatures()

	for _, name := range []string{
		"cmd.run", "cmd.run_all", "cmd.run_stdout", "cmd.run_stderr", "cmd.retcode",
		"cmd.shell", "cmd.script", "cmd.script_retcode", "cmd.exec_code", "cmd.run_bg",
		"file.write", "file.replace",
	} {
		sig, ok := execs.Lookup(name)
		if !ok {
			t.Errorf("%s is missing from the execution registry", name)
			continue
		}
		if !sig.ArbitraryCode {
			t.Errorf("the execution function %s runs what the caller supplies and must declare arbitrary_code", name)
		}
	}

	twins := 0
	for _, name := range r.States.Names() {
		state, _ := r.States.Signatures().Lookup(name)
		if !state.ArbitraryCode {
			continue
		}
		exec, ok := execs.Lookup(name)
		if !ok {
			continue
		}
		twins++
		if !exec.ArbitraryCode {
			t.Errorf("the state %s declares arbitrary_code and its execution twin does not; "+
				"the hub merges the two by name and the node reads only the execution one, "+
				"so they disagree about whether an unsigned %s may run", name, name)
		}
	}
	if twins == 0 {
		t.Error("no arbitrary-code state has an execution twin; the twin rule has stopped checking anything")
	}

	cmdMutating := 0
	for _, name := range execs.Names() {
		sig, _ := execs.Lookup(name)
		if sig.Module != "cmd" || !sig.Mutates {
			continue
		}
		cmdMutating++
		if !sig.ArbitraryCode {
			t.Errorf("%s is a mutating cmd function and does not declare arbitrary_code", name)
		}
	}
	if cmdMutating < 10 {
		t.Errorf("only %d mutating cmd functions were found; the module rule is not looking where it thinks", cmdMutating)
	}
}

// secondTier is the owner's decision on DIVERGENCE 5.297's second tier
// (issue 619): the functions that make a node run code the caller chose,
// later or indirectly, and that a wildcard grant therefore no longer
// includes. Each declares arbitrary_code in the registry named.
var secondTier = map[string][]string{
	"exec": {
		"pip.install", "npm.install", "gem.install", "cargo.install", "go.install",
		"composer.require", "cpan.install", "virtualenv.create", "maven.run",
		"at.at", "win_task.create",
	},
	"state": {"cron.present"},
}

// The other half of the decision: these write content that can become
// code (a file, an authorized key, a sudoers rule) and were considered
// with the second tier, and they keep their wildcard grants. A test that
// held only the marked list would let one of these be marked later with
// nothing recording that the owner decided otherwise. file.write and
// file.replace were marked by 5.16 and are not in this list.
var secondTierKept = map[string][]string{
	"exec":  {"file.append", "file.patch", "file.copy", "file.touch", "file.remove"},
	"state": {"file.managed", "file.append", "ssh_auth.present", "sudo.present"},
}

func TestTheSecondTierIsMarkedAndTheRestIsNot(t *testing.T) {
	r := New()
	registries := map[string]*signature.Registry{"exec": r.Exec.Signatures(), "state": r.States.Signatures()}
	for kind, names := range secondTier {
		for _, name := range names {
			sig, ok := registries[kind].Lookup(name)
			if !ok {
				t.Errorf("the %s function %s is missing", kind, name)
				continue
			}
			if !sig.ArbitraryCode {
				t.Errorf("the %s function %s runs code the caller chose and must declare arbitrary_code (issue 619)", kind, name)
			}
		}
	}
	for kind, names := range secondTierKept {
		for _, name := range names {
			sig, ok := registries[kind].Lookup(name)
			if !ok {
				t.Errorf("the %s function %s is missing; the decision of issue 619 names it", kind, name)
				continue
			}
			if sig.ArbitraryCode {
				t.Errorf("the %s function %s declares arbitrary_code; issue 619 decided it keeps its wildcard grant, "+
					"so changing that is a SPEC 23.5 decision, not a signature edit", kind, name)
			}
		}
	}
}

// TestEveryStateModuleDeclaresItsTestMode is the check that keeps the
// signature honest as modules are added.
func TestEveryStateModuleDeclaresItsTestMode(t *testing.T) {
	r := New()
	for _, name := range r.States.Names() {
		sig, _ := r.States.Signatures().Lookup(name)
		if sig.Mutates && sig.TestMode == signature.TestNotApplicable {
			t.Errorf("%s changes the system, so its test mode cannot be not_applicable", name)
		}
		if sig.Doc == "" {
			t.Errorf("%s has no documentation", name)
		}
	}
}

// A test-mode comment must read as a prediction. The same description
// serves both outcomes, and a test run reporting "/etc/motd was created"
// reads as though it happened: an operator scanning a --test log for what
// it is about to do would see a past tense and believe the change had
// already been made.
func TestTestModeCommentsArePredictions(t *testing.T) {
	r := New()
	dir := t.TempDir()
	path := filepath.Join(dir, "f")

	args := value.MapOf("name", path, "contents", "x\n", "mode", "0644")
	res, err := r.States.Call(newCtx(true), "file.managed", args)
	if err != nil {
		t.Fatal(err)
	}
	if res.Result != nil {
		t.Fatalf("test mode should predict: %+v", res)
	}
	if !strings.Contains(res.Comment, "would be created") {
		t.Errorf("test-mode comment %q should be in the conditional", res.Comment)
	}
	if strings.Contains(res.Comment, "was created") {
		t.Errorf("test-mode comment %q reads as though the change happened", res.Comment)
	}

	// The real run says it happened, because it did.
	res, err = r.States.Call(newCtx(false), "file.managed", args)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Comment, "was created") {
		t.Errorf("applied comment %q should be in the past tense", res.Comment)
	}
}

// skipOffPlatform skips a test whose module is declared for platforms
// this node is not one of.
//
// It takes the module's own list rather than naming a platform to avoid,
// which is the distinction three separate guards in this package have
// had to learn: `if runtime.GOOS == "windows"` is true of the one
// machine it was written on and says nothing about the next one. macOS
// walked through two such guards the first time a runner existed.
//
// The registry refuses these modules off their platforms, correctly, so
// a test that calls one there is asserting against the refusal rather
// than against the module.
func skipOffPlatform(t *testing.T, platforms []string) {
	t.Helper()
	for _, p := range platforms {
		if runtime.GOOS == p {
			return
		}
	}
	t.Skipf("this module is declared for %s and this node is %s; the registry refuses it here",
		strings.Join(platforms, ", "), runtime.GOOS)
}

// Every registration function in this package is actually called.
//
// # The defect this exists to catch
//
// `system_module.go` was written complete -- four power verbs, the clock
// writer, the computer description, 735 lines with its own tests passing
// -- and `registerSystemModule` was never added to `New()`. Nothing
// failed. The package compiled, because an uncalled package-level
// function is not an error in Go; the module's own tests passed, because
// they built a registry and called `registerSystemModule` directly; and
// the file even carried a comment saying the wiring "belongs to whoever
// assembles builtin.go", which is exactly the kind of note that is true
// when written and forgotten by morning. A whole module of SPEC 15.2 was
// absent from every build and from `sys.list`, and the only thing that
// eventually noticed was the ledger audit in internal/specaudit
// complaining about a *different* module's totals.
//
// So this walks the package's own source for registration functions and
// checks each one is called somewhere -- by `New()` directly, or by
// another registration function that `New()` reaches. It does not try to
// prove reachability from `New()` transitively, which would want a call
// graph; "defined and called by nobody at all" is the shape that
// actually happened and it is cheap to be certain about.
func TestEveryRegistrationFunctionIsCalled(t *testing.T) {
	defined, called := registrationFunctionsInThisPackage(t)

	for name := range defined {
		if !called[name] {
			t.Errorf("%s is defined and never called, so whatever it registers is in no build. "+
				"Add it to New(), or to the register function that owns it.", name)
		}
	}
	// A floor, so that a change which breaks the scan shows up as a
	// failure rather than as a pass over an empty set.
	if len(defined) < 50 {
		t.Fatalf("only %d registration functions were found in this package, which means the "+
			"scan below stopped matching them rather than that they were deleted", len(defined))
	}
}

// registrationFunctionsInThisPackage reads the package's .go files and
// returns the register* functions it defines and the ones it calls.
//
// Test files are excluded from the *called* side on purpose: a test that
// calls `registerSystemModule` into a registry of its own is how the
// unwired module looked covered, so a call from a test must not count as
// the module being wired into anything that ships.
func registrationFunctionsInThisPackage(t *testing.T) (defined, called map[string]bool) {
	t.Helper()
	defined, called = map[string]bool{}, map[string]bool{}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("this package's own directory could not be read: %v", err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		body, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("%s could not be read: %v", name, err)
		}
		for _, line := range strings.Split(string(body), "\n") {
			trimmed := strings.TrimSpace(line)
			// A definition: `func registerX(` at the start of a line.
			if fn, ok := registrationName(trimmed, "func register"); ok {
				defined[fn] = true
				continue
			}
			// A call: `registerX(` anywhere a statement can start. Comments
			// are skipped so that prose naming a function does not count as
			// wiring it -- system_module.go's own comment named
			// registerSystemModule while nothing called it.
			if strings.HasPrefix(trimmed, "//") {
				continue
			}
			if i := strings.Index(trimmed, "register"); i >= 0 {
				if fn, ok := registrationName(trimmed[i:], "register"); ok {
					called[fn] = true
				}
			}
		}
	}
	return defined, called
}

// registrationName pulls `registerX` out of a line beginning with the
// given prefix, returning false unless an open parenthesis follows the
// name.
func registrationName(line, prefix string) (string, bool) {
	if !strings.HasPrefix(line, prefix) {
		return "", false
	}
	rest := line[len("func "):]
	if prefix == "register" {
		rest = line
	}
	open := strings.IndexByte(rest, '(')
	if open <= 0 {
		return "", false
	}
	name := rest[:open]
	if !strings.HasPrefix(name, "register") || strings.ContainsAny(name, " \t.,){") {
		return "", false
	}
	return name, true
}

// Every declared privilege is one the gate recognises.
//
// `make release-gate` decides what it covers by reading these strings, and
// it read them with `strings.Contains(p, "root")`. `cmd` declares
// "whatever the command needs" — honest prose, containing no "root" — so
// ten functions including `cmd.run`, `cmd.script` and `cmd.exec_code` sat
// outside the one check written to catch a module nobody has considered,
// and `cmd` had no evidence row at all. 23 mutating modules were out of
// scope that way; this closes the door on a new one arriving the same way,
// by making the field a vocabulary rather than prose. DIVERGENCE 5.140.
func TestEveryPrivilegeIsOneTheGateKnows(t *testing.T) {
	known := map[string]bool{
		signature.PrivRoot:          true,
		signature.PrivRootForOthers: true,
		signature.PrivCaller:        true,
		signature.PrivTargetAccount: true,
		signature.PrivZFSDelegation: true,
	}
	r := New()
	seen := 0
	// State signatures as well: the gate reads both, and a state that
	// changes the machine itself declares its privilege here and nowhere
	// else. `zfs`'s states said "root, or a delegated zfs permission",
	// and `cron`'s and `ssh_auth`'s "the target account, or root", while
	// this read the execution registry alone (DIVERGENCE 5.200).
	sigs := []*signature.Registry{r.Exec.Signatures(), r.States.Signatures()}
	for _, reg := range sigs {
		for _, name := range reg.Names() {
			sig, _ := reg.Lookup(name)
			for _, p := range sig.Privileges {
				seen++
				if !known[p] {
					t.Errorf("%s declares the privilege %q, which is not one of the vocabulary in "+
						"internal/signature. The release gate reads this field to decide what it "+
						"covers, so a phrase it does not know is a way past it: use PrivRoot, "+
						"PrivRootForOthers or PrivCaller, or add a constant and teach "+
						"NeedsPrivilege about it.", name, p)
				}
			}
		}
	}
	if seen == 0 {
		t.Fatal("no function declares a privilege, so this check has stopped checking")
	}
	t.Logf("checked %d privilege declaration(s)", seen)
}

// And the gate covers the module that can run anything.
func TestTheReleaseGateCoversArbitraryCode(t *testing.T) {
	for _, m := range New().Trust() {
		if m.Module == "cmd" {
			if !m.Root {
				t.Error("`cmd` is outside the release gate, and it runs whatever it is given")
			}
			if !m.Demonstrated {
				t.Error("`cmd` has no evidence declaration")
			}
			return
		}
	}
	t.Fatal("`cmd` is not in the trust table at all")
}

// And the state modules that change a machine themselves. The gate read
// only execution signatures, so these -- each with no mutating execution
// function behind it -- sat outside it while it passed (DIVERGENCE
// 5.200). They are named here because the failure this guards against is
// silent: a gate that cannot see a module does not report it.
func TestTheReleaseGateCoversStateModulesThatChangeTheMachine(t *testing.T) {
	want := map[string]bool{"host": true, "zfs": true, "cron": true, "group": true, "ssh_auth": true, "ssh_known_hosts": true}
	for _, m := range New().Trust() {
		if want[m.Module] {
			if !m.Root {
				t.Errorf("`%s` is in the gate but not as a module that needs root", m.Module)
			}
			delete(want, m.Module)
		}
	}
	for m := range want {
		t.Errorf("`%s` changes a machine as root through its states and is outside the release gate", m)
	}
}
