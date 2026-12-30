//go:build unix

package builtin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// The rest of the file states, held to the rule 5.854 and 5.857 applied to
// the chmod, the chown and the write: nothing they remove, link, move,
// touch or read is reached through a link another account planted above
// the path. plantedDirLink is the shape: home-deploy, the account's, holds
// app, a link to usr, root's, with bin under it. DIVERGENCE 5.861.

// victim puts a root-owned file in usr/bin, as the thing the link would
// reach, and returns its path.
func plantedVictim(t *testing.T, usrBin string) string {
	t.Helper()
	v := filepath.Join(usrBin, "conf")
	if err := os.WriteFile(v, []byte("root's\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(v, old, old); err != nil {
		t.Fatal(err)
	}
	return v
}

func victimUntouched(t *testing.T, v string) {
	t.Helper()
	info, err := os.Lstat(v)
	if err != nil {
		t.Fatalf("the file the link leads to is gone: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("the file the link leads to is now %v", info.Mode())
	}
	if b, _ := os.ReadFile(v); string(b) != "root's\n" {
		t.Errorf("the file the link leads to now holds %q", b)
	}
	if info.ModTime().UTC().Year() != 2001 {
		t.Errorf("the file the link leads to had its times set: %v", info.ModTime())
	}
	if entries, _ := os.ReadDir(filepath.Dir(v)); len(entries) != 1 {
		t.Errorf("something was added where the link leads: %v", entries)
	}
}

// changesShow reports whether a result's changes, as JSON, hold s.
func changesShow(m *value.Map, s string) bool {
	if m == nil {
		return false
	}
	b, err := m.MarshalJSON()
	return err == nil && strings.Contains(string(b), strings.TrimSpace(s))
}

func TestFileStatesDoNotActThroughALinkPlantedAboveTheirPath(t *testing.T) {
	for _, how := range plantedWriteCases {
		for _, c := range []struct {
			name  string
			state string
			args  func(home, own string) *value.Map
			// leak is text that must not reach the result, because it is
			// the content of the file the link leads to.
			leak string
		}{
			{"absent", "file.absent", func(home, _ string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin", "conf"))
			}, ""},
			// A whole tree, as finding 34 of the 2026-12-10 audit put it:
			// ~/app a link to /usr, and root removing bin under it.
			{"absent a tree", "file.absent", func(home, _ string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin"))
			}, ""},
			{"symlink force", "file.symlink", func(home, _ string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin", "conf"), "target", "/nowhere", "force", true)
			}, ""},
			{"symlink new", "file.symlink", func(home, _ string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin", "link"), "target", "/nowhere")
			}, ""},
			{"symlink makedirs", "file.symlink", func(home, _ string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin", "sub", "link"), "target", "/nowhere", "makedirs", true)
			}, ""},
			{"touch", "file.touch", func(home, _ string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin", "conf"))
			}, ""},
			{"touch exec", "exec:file.touch", func(home, _ string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin", "conf"))
			}, ""},
			{"copy from", "file.copy", func(home, own string) *value.Map {
				return value.MapOf("name", filepath.Join(own, "out"), "source", filepath.Join(home, "app", "bin", "conf"))
			}, "root's"},
			{"copy from a final link", "file.copy", func(home, own string) *value.Map {
				// The link is the source's own name, in the account's
				// home, leading to root's file by its real path.
				notes := filepath.Join(home, "notes")
				if err := os.Symlink(filepath.Join(home, "app", "bin", "conf"), notes); err != nil {
					panic(err)
				}
				real, err := filepath.EvalSymlinks(notes)
				if err != nil {
					panic(err)
				}
				if err := os.Remove(notes); err != nil {
					panic(err)
				}
				if err := os.Symlink(real, notes); err != nil {
					panic(err)
				}
				return value.MapOf("name", filepath.Join(own, "out"), "source", notes)
			}, "root's"},
			{"copy to", "file.copy", func(home, own string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin", "conf"), "source", filepath.Join(own, "src"))
			}, "root's"},
			{"rename from", "file.rename", func(home, own string) *value.Map {
				return value.MapOf("name", filepath.Join(own, "moved"), "source", filepath.Join(home, "app", "bin", "conf"))
			}, ""},
			{"rename to", "file.rename", func(home, own string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin", "conf"), "source", filepath.Join(own, "src"), "force", true)
			}, ""},
			{"rename makedirs", "file.rename", func(home, own string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin", "sub", "moved"), "source", filepath.Join(own, "src"), "makedirs", true)
			}, ""},
			{"managed makedirs", "file.managed", func(home, _ string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin", "sub", "f"), "contents", "x\n", "makedirs", true)
			}, ""},
		} {
			t.Run(how.name+"/"+c.name, func(t *testing.T) {
				home, usrBin := plantedDirLink(t, how.homeMode)
				v := plantedVictim(t, usrBin)
				own := t.TempDir()
				if err := os.WriteFile(filepath.Join(own, "src"), []byte("the tree's\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				if how.distrust {
					distrust(t, home)
				}
				// The execution function is called directly: it returns
				// a result of the same shape, and that is what is held.
				call := New().States.Call
				if c.state == "exec:file.touch" {
					call = func(ctx *exec.Context, _ string, a *value.Map) (states.Result, error) {
						return fileTouchExec(ctx, a)
					}
				}
				res, err := call(newCtx(false), c.state, c.args(home, own))
				if err != nil {
					t.Fatal(err)
				}
				if res.Succeeded() {
					t.Errorf("%s through a planted link succeeded: %q", c.state, res.Comment)
				} else if !strings.Contains(res.Comment, "not followed") {
					t.Errorf("the refusal does not say why: %q", res.Comment)
				}
				if c.leak != "" && (strings.Contains(res.Comment, c.leak) || changesShow(res.Changes, c.leak)) {
					t.Errorf("the result shows what the link leads to: %q %v", res.Comment, res.Changes)
				}
				victimUntouched(t, v)
				for _, p := range []string{"out", "moved"} {
					if _, err := os.Lstat(filepath.Join(own, p)); err == nil {
						t.Errorf("%s was made from what the link leads to", p)
					}
				}
			})
		}
	}
}

// What must keep working, in a directory with no link and in one an
// account owns: each state does what it did, including a rename across
// directories and one within a directory, and file.copy and file.touch.
func TestFileStatesStillWorkWhereNoLinkWasPlanted(t *testing.T) {
	own := filepath.Join(t.TempDir(), "home-deploy")
	if err := os.Mkdir(own, 0o755); err != nil {
		t.Fatal(err)
	}
	distrust(t, own)
	other := t.TempDir()
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(own, "a"), "a\n")
	write(filepath.Join(other, "b"), "b\n")
	call := func(state string, args *value.Map) {
		t.Helper()
		res, err := New().States.Call(newCtx(false), state, args)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Succeeded() {
			t.Fatalf("%s %v: %q", state, args, res.Comment)
		}
	}
	call("file.copy", value.MapOf("name", filepath.Join(own, "a2"), "source", filepath.Join(own, "a")))
	call("file.rename", value.MapOf("name", filepath.Join(own, "a3"), "source", filepath.Join(own, "a2")))
	call("file.rename", value.MapOf("name", filepath.Join(other, "a4"), "source", filepath.Join(own, "a3")))
	call("file.rename", value.MapOf("name", filepath.Join(own, "b"), "source", filepath.Join(other, "b")))
	call("file.symlink", value.MapOf("name", filepath.Join(own, "l"), "target", "a"))
	call("file.symlink", value.MapOf("name", filepath.Join(own, "l"), "target", "b"))
	call("file.symlink", value.MapOf("name", filepath.Join(own, "d", "l"), "target", "a", "makedirs", true))
	call("file.touch", value.MapOf("name", filepath.Join(own, "a")))
	call("file.absent", value.MapOf("name", filepath.Join(own, "d")))

	if b, _ := os.ReadFile(filepath.Join(other, "a4")); string(b) != "a\n" {
		t.Errorf("a4 holds %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(own, "b")); string(b) != "b\n" {
		t.Errorf("b holds %q", b)
	}
	if to, _ := os.Readlink(filepath.Join(own, "l")); to != "b" {
		t.Errorf("the link points at %q, want b", to)
	}
	if _, err := os.Lstat(filepath.Join(own, "d")); err == nil {
		t.Error("file.absent left d")
	}
	for _, gone := range []string{filepath.Join(own, "a2"), filepath.Join(own, "a3"), filepath.Join(other, "b")} {
		if _, err := os.Lstat(gone); err == nil {
			t.Errorf("%s is still there after the move", gone)
		}
	}
}

// copyTreeIn is file.rename's fallback across filesystems, which a test
// on one filesystem does not reach through the state; it is held here
// directly. A link in the tree is recreated, not followed.
func TestCopyTreeInCopiesATreeAndRecreatesLinks(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "t", "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "t", "sub", "f"), []byte("f\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "t", "l")); err != nil {
		t.Fatal(err)
	}
	sr, err := os.OpenRoot(src)
	if err != nil {
		t.Fatal(err)
	}
	defer sr.Close()
	dr, err := os.OpenRoot(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer dr.Close()
	if err := copyTreeIn(sr, "t", dr, "u"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "u", "sub", "f")); string(b) != "f\n" {
		t.Errorf("u/sub/f holds %q", b)
	}
	if fi, _ := os.Stat(filepath.Join(dst, "u", "sub", "f")); fi == nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("u/sub/f mode: %v", fi)
	}
	if to, err := os.Readlink(filepath.Join(dst, "u", "l")); err != nil || to != "/etc/passwd" {
		t.Errorf("u/l: %q, %v", to, err)
	}
}
