//go:build unix

package builtin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/value"
)

// The file execution functions, held to the rule 5.861 applied to the file
// states: nothing they remove, make, link, move, truncate, write or read is
// reached through a link another account planted above the path. The shape
// is plantedDirLink's: home-deploy, the account's, holds app, a link to usr,
// root's, with bin under it and root's conf in bin. DIVERGENCE 5.861.1.
func TestFileExecFunctionsDoNotActThroughALinkPlantedAboveTheirPath(t *testing.T) {
	for _, how := range plantedWriteCases {
		for _, c := range []struct {
			name string
			fn   string
			args func(home, own string) *value.Map
		}{
			{"remove", "file.remove", func(home, _ string) *value.Map {
				return value.MapOf("path", filepath.Join(home, "app", "bin", "conf"))
			}},
			{"remove a tree", "file.remove", func(home, _ string) *value.Map {
				return value.MapOf("path", filepath.Join(home, "app", "bin"))
			}},
			{"rmdir", "file.rmdir", func(home, _ string) *value.Map {
				return value.MapOf("path", filepath.Join(home, "app", "empty"))
			}},
			{"mkdir", "file.mkdir", func(home, _ string) *value.Map {
				return value.MapOf("path", filepath.Join(home, "app", "bin", "sub"))
			}},
			{"mkdir deeper", "file.mkdir", func(home, _ string) *value.Map {
				return value.MapOf("path", filepath.Join(home, "app", "bin", "sub", "deeper"))
			}},
			{"makedirs", "file.makedirs", func(home, _ string) *value.Map {
				return value.MapOf("path", filepath.Join(home, "app", "bin", "sub", "f"))
			}},
			{"move from", "file.move", func(home, own string) *value.Map {
				return value.MapOf("src", filepath.Join(home, "app", "bin", "conf"), "dst", filepath.Join(own, "moved"))
			}},
			{"move to", "file.move", func(home, own string) *value.Map {
				return value.MapOf("src", filepath.Join(own, "src"), "dst", filepath.Join(home, "app", "bin", "conf"))
			}},
			{"hardlink from", "file.hardlink", func(home, own string) *value.Map {
				return value.MapOf("src", filepath.Join(home, "app", "bin", "conf"), "path", filepath.Join(own, "out"))
			}},
			{"hardlink from a final link", "file.hardlink", func(home, own string) *value.Map {
				return value.MapOf("src", finalLinkToVictim(home), "path", filepath.Join(own, "out"))
			}},
			{"hardlink to", "file.hardlink", func(home, own string) *value.Map {
				return value.MapOf("src", filepath.Join(own, "src"), "path", filepath.Join(home, "app", "bin", "link"))
			}},
			{"truncate", "file.truncate", func(home, _ string) *value.Map {
				return value.MapOf("path", filepath.Join(home, "app", "bin", "conf"))
			}},
			{"seek_write", "file.seek_write", func(home, _ string) *value.Map {
				return value.MapOf("path", filepath.Join(home, "app", "bin", "conf"), "data", "planted", "offset", int64(0))
			}},
			{"copy from", "file.copy", func(home, own string) *value.Map {
				return value.MapOf("src", filepath.Join(home, "app", "bin", "conf"), "dst", filepath.Join(own, "out"))
			}},
			{"copy from a final link", "file.copy", func(home, own string) *value.Map {
				return value.MapOf("src", finalLinkToVictim(home), "dst", filepath.Join(own, "out"))
			}},
			{"copy to", "file.copy", func(home, own string) *value.Map {
				return value.MapOf("src", filepath.Join(own, "src"), "dst", filepath.Join(home, "app", "bin", "conf"))
			}},
		} {
			t.Run(how.name+"/"+c.name, func(t *testing.T) {
				home, usrBin := plantedDirLink(t, how.homeMode)
				v := plantedVictim(t, usrBin)
				// An empty directory of root's, beside bin, for rmdir.
				empty := filepath.Join(filepath.Dir(usrBin), "empty")
				if err := os.Mkdir(empty, 0o755); err != nil {
					t.Fatal(err)
				}
				own := t.TempDir()
				if err := os.WriteFile(filepath.Join(own, "src"), []byte("the tree's\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				if how.distrust {
					distrust(t, home)
				}
				got, err := New().Exec.Call(newCtx(false), c.fn, c.args(home, own))
				if err == nil {
					t.Errorf("%s through a planted link succeeded: %v", c.fn, got)
				} else if !strings.Contains(err.Error(), "not followed") {
					t.Errorf("the refusal does not say why: %v", err)
				}
				victimUntouched(t, v)
				if _, err := os.Lstat(empty); err != nil {
					t.Errorf("root's empty directory is gone: %v", err)
				}
				for _, p := range []string{"out", "moved"} {
					if _, err := os.Lstat(filepath.Join(own, p)); err == nil {
						t.Errorf("%s was made from what the link leads to", p)
					}
				}
				if b, _ := os.ReadFile(filepath.Join(own, "src")); string(b) != "the tree's\n" {
					t.Errorf("the source in the tree's own directory now holds %q", b)
				}
			})
		}
	}
}

// finalLinkToVictim makes notes, in the account's home, a link to root's
// file by its real path, so the link is at the source's own name and no
// directory above it is one.
func finalLinkToVictim(home string) string {
	real, err := filepath.EvalSymlinks(filepath.Join(home, "app", "bin", "conf"))
	if err != nil {
		panic(err)
	}
	notes := filepath.Join(home, "notes")
	if err := os.Symlink(real, notes); err != nil {
		panic(err)
	}
	return notes
}

// What must keep working, where no link was planted: in a directory an
// account owns, and across two directories.
func TestFileExecFunctionsStillWorkWhereNoLinkWasPlanted(t *testing.T) {
	own := filepath.Join(t.TempDir(), "home-deploy")
	if err := os.Mkdir(own, 0o755); err != nil {
		t.Fatal(err)
	}
	distrust(t, own)
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(own, "a"), []byte("hello\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	call := func(fn string, args *value.Map) {
		t.Helper()
		if _, err := New().Exec.Call(newCtx(false), fn, args); err != nil {
			t.Fatalf("%s %v: %v", fn, args, err)
		}
	}
	call("file.copy", value.MapOf("src", filepath.Join(own, "a"), "dst", filepath.Join(other, "b")))
	call("file.seek_write", value.MapOf("path", filepath.Join(other, "b"), "data", "J", "offset", int64(0)))
	call("file.truncate", value.MapOf("path", filepath.Join(other, "b"), "length", int64(4)))
	call("file.hardlink", value.MapOf("src", filepath.Join(other, "b"), "path", filepath.Join(other, "c")))
	call("file.hardlink", value.MapOf("src", filepath.Join(own, "a"), "path", filepath.Join(own, "a-link")))
	// A link at src that the account running this made, in a directory
	// only it can write, is followed: the file it leads to is linked.
	if err := os.Symlink(filepath.Join(own, "a"), filepath.Join(other, "to-a")); err != nil {
		t.Fatal(err)
	}
	call("file.hardlink", value.MapOf("src", filepath.Join(other, "to-a"), "path", filepath.Join(other, "a-via-link")))
	call("file.move", value.MapOf("src", filepath.Join(other, "c"), "dst", filepath.Join(own, "c")))
	call("file.move", value.MapOf("src", filepath.Join(own, "c"), "dst", filepath.Join(own, "d")))
	call("file.mkdir", value.MapOf("path", filepath.Join(own, "x", "y"), "mode", "0750"))
	call("file.makedirs", value.MapOf("path", filepath.Join(own, "p", "q", "f")))
	call("file.rmdir", value.MapOf("path", filepath.Join(own, "x", "y")))
	call("file.remove", value.MapOf("path", filepath.Join(own, "p")))
	call("file.remove", value.MapOf("path", filepath.Join(own, "never-was")))

	if b, _ := os.ReadFile(filepath.Join(own, "d")); string(b) != "Jell" {
		t.Errorf("d holds %q", b)
	}
	if fi, err := os.Stat(filepath.Join(other, "b")); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("the copy's mode is not the source's: %v %v", fi, err)
	}
	a, _ := os.Stat(filepath.Join(own, "a"))
	al, _ := os.Stat(filepath.Join(own, "a-link"))
	if a == nil || al == nil || !os.SameFile(a, al) {
		t.Error("a-link is not a hard link to a")
	}
	if fi, err := os.Lstat(filepath.Join(other, "a-via-link")); err != nil || !fi.Mode().IsRegular() || !os.SameFile(a, fi) {
		t.Errorf("a-via-link is not a hard link to the file the link led to: %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Join(own, "x")); err != nil || !fi.IsDir() {
		t.Errorf("x: %v %v", fi, err)
	}
	for _, gone := range []string{filepath.Join(own, "x", "y"), filepath.Join(own, "p"), filepath.Join(other, "c"), filepath.Join(own, "c")} {
		if _, err := os.Lstat(gone); err == nil {
			t.Errorf("%s is still there", gone)
		}
	}
}

// file.move replaces what is at dst, as rename(2) does, and that includes
// a link moved over a file, within one directory and across two. It does
// not merge a directory into one that is not empty: the rename refuses,
// and the source is left where it was.
func TestFileMoveReplacesAsRenameDoes(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	move := func(src, dst string) error {
		_, err := New().Exec.Call(newCtx(false), "file.move", value.MapOf("src", src, "dst", dst))
		return err
	}
	for _, dst := range []string{filepath.Join(a, "taken"), filepath.Join(b, "taken")} {
		write(dst, "old\n")
		if err := os.Symlink("/nowhere", filepath.Join(a, "l")); err != nil {
			t.Fatal(err)
		}
		if err := move(filepath.Join(a, "l"), dst); err != nil {
			t.Fatalf("a link moved over %s: %v", dst, err)
		}
		if to, err := os.Readlink(dst); err != nil || to != "/nowhere" {
			t.Errorf("%s: %q, %v", dst, to, err)
		}
	}
	for _, d := range []string{filepath.Join(a, "d"), filepath.Join(b, "full")} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(a, "d", "mine"), "mine\n")
	write(filepath.Join(b, "full", "theirs"), "theirs\n")
	if err := move(filepath.Join(a, "d"), filepath.Join(b, "full")); err == nil {
		t.Error("a directory was moved over one that is not empty")
	}
	if _, err := os.Lstat(filepath.Join(a, "d", "mine")); err != nil {
		t.Errorf("the source was removed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(b, "full", "mine")); err == nil {
		t.Error("the source was merged into the directory at dst")
	}
}
