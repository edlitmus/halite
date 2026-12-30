//go:build unix

package builtin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/value"
)

// The write half of audit findings 6 and 14, which 5.854 left open: a
// link planted above the path a file state writes. 5.854 refused the
// chmod and chown that would hand the written file over, but the write
// itself still went through the link, so root put the tree's file in the
// directory the link led to. DIVERGENCE 5.857.

// plantedWriteCases are the two ways these tests stand another account
// in, as file_planted_dir_unix_test.go does: a directory anyone can
// write, and one linkTrusted is told belongs to someone else.
var plantedWriteCases = []struct {
	name     string
	homeMode os.FileMode
	distrust bool
}{
	{"in a directory anyone can write", 0o777, false},
	{"in a directory the account owns", 0o755, true},
}

// **file.managed does not write through a link planted above its name.**
// `name=home-deploy/app/bin/tool` with app a link to usr wrote usr/bin/tool,
// as root; with the file already there, it replaced it.
func TestFileManagedDoesNotWriteThroughALinkPlantedAboveIt(t *testing.T) {
	for _, how := range plantedWriteCases {
		for _, existing := range []bool{false, true} {
			name := how.name + "/new file"
			if existing {
				name = how.name + "/existing file"
			}
			t.Run(name, func(t *testing.T) {
				home, usrBin := plantedDirLink(t, how.homeMode)
				victim := filepath.Join(usrBin, "tool")
				if existing {
					if err := os.WriteFile(victim, []byte("root's\n"), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				if how.distrust {
					distrust(t, home)
				}
				res, err := New().States.Call(newCtx(false), "file.managed", value.MapOf(
					"name", filepath.Join(home, "app", "bin", "tool"), "contents", "the tree's\n"))
				if err != nil {
					t.Fatal(err)
				}
				if res.Succeeded() {
					t.Errorf("file.managed through a planted link succeeded: %q", res.Comment)
				} else if !strings.Contains(res.Comment, "not followed") {
					t.Errorf("the refusal does not say why: %q", res.Comment)
				}
				got, err := os.ReadFile(victim)
				switch {
				case existing && string(got) != "root's\n":
					t.Errorf("the file the link leads to was rewritten: %q, %v", got, err)
				case !existing && err == nil:
					t.Errorf("a file was written where the link leads: %q", got)
				}
				if entries, _ := os.ReadDir(usrBin); len(entries) > map[bool]int{false: 0, true: 1}[existing] {
					t.Errorf("something was left where the link leads: %v", entries)
				}
			})
		}
	}
}

// **file.recurse does not write through a link planted under its
// destination** (finding 14). The account owns dest and makes dest/bin a
// link to usr/bin; the tree has bin/tool and bin/sub/tool. MkdirAll, the
// write and the chown all went through the link.
func TestFileRecurseDoesNotWriteThroughALinkPlantedUnderIt(t *testing.T) {
	source := t.TempDir()
	// bin/sub/tool as well, so that a directory would be made through the
	// link before any write: MkdirAll by path made it as root.
	if err := os.MkdirAll(filepath.Join(source, "bin", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"tool", "sub/tool"} {
		if err := os.WriteFile(filepath.Join(source, "bin", rel), []byte("the tree's\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, how := range plantedWriteCases {
		t.Run(how.name, func(t *testing.T) {
			dir := t.TempDir()
			usrBin := filepath.Join(dir, "usr", "bin")
			if err := os.MkdirAll(usrBin, 0o755); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(dir, "home-deploy")
			if err := os.Mkdir(dest, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dest, how.homeMode); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(usrBin, filepath.Join(dest, "bin")); err != nil {
				t.Fatal(err)
			}
			if how.distrust {
				distrust(t, dest)
			}
			c := newRunningCtx()
			c.Files = staticFileServer{root: source}
			// makedirs off: on, it narrows a destination others can write
			// to dir_mode before anything else, which would make the
			// stand-in trusted and the case test nothing.
			res, err := New().States.Call(c, "file.recurse", value.MapOf("name", dest, "source", "salt://", "makedirs", false))
			if err != nil {
				t.Fatal(err)
			}
			if res.Succeeded() {
				t.Errorf("file.recurse through a planted link succeeded: %q", res.Comment)
			}
			if entries, _ := os.ReadDir(usrBin); len(entries) != 0 {
				t.Errorf("file.recurse wrote where the planted link leads: %v", entries)
			}
		})
	}
}

// What must keep working: a write through a link only root could have
// made (the test's own), and a write into the account's own directory with
// no link on the way, for both states.
func TestAWriteThroughATrustedLinkOrNoLinkStillWorks(t *testing.T) {
	home, usrBin := plantedDirLink(t, 0o755) // the test's own, so trusted
	res, err := New().States.Call(newCtx(false), "file.managed", value.MapOf(
		"name", filepath.Join(home, "app", "bin", "tool"), "contents", "x\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Succeeded() {
		t.Fatalf("a write through a trusted link was refused: %q", res.Comment)
	}
	if got, _ := os.ReadFile(filepath.Join(usrBin, "tool")); string(got) != "x\n" {
		t.Errorf("the file through the trusted link holds %q", got)
	}

	own := filepath.Join(t.TempDir(), "home-deploy")
	if err := os.Mkdir(own, 0o755); err != nil {
		t.Fatal(err)
	}
	distrust(t, own)
	res, err = New().States.Call(newCtx(false), "file.managed", value.MapOf(
		"name", filepath.Join(own, "f"), "contents", "y\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(own, "f")); !res.Succeeded() || string(got) != "y\n" {
		t.Errorf("a write in the account's own directory, no link: %q, %q", res.Comment, got)
	}

	source := t.TempDir()
	if err := os.MkdirAll(filepath.Join(source, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "sub", "f"), []byte("z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := newRunningCtx()
	c.Files = staticFileServer{root: source}
	res, err = New().States.Call(c, "file.recurse", value.MapOf("name", filepath.Join(own, "tree"), "source", "salt://"))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(own, "tree", "sub", "f")); !res.Succeeded() || string(got) != "z\n" {
		t.Errorf("file.recurse in the account's own directory, no link: %q, %q", res.Comment, got)
	}
}
