//go:build unix

package builtin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/value"
)

// plantedDirLink is the shape of audit finding 5: home-deploy, an
// account's directory, holds app, a link to usr, a root directory with a
// bin under it. A root state names home-deploy/app/bin and never names a
// link: the link is a directory above the name. DIVERGENCE 5.854.
func plantedDirLink(t *testing.T, homeMode os.FileMode) (home, bin string) {
	t.Helper()
	dir := t.TempDir()
	usrBin := filepath.Join(dir, "usr", "bin")
	if err := os.MkdirAll(usrBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(usrBin, 0o755); err != nil {
		t.Fatal(err)
	}
	home = filepath.Join(dir, "home-deploy")
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, homeMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "usr"), filepath.Join(home, "app")); err != nil {
		t.Fatal(err)
	}
	return home, usrBin
}

func usrBinUntouched(t *testing.T, usrBin string) {
	t.Helper()
	fi, err := os.Stat(usrBin)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Errorf("the directory the planted link leads to was made %o", fi.Mode().Perm())
	}
	if entries, _ := os.ReadDir(usrBin); len(entries) != 0 {
		t.Errorf("something was made in the directory the planted link leads to: %v", entries)
	}
}

// **file.directory does not change a directory through a link planted
// above its name.** Before, it saw usr/bin as the directory it was asked
// about, opened usr as the one holding it, found it trusted, and set the
// state's mode on it -- and, as root, gave it to the state's user.
func TestFileDirectoryDoesNotFollowALinkPlantedAboveIt(t *testing.T) {
	for _, how := range []struct {
		name     string
		homeMode os.FileMode
		distrust bool
		why      string
	}{
		{"in a directory anyone can write", 0o777, false, "which accounts other than its owner can write"},
		{"in a directory the account owns", 0o755, true, "a directory on the way to it, belongs to uid"},
	} {
		for _, args := range []struct {
			name string
			args func(home string) *value.Map
		}{
			{"mode", func(home string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin"), "mode", "0777")
			}},
			{"makedirs", func(home string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin", "new", "leaf"), "makedirs", true, "dir_mode", "0755")
			}},
			{"recurse", func(home string) *value.Map {
				return value.MapOf("name", filepath.Join(home, "app", "bin"), "mode", "0777",
					"file_mode", "0666", "recurse", []any{"mode"})
			}},
		} {
			t.Run(how.name+"/"+args.name, func(t *testing.T) {
				home, usrBin := plantedDirLink(t, how.homeMode)
				if how.distrust {
					distrust(t, home)
				}
				res, err := New().States.Call(newCtx(false), "file.directory", args.args(home))
				if err != nil {
					t.Fatal(err)
				}
				if res.Result == nil || *res.Result {
					t.Errorf("file.directory through a planted link: result %v, %q", res.Result, res.Comment)
				} else if !strings.Contains(res.Comment, "not followed") || !strings.Contains(res.Comment, how.why) {
					t.Errorf("the refusal does not say why: %q", res.Comment)
				}
				usrBinUntouched(t, usrBin)
			})
		}
	}
}

// changeEntryPath is the one every chmod and chown of a file state comes
// through, so file.managed's `mode`, file.recurse's and the rest are held
// by the same rule whatever their own checks miss (findings 6 and 14).
func TestAChangeDoesNotFollowALinkPlantedAboveIt(t *testing.T) {
	home, usrBin := plantedDirLink(t, 0o755)
	distrust(t, home)
	err := applyMode(filepath.Join(home, "app", "bin"), 0o777)
	if err == nil || !strings.Contains(err.Error(), "not followed") {
		t.Errorf("applyMode through a planted link: %v", err)
	}
	usrBinUntouched(t, usrBin)
}

// What must keep working: a link the account could not have made, above
// a directory in a directory the account owns, and a directory the
// account owns with no link at all.
func TestALinkOnlyRootCouldMakeIsStillFollowedAboveAPath(t *testing.T) {
	home, usrBin := plantedDirLink(t, 0o755) // the test's own, so trusted
	res, err := New().States.Call(newCtx(false), "file.directory",
		value.MapOf("name", filepath.Join(home, "app", "bin"), "mode", "0750"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Result == nil || !*res.Result {
		t.Fatalf("a trusted link above the path was refused: %q", res.Comment)
	}
	if fi, _ := os.Stat(usrBin); fi.Mode().Perm() != 0o750 {
		t.Errorf("the mode was not set through a trusted link: %o", fi.Mode().Perm())
	}

	own := filepath.Join(t.TempDir(), "home-deploy")
	if err := os.Mkdir(own, 0o755); err != nil {
		t.Fatal(err)
	}
	distrust(t, own)
	res, err = New().States.Call(newCtx(false), "file.directory",
		value.MapOf("name", filepath.Join(own, "app"), "mode", "0700"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Result == nil || !*res.Result {
		t.Errorf("a directory in an account's own directory, with no link, was refused: %q", res.Comment)
	}
}
