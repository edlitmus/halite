//go:build unix

package builtin

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// The planted-link rule of DIVERGENCE 5.558, as root, with a real second
// account. file_symlink_planted_unix_test.go runs everywhere but cannot
// make another account's file, so it stands one in (a directory anyone
// can write, or linkTrusted told a path is someone else's). Here nothing
// is stood in: the directory and the link belong to `nobody`, and the
// writer is root, which is how a node runs. It is also the only test of
// the group-0 allowance, because only root can make a directory whose
// group is 0.

type liveLinkWorld struct {
	base           string
	otherUID       int
	otherGID       int
	victim         string
	victimContents string
}

func liveLinkGate(t *testing.T) *liveLinkWorld {
	t.Helper()
	if os.Getenv("HALOSTAT_SYSTEM_LIVE") != "1" {
		t.Skip("set HALOSTAT_SYSTEM_LIVE=1 to give files to another account as root")
	}
	if os.Geteuid() != 0 {
		t.Skip("only root can give a directory and a link to another account")
	}
	w := &liveLinkWorld{otherUID: 65534, otherGID: 65534, victimContents: "root:secret\n"}
	if u, err := user.Lookup("nobody"); err == nil {
		w.otherUID, _ = strconv.Atoi(u.Uid)
		w.otherGID, _ = strconv.Atoi(u.Gid)
	}
	if w.otherUID == 0 || w.otherGID == 0 {
		t.Skipf("`nobody` is uid %d gid %d here, which is root's", w.otherUID, w.otherGID)
	}
	// Not t.TempDir: TMPDIR under sudo can be the invoking user's own
	// directory, and then every case is refused at it, for a reason none
	// of them is about. /var/tmp is root's and sticky on every platform
	// this runs on.
	base, err := os.MkdirTemp("/var/tmp", "halostat-planted-link-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if base, err = filepath.EvalSymlinks(base); err != nil {
		t.Fatal(err)
	}
	w.base = base
	w.victim = filepath.Join(base, "etc-shadow")
	if err := os.WriteFile(w.victim, []byte(w.victimContents), 0o600); err != nil {
		t.Fatal(err)
	}
	return w
}

// dir makes base/name with the mode, owner and group given. os.Chmod
// after Mkdir, because the umask applies to Mkdir and not to Chmod.
func (w *liveLinkWorld) dir(t *testing.T, name string, mode os.FileMode, uid, gid int) string {
	t.Helper()
	d := filepath.Join(w.base, name)
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(d, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, mode); err != nil {
		t.Fatal(err)
	}
	return d
}

// link makes a link at path to target, owned by uid.
func (w *liveLinkWorld) link(t *testing.T, target, path string, uid int) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := os.Lchown(path, uid, -1); err != nil {
		t.Fatal(err)
	}
}

func (w *liveLinkWorld) untouched(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile(w.victim)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(w.victim)
	if string(b) != w.victimContents || fi.Mode().Perm() != 0o600 {
		t.Errorf("the victim was changed: %q, %o", b, fi.Mode().Perm())
	}
}

func liveManaged(t *testing.T, path, contents string) (ok bool, comment string) {
	t.Helper()
	res, err := New().States.Call(newCtx(false), "file.managed", value.MapOf("name", path, "contents", contents, "mode", "0644"))
	if err != nil {
		t.Fatal(err)
	}
	return res.Result != nil && *res.Result, res.Comment
}

// The finding's own shape: an account's home, an account's link, and a
// root state with a mode. Every writer that comes through followLink.
func TestLivePlantedLinkIsNotFollowedAsRoot(t *testing.T) {
	w := liveLinkGate(t)
	home := w.dir(t, "home-deploy", 0o755, w.otherUID, w.otherGID)
	link := filepath.Join(home, ".profile")
	w.link(t, w.victim, link, w.otherUID)
	why := "belongs to uid " + strconv.Itoa(w.otherUID)

	r := New()
	for _, tc := range plantedCases {
		if tc.state {
			res, err := r.States.Call(newCtx(false), tc.fn, tc.args(link))
			if err != nil {
				t.Fatal(err)
			}
			if res.Result == nil || *res.Result || !strings.Contains(res.Comment, why) {
				t.Errorf("%s: result %v, %q", tc.fn, res.Result, res.Comment)
			}
		} else if _, err := r.Exec.Call(newCtx(false), tc.fn, tc.args(link)); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", tc.fn, err)
		}
		w.untouched(t)
	}
	if err := writeConfigFile(link, []byte("x\n"), 0o644); err == nil || !strings.Contains(err.Error(), why) {
		t.Errorf("writeConfigFile: %v", err)
	}
	w.untouched(t)
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the planted link was replaced: %v", err)
	}
}

// A root link into an account's directory, where the account's own link
// leads on to the victim.
func TestLivePlantedLinkChainIsNotFollowedAsRoot(t *testing.T) {
	w := liveLinkGate(t)
	app := w.dir(t, "srv-app", 0o755, w.otherUID, w.otherGID)
	etc := w.dir(t, "etc", 0o755, 0, 0)
	w.link(t, w.victim, filepath.Join(app, "app.conf"), w.otherUID)
	w.link(t, filepath.Join(app, "app.conf"), filepath.Join(etc, "app.conf"), 0)
	ok, comment := liveManaged(t, filepath.Join(etc, "app.conf"), "x\n")
	if ok || !strings.Contains(comment, "leads through "+filepath.Join(app, "app.conf")) {
		t.Errorf("a chain through an account's directory: %v, %q", ok, comment)
	}
	w.untouched(t)
}

// What must keep working, as root: an operator's link, in a root
// directory, in a sticky one, and in one whose group is 0; and a link in
// a sticky directory that an account made, which must not.
func TestLiveOperatorLinksAreStillFollowedAsRoot(t *testing.T) {
	w := liveLinkGate(t)
	available := w.dir(t, "sites-available", 0o755, 0, 0)
	target := filepath.Join(available, "app.conf")
	for _, tc := range []struct {
		name      string
		mode      os.FileMode
		gid       int
		linkOwner func() int
		followed  bool
	}{
		{"sites-enabled", 0o755, 0, func() int { return 0 }, true},
		{"sticky-root-link", 0o777 | os.ModeSticky, 0, func() int { return 0 }, true},
		{"group-0-writable", 0o775, 0, func() int { return 0 }, true},
		{"sticky-account-link", 0o777 | os.ModeSticky, 0, func() int { return w.otherUID }, false},
		{"group-writable-other-group", 0o775, w.otherGID, func() int { return 0 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(target, []byte("old\n"), 0o640); err != nil {
				t.Fatal(err)
			}
			d := w.dir(t, tc.name, tc.mode, 0, tc.gid)
			if fi, _ := os.Stat(d); fi.Mode()&(os.ModePerm|os.ModeSticky) != tc.mode {
				t.Fatalf("%s was made %v, not %v", d, fi.Mode(), tc.mode)
			}
			link := filepath.Join(d, "app.conf")
			w.link(t, "../sites-available/app.conf", link, tc.linkOwner())
			ok, comment := liveManaged(t, link, "new\n")
			b, _ := os.ReadFile(target)
			if tc.followed {
				if !ok || string(b) != "new\n" {
					t.Errorf("an operator's link was not followed: %v, %q, target %q", ok, comment, b)
				}
			} else if ok || string(b) != "old\n" || !strings.Contains(comment, "not followed") {
				t.Errorf("a link another account could change was followed: %v, %q, target %q", ok, comment, b)
			}
			if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
				t.Errorf("the link was replaced: %v", err)
			}
		})
	}
}

// Audit finding 5, as root: `nobody` owns home-deploy and makes app in it
// a link to a root directory, usr. A root `file.directory` for
// home-deploy/app/bin with `user: nobody` and a mode gave usr/bin to
// nobody and set its mode, because the link was above the name and not
// at it. DIVERGENCE 5.854.
func TestLivePlantedLinkAboveADirectoryIsNotFollowedAsRoot(t *testing.T) {
	w := liveLinkGate(t)
	usr := w.dir(t, "usr", 0o755, 0, 0)
	bin := filepath.Join(usr, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	home := w.dir(t, "home-deploy", 0o755, w.otherUID, w.otherGID)
	w.link(t, usr, filepath.Join(home, "app"), w.otherUID)
	why := "belongs to uid " + strconv.Itoa(w.otherUID)

	for _, args := range []*value.Map{
		value.MapOf("name", filepath.Join(home, "app", "bin"), "user", "nobody", "mode", "0777"),
		value.MapOf("name", filepath.Join(home, "app", "bin", "x"), "user", "nobody", "makedirs", true, "dir_mode", "0755"),
	} {
		res, err := New().States.Call(newCtx(false), "file.directory", args)
		if err != nil {
			t.Fatal(err)
		}
		if res.Result == nil || *res.Result || !strings.Contains(res.Comment, why) {
			t.Errorf("file.directory %v: result %v, %q", args, res.Result, res.Comment)
		}
	}
	if err := applyOwnership(filepath.Join(home, "app", "bin"), "nobody", ""); err == nil || !strings.Contains(err.Error(), why) {
		t.Errorf("applyOwnership through the link: %v", err)
	}
	fi, err := os.Stat(bin)
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); st.Uid != 0 || fi.Mode().Perm() != 0o755 {
		t.Errorf("the directory the link leads to is now uid %d mode %o", st.Uid, fi.Mode().Perm())
	}
	if entries, _ := os.ReadDir(bin); len(entries) != 0 {
		t.Errorf("something was made in it: %v", entries)
	}

	// The control: the same state for a directory in nobody's home, with
	// no link, still gives it to nobody.
	own := filepath.Join(home, "app2")
	res, err := New().States.Call(newCtx(false), "file.directory",
		value.MapOf("name", own, "user", "nobody", "mode", "0750"))
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(own); res.Result == nil || !*res.Result || err != nil ||
		int(fi.Sys().(*syscall.Stat_t).Uid) != w.otherUID {
		t.Errorf("a directory in the account's own home, no link: %v, %q, %v", res.Result, res.Comment, err)
	}
}

// Audit findings 6 and 14, the write half, as root. `nobody` owns
// home-deploy, with app in it a link to usr, a root directory. A root
// `file.managed` for home-deploy/app/bin/tool wrote usr/bin/tool, and a
// root `file.recurse` into home-deploy, whose bin `nobody` made a link to
// usr/bin, wrote the tree there: the link was above the file written, not
// at it, and 5.854 refused only the chown that followed. DIVERGENCE 5.857.
func TestLivePlantedLinkAboveAWriteIsNotFollowedAsRoot(t *testing.T) {
	w := liveLinkGate(t)
	usr := w.dir(t, "usr", 0o755, 0, 0)
	bin := filepath.Join(usr, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	home := w.dir(t, "home-deploy", 0o755, w.otherUID, w.otherGID)
	w.link(t, usr, filepath.Join(home, "app"), w.otherUID)
	why := "belongs to uid " + strconv.Itoa(w.otherUID)

	res, err := New().States.Call(newCtx(false), "file.managed", value.MapOf(
		"name", filepath.Join(home, "app", "bin", "tool"), "contents", "the tree's\n", "user", "nobody"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Result == nil || *res.Result || !strings.Contains(res.Comment, why) {
		t.Errorf("file.managed through the link: result %v, %q", res.Result, res.Comment)
	}

	source := t.TempDir()
	if err := os.MkdirAll(filepath.Join(source, "bin", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"tool", "sub/tool"} {
		if err := os.WriteFile(filepath.Join(source, "bin", rel), []byte("the tree's\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dest := w.dir(t, "home-other", 0o755, w.otherUID, w.otherGID)
	w.link(t, bin, filepath.Join(dest, "bin"), w.otherUID)
	c := newRunningCtx()
	c.Files = staticFileServer{root: source}
	res, err = New().States.Call(c, "file.recurse", value.MapOf("name", dest, "source", "salt://", "user", "nobody"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Result == nil || *res.Result || !strings.Contains(res.Comment, why) {
		t.Errorf("file.recurse through the link: result %v, %q", res.Result, res.Comment)
	}

	if entries, _ := os.ReadDir(bin); len(entries) != 0 {
		t.Errorf("root wrote where the planted link leads: %v", entries)
	}
	fi, err := os.Stat(bin)
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); st.Uid != 0 || fi.Mode().Perm() != 0o755 {
		t.Errorf("the directory the link leads to is now uid %d mode %o", st.Uid, fi.Mode().Perm())
	}

	// The control: the same write into nobody's home with no link on the
	// way still lands, and is nobody's.
	own := filepath.Join(home, "f")
	res, err = New().States.Call(newCtx(false), "file.managed", value.MapOf(
		"name", own, "contents", "x\n", "user", "nobody"))
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(own); res.Result == nil || !*res.Result || err != nil ||
		int(fi.Sys().(*syscall.Stat_t).Uid) != w.otherUID {
		t.Errorf("a file in the account's own home, no link: %v, %q, %v", res.Result, res.Comment, err)
	}
}

// The rest of the file states, as root (DIVERGENCE 5.861). For each,
// `nobody` owns a home with app in it a link to a root directory whose
// bin holds conf, root's file. Before, a root file.absent removed conf,
// file.symlink with force replaced it, file.touch (the execution
// function) set its times, file.copy read it out to a path root chose,
// and file.rename moved it out or a file over it -- each because the link
// was above the name and nothing looked there. The state touch answered
// "already exists" for it, which is the wrong file converged.
func TestLivePlantedLinkAboveAFileStateIsNotFollowedAsRoot(t *testing.T) {
	w := liveLinkGate(t)
	why := "belongs to uid " + strconv.Itoa(w.otherUID)
	old := time.Date(2001, 6, 1, 0, 0, 0, 0, time.UTC)
	for i, c := range []struct {
		name  string
		state string
		args  func(home, own string) *value.Map
	}{
		{"absent", "file.absent", func(home, own string) *value.Map {
			return value.MapOf("name", filepath.Join(home, "app", "bin", "conf"))
		}},
		{"symlink force", "file.symlink", func(home, own string) *value.Map {
			return value.MapOf("name", filepath.Join(home, "app", "bin", "conf"), "target", "/nowhere", "force", true)
		}},
		{"touch", "file.touch", func(home, own string) *value.Map {
			return value.MapOf("name", filepath.Join(home, "app", "bin", "conf"))
		}},
		{"touch exec", "exec:file.touch", func(home, own string) *value.Map {
			return value.MapOf("name", filepath.Join(home, "app", "bin", "conf"))
		}},
		{"copy from", "file.copy", func(home, own string) *value.Map {
			return value.MapOf("name", filepath.Join(own, "out"), "source", filepath.Join(home, "app", "bin", "conf"))
		}},
		{"rename from", "file.rename", func(home, own string) *value.Map {
			return value.MapOf("name", filepath.Join(own, "moved"), "source", filepath.Join(home, "app", "bin", "conf"))
		}},
		{"rename to", "file.rename", func(home, own string) *value.Map {
			src := filepath.Join(own, "src")
			if err := os.WriteFile(src, []byte("the tree's\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return value.MapOf("name", filepath.Join(home, "app", "bin", "conf"), "source", src, "force", true)
		}},
		{"managed makedirs", "file.managed", func(home, own string) *value.Map {
			return value.MapOf("name", filepath.Join(home, "app", "bin", "sub", "f"), "contents", "x\n", "makedirs", true)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			usr := w.dir(t, "usr-"+strconv.Itoa(i), 0o755, 0, 0)
			bin := filepath.Join(usr, "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			conf := filepath.Join(bin, "conf")
			if err := os.WriteFile(conf, []byte("root's\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(conf, old, old); err != nil {
				t.Fatal(err)
			}
			home := w.dir(t, "home-"+strconv.Itoa(i), 0o755, w.otherUID, w.otherGID)
			w.link(t, usr, filepath.Join(home, "app"), w.otherUID)
			own := t.TempDir()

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
			if res.Result == nil || *res.Result || !strings.Contains(res.Comment, why) {
				t.Errorf("%s through the link: result %v, %q", c.state, res.Result, res.Comment)
			}
			fi, err := os.Lstat(conf)
			if err != nil || !fi.Mode().IsRegular() {
				t.Fatalf("root's file is gone or replaced: %v, %v", fi, err)
			}
			if !fi.ModTime().Equal(old) {
				t.Errorf("root's file had its times set to %s", fi.ModTime())
			}
			if b, _ := os.ReadFile(conf); string(b) != "root's\n" {
				t.Errorf("root's file now holds %q", b)
			}
			if entries, _ := os.ReadDir(bin); len(entries) != 1 {
				t.Errorf("something was added where the link leads: %v", entries)
			}
			for _, p := range []string{"out", "moved"} {
				if _, err := os.Lstat(filepath.Join(own, p)); err == nil {
					t.Errorf("%s was made from root's file", p)
				}
			}
		})
	}
}

// TestLivePlantedLinkAboveAFileExecIsNotFollowedAsRoot is the last test's
// shape for the file execution functions, which did their remove, mkdir,
// rename, link, truncate, write and read by path after 5.861 fixed the
// states. As root, with another account owning home and its link app ->
// usr, nothing below usr is removed, made, linked, moved, truncated,
// written or read. DIVERGENCE 5.861.1.
func TestLivePlantedLinkAboveAFileExecIsNotFollowedAsRoot(t *testing.T) {
	w := liveLinkGate(t)
	why := "belongs to uid " + strconv.Itoa(w.otherUID)
	old := time.Date(2001, 6, 1, 0, 0, 0, 0, time.UTC)
	for i, c := range []struct {
		name string
		fn   string
		args func(home, own, conf string) *value.Map
	}{
		{"remove", "file.remove", func(home, _, _ string) *value.Map {
			return value.MapOf("path", filepath.Join(home, "app", "bin", "conf"))
		}},
		{"rmdir", "file.rmdir", func(home, _, _ string) *value.Map {
			return value.MapOf("path", filepath.Join(home, "app", "empty"))
		}},
		{"mkdir", "file.mkdir", func(home, _, _ string) *value.Map {
			return value.MapOf("path", filepath.Join(home, "app", "bin", "sub"))
		}},
		{"makedirs", "file.makedirs", func(home, _, _ string) *value.Map {
			return value.MapOf("path", filepath.Join(home, "app", "bin", "sub", "f"))
		}},
		{"move from", "file.move", func(home, own, _ string) *value.Map {
			return value.MapOf("src", filepath.Join(home, "app", "bin", "conf"), "dst", filepath.Join(own, "moved"))
		}},
		{"move to", "file.move", func(home, own, _ string) *value.Map {
			return value.MapOf("src", filepath.Join(own, "src"), "dst", filepath.Join(home, "app", "bin", "conf"))
		}},
		{"hardlink from", "file.hardlink", func(home, own, _ string) *value.Map {
			return value.MapOf("src", filepath.Join(home, "app", "bin", "conf"), "path", filepath.Join(own, "out"))
		}},
		{"hardlink from a final link", "file.hardlink", func(home, own, conf string) *value.Map {
			w.link(t, conf, filepath.Join(home, "notes"), w.otherUID)
			return value.MapOf("src", filepath.Join(home, "notes"), "path", filepath.Join(own, "out"))
		}},
		{"hardlink to", "file.hardlink", func(home, own, _ string) *value.Map {
			return value.MapOf("src", filepath.Join(own, "src"), "path", filepath.Join(home, "app", "bin", "link"))
		}},
		{"truncate", "file.truncate", func(home, _, _ string) *value.Map {
			return value.MapOf("path", filepath.Join(home, "app", "bin", "conf"))
		}},
		{"seek_write", "file.seek_write", func(home, _, _ string) *value.Map {
			return value.MapOf("path", filepath.Join(home, "app", "bin", "conf"), "data", "planted", "offset", int64(0))
		}},
		{"copy from", "file.copy", func(home, own, _ string) *value.Map {
			return value.MapOf("src", filepath.Join(home, "app", "bin", "conf"), "dst", filepath.Join(own, "out"))
		}},
		{"copy from a final link", "file.copy", func(home, own, conf string) *value.Map {
			w.link(t, conf, filepath.Join(home, "notes"), w.otherUID)
			return value.MapOf("src", filepath.Join(home, "notes"), "dst", filepath.Join(own, "out"))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			usr := w.dir(t, "xusr-"+strconv.Itoa(i), 0o755, 0, 0)
			bin := filepath.Join(usr, "bin")
			empty := filepath.Join(usr, "empty")
			for _, d := range []string{bin, empty} {
				if err := os.Mkdir(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			conf := filepath.Join(bin, "conf")
			if err := os.WriteFile(conf, []byte("root's\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(conf, old, old); err != nil {
				t.Fatal(err)
			}
			home := w.dir(t, "xhome-"+strconv.Itoa(i), 0o755, w.otherUID, w.otherGID)
			w.link(t, usr, filepath.Join(home, "app"), w.otherUID)
			// root's, under the gate's base rather than t.TempDir, for
			// the reason liveLinkGate gives: the move and link cases
			// open it, and must be refused at home, not here.
			own := w.dir(t, "xown-"+strconv.Itoa(i), 0o755, 0, 0)
			if err := os.WriteFile(filepath.Join(own, "src"), []byte("the tree's\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			got, err := New().Exec.Call(newCtx(false), c.fn, c.args(home, own, conf))
			if err == nil || !strings.Contains(err.Error(), why) {
				t.Errorf("%s through the link: %v, %v", c.fn, got, err)
			}
			fi, err := os.Lstat(conf)
			if err != nil || !fi.Mode().IsRegular() {
				t.Fatalf("root's file is gone or replaced: %v, %v", fi, err)
			}
			if !fi.ModTime().Equal(old) {
				t.Errorf("root's file had its times set to %s", fi.ModTime())
			}
			if b, _ := os.ReadFile(conf); string(b) != "root's\n" {
				t.Errorf("root's file now holds %q", b)
			}
			if entries, _ := os.ReadDir(bin); len(entries) != 1 {
				t.Errorf("something was added where the link leads: %v", entries)
			}
			if _, err := os.Lstat(empty); err != nil {
				t.Errorf("root's empty directory is gone: %v", err)
			}
			for _, p := range []string{"out", "moved"} {
				if _, err := os.Lstat(filepath.Join(own, p)); err == nil {
					t.Errorf("%s was made from root's file", p)
				}
			}
			if b, _ := os.ReadFile(filepath.Join(own, "src")); string(b) != "the tree's\n" {
				t.Errorf("the tree's own file now holds %q", b)
			}
		})
	}
}
