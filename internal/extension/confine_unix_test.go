//go:build unix

package extension

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// someoneElse is an account that is neither this process's user nor in
// its group, which is what extension_user is.
func someoneElse() *Account {
	return &Account{Name: "someone-else", UID: os.Getuid() + 54321, GID: os.Getgid() + 54321}
}

func TestAnAccountCannotReachAnythingInsideAPrivateDirectory(t *testing.T) {
	private := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(filepath.Join(private, "ext-work", "echo"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(private, 0o700); err != nil {
		t.Fatal(err)
	}

	// allows rather than checkReachable: the test's own temporary
	// directory sits under one only this account may search, which the
	// walk rightly refuses first. The live test covers the walk.
	err := allows(private, someoneElse(), 0o1)
	if err == nil || !strings.Contains(err.Error(), private+":") {
		t.Fatalf("a directory under a 0700 one was reachable, or the refusal did not name it: %v", err)
	}
}

func TestAnAccountReachesWhatItsGroupMaySearch(t *testing.T) {
	shared := filepath.Join(t.TempDir(), "bundles")
	if err := os.Mkdir(shared, 0o750); err != nil {
		t.Fatal(err)
	}
	// Explicitly: BSD gives a new directory its parent's group, not the
	// creator's.
	if err := os.Chown(shared, -1, os.Getgid()); err != nil {
		t.Fatal(err)
	}
	acct := someoneElse()
	acct.GID = os.Getgid()

	if err := allows(shared, acct, 0o5); err != nil {
		t.Fatalf("a 0750 directory was refused to its group: %v", err)
	}
	if err := allows(shared, acct, 0o7); err == nil {
		t.Fatal("a 0750 directory was writable by its group")
	}
}

func TestASharedBundleIsTheGroupsToReadAndRunAndNobodyElses(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "lib"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"run", "lib/data", ManifestName} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	manifest := &Manifest{Executables: map[string]string{"any/any": "run"}}

	if err := shareBundle(dir, manifest, os.Getgid()); err != nil {
		t.Fatal(err)
	}

	want := map[string]os.FileMode{".": 0o750, "lib": 0o750, "run": 0o750, "lib/data": 0o640, ManifestName: 0o640}
	for rel, mode := range want {
		info, err := os.Lstat(filepath.Join(dir, rel))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != mode {
			t.Errorf("%s is %04o, want %04o", rel, info.Mode().Perm(), mode)
		}
		if gid := info.Sys().(*syscall.Stat_t).Gid; uint32(gid) != uint32(os.Getgid()) {
			t.Errorf("%s is in group %d, want %d", rel, gid, os.Getgid())
		}
	}
}

func TestALinkInABundleIsNotShared(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "run")); err != nil {
		t.Fatal(err)
	}
	err := shareBundle(dir, &Manifest{}, os.Getgid())
	if err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Fatalf("a link was shared: %v", err)
	}
}

func TestExtensionUserIsRefusedByAProcessThatIsNotRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root, which may drop to another account")
	}
	_, err := Confine("nobody", "", filepath.Join(t.TempDir(), "b"), filepath.Join(t.TempDir(), "w"))
	if err == nil || !strings.Contains(err.Error(), "extension_user") {
		t.Fatalf("a process that cannot drop was not refused, or the refusal did not name the setting: %v", err)
	}
}

func TestNoExtensionUserConfinesNothing(t *testing.T) {
	acct, err := Confine("", "", "/nonexistent/b", "/nonexistent/w")
	if acct != nil || err != nil {
		t.Fatalf("Confine with no account returned %v, %v", acct, err)
	}
}

func TestTheConfinedRootIsBesideTheStateDirectoryNotInsideIt(t *testing.T) {
	if got := ConfinedRoot("/var/db/halostat/"); got != "/var/db/halostat-ext" {
		t.Fatalf("ConfinedRoot = %q", got)
	}
}

// The whole of issue 926, as root, through the real account drop: a hub
// or node with extension_user set fetches a signed bundle, and the
// extension starts as that account, in its own working directory, and can
// write there. Before 5.862 the first call failed `fork/exec ...:
// permission denied`.
func TestLiveAnExtensionRunsAsExtensionUser(t *testing.T) {
	if os.Getenv("HALOSTAT_SYSTEM_LIVE") != "1" {
		t.Skip("HALOSTAT_SYSTEM_LIVE is not 1; this drops a real extension to the nobody account")
	}
	if os.Geteuid() != 0 {
		t.Skip("not root, and only root can start a process as another account")
	}
	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Skipf("there is no nobody account: %v", err)
	}

	// Under /tmp rather than t.TempDir(): every directory above the
	// extension's has to be searchable by nobody, and TMPDIR may sit in
	// a private home.
	base, err := os.MkdirTemp("/tmp", "halostat-confine-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(base, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	root := ConfinedRoot(state)
	bundles, work := filepath.Join(root, "bundles"), filepath.Join(root, "work")

	acct, err := Confine("nobody", "", bundles, work)
	if err != nil {
		t.Fatal(err)
	}

	server := newFileServer()
	key := publishReal(t, server)
	syncer := &Syncer{
		Source: server, Dir: bundles, Share: acct,
		Options: LoadOptions{TrustKeys: []TrustKey{key}, RequireSignature: true},
	}
	report, err := syncer.Sync()
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Changes) != 1 || report.Changes[0].Status != "fetched" {
		t.Fatalf("the sync reported %+v", report.Changes)
	}

	store := &Store{Dir: bundles, Options: syncer.Options}
	installed, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	usable, problems := store.Usable(installed)
	if len(problems) != 0 {
		t.Fatalf("problems loading: %v", problems)
	}
	rt := &Runtime{
		WorkDirFor: func(name string) string { return filepath.Join(work, name) },
		RunAs:      "nobody",
		Timeout:    20 * time.Second,
		Log:        func(name, level, message string) { t.Logf("%s %s: %s", name, level, message) },
	}
	defer rt.Close()
	if err := rt.Add(usable["echo"]); err != nil {
		t.Fatal(err)
	}
	loaded, _ := rt.Get("echo")
	raw, err := loaded.Call(context.Background(), "identity", nil, nil, nil)
	if err != nil {
		t.Fatalf("the extension did not run as nobody: %v", err)
	}
	var got struct {
		UID   int    `json:"uid"`
		CWD   string `json:"cwd"`
		Wrote bool   `json:"wrote"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}

	if strconv.Itoa(got.UID) != nobody.Uid {
		t.Errorf("the extension ran as uid %d, want nobody's %s", got.UID, nobody.Uid)
	}
	wantDir, _ := filepath.EvalSymlinks(filepath.Join(work, "echo"))
	if gotDir, _ := filepath.EvalSymlinks(got.CWD); gotDir != wantDir {
		t.Errorf("it ran in %s, want %s", got.CWD, wantDir)
	}
	if !got.Wrote {
		t.Error("it could not write in its own working directory")
	}
	if info, err := os.Stat(state); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the state directory was changed: %v %v", info.Mode(), err)
	}
	entries, _ := os.ReadDir(state)
	if len(entries) != 0 {
		t.Errorf("something was put in the state directory: %v", entries)
	}
}

// publishReal puts a signed bundle holding the real echo binary on the
// file server, as the hub's file roots would publish it.
func publishReal(t *testing.T, server *fileServer) TrustKey {
	t.Helper()
	cache := t.TempDir()
	key := installReal(t, cache)
	dir := filepath.Join(cache, "echo", "1.0.0")
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		server.files[ExtPrefix+"echo/1.0.0/"+filepath.ToSlash(rel)] = body
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return key
}
