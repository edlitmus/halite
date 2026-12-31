//go:build unix

package pki

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/fileperm"
)

// recordChowns stands in for root: it records which files the process was
// asked to hand to the directory's owner, by final name (a prepared write
// chowns its ".name.NNN" temporary, which is renamed to name).
func recordChowns(t *testing.T) map[string]bool {
	t.Helper()
	handed := map[string]bool{}
	oldE, oldC, oldF := fileperm.Geteuid, fileperm.Chown, fileperm.FChown
	fileperm.Geteuid = func() int { return 0 }
	record := func(path string) {
		name := filepath.Base(path)
		if strings.HasPrefix(name, ".") {
			name = name[1:strings.LastIndex(name, ".")]
		}
		handed[name] = true
	}
	fileperm.Chown = func(path string, uid, gid int) error {
		record(path)
		return nil
	}
	// The temporary file atomicfile writes is handed on through its
	// descriptor (DIVERGENCE 5.887), and named here as Chown names it.
	fileperm.FChown = func(f *os.File, uid, gid int) error {
		record(f.Name())
		return nil
	}
	t.Cleanup(func() { fileperm.Geteuid, fileperm.Chown, fileperm.FChown = oldE, oldC, oldF })
	return handed
}

// `keys rotate-ca` is run as root and the hub is not root: every file a
// phase writes into pki_dir has to be handed to the directory's owner, or
// `keys list` fails with "reading ca-next.key: permission denied".
// Issue #997 item 1.
func TestEveryFileARotationWritesIsHandedToThePKIDirectoryOwner(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root, where the directory's real owner is root; the real-root test covers this")
	}
	f, _ := newHubCA(t)
	handed := recordChowns(t)
	now := time.Now()

	if _, _, err := f.BeginRotation(ECDSAP384, "halostat enrollment CA 2", time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.SwitchRotation(now); err != nil {
		t.Fatal(err)
	}
	if err := f.FinishRotation(); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{CANextKeyFile, CANextCertFile, CARotationFile, CACertFile, CAPrevKeyFile, CAKeyFile, CARetiredFile} {
		if !handed[name] {
			t.Errorf("%s was written by a rotation and never handed to the directory's owner; handed: %v", name, handed)
		}
	}
}

func TestAbortingARotationHandsCACertToThePKIDirectoryOwner(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root, where the directory's real owner is root; the real-root test covers this")
	}
	f, _ := newHubCA(t)
	if _, _, err := f.BeginRotation(ECDSAP384, "halostat enrollment CA 2", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	handed := recordChowns(t)
	if err := f.AbortRotation(); err != nil {
		t.Fatal(err)
	}
	if !handed[CACertFile] {
		t.Errorf("abort rewrote %s without handing it to the directory's owner; handed: %v", CACertFile, handed)
	}
}

// The same, with a real chown: only root can run it, and it is skipped
// everywhere else.
func TestARotationRunAsRootLeavesFilesOwnedByTheDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can hand a file to another account, which is the case under test")
	}
	f, _ := newHubCA(t)
	const account = 65534
	if err := os.Chown(f.Dir, account, account); err != nil {
		t.Skipf("cannot chown the pki directory: %v", err)
	}
	if _, _, err := f.BeginRotation(ECDSAP384, "halostat enrollment CA 2", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{CANextKeyFile, CANextCertFile, CARotationFile, CACertFile} {
		info, err := os.Stat(f.Path(name))
		if err != nil {
			t.Fatal(err)
		}
		if uid := info.Sys().(*syscall.Stat_t).Uid; int(uid) != account {
			t.Errorf("%s is owned by uid %d, want %d", name, uid, account)
		}
	}
}
