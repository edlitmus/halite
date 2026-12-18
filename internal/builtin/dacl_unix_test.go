//go:build unix

package builtin

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A directory whose access list lets another account write it is unsafe
// to follow a link through, though its mode says it is not (finding 125
// of the 2026-12-10 audit, DIVERGENCE 5.970).
func TestAnAccessListEntryThatWritesIsNamed(t *testing.T) {
	for _, c := range []struct {
		what    string
		entries []daclEntry
		nfs4    bool
		gid     uint32
		want    string
	}{
		{"posix: a named user with write", []daclEntry{{tag: daclUser, id: 54321, perm: 7}, {tag: daclMask, perm: 7}}, false, 0, "uid 54321"},
		{"posix: the mask takes the write away", []daclEntry{{tag: daclUser, id: 54321, perm: 7}, {tag: daclMask, perm: 5}}, false, 0, ""},
		{"posix: a named group with write", []daclEntry{{tag: daclGroup, id: 20, perm: 2}}, false, 0, "gid 20"},
		{"posix: the owner and group 0", []daclEntry{{tag: daclUserObj, perm: 7}, {tag: daclGroupObj, perm: 7}}, false, 0, ""},
		{"nfs4: a user may add files", []daclEntry{{tag: daclUser, id: 54321, perm: 0x10, kind: daclAllow}}, true, 0, "uid 54321"},
		{"nfs4: everyone may add subdirectories", []daclEntry{{tag: daclEveryone, perm: 0x20, kind: daclAllow}}, true, 0, "every account"},
		{"nfs4: a denial", []daclEntry{{tag: daclUser, id: 54321, perm: 0x10, kind: 0x200}}, true, 0, ""},
		{"nfs4: inherit only", []daclEntry{{tag: daclUser, id: 54321, perm: 0x10, kind: daclAllow, flags: daclInheritOnly}}, true, 0, ""},
		{"nfs4: read only", []daclEntry{{tag: daclEveryone, perm: 0x8, kind: daclAllow}}, true, 0, ""},
		{"nfs4: group@ that is not 0", []daclEntry{{tag: daclGroupObj, perm: 0x10, kind: daclAllow}}, true, 5, "its group, gid 5,"},
	} {
		if got := daclWriter(c.entries, c.nfs4, c.gid); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}

// Read through the platform's own setfacl: an entry it writes is found,
// and makes the directory unsafe; with no entry, the directory is safe.
func TestADirectoryWritableThroughItsAccessListIsUnsafe(t *testing.T) {
	setfacl, err := exec.LookPath("setfacl")
	if err != nil {
		t.Skip("no setfacl on this machine, so no access list can be written to read")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "child")
	if err := os.WriteFile(child, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	judge := func() string {
		info, _ := os.Lstat(child)
		parent, _ := os.Lstat(dir)
		return componentUnsafe(child, info, parent)
	}
	if why := judge(); why != "" {
		t.Fatalf("before any entry: %s", why)
	}
	posix, posixErr := exec.Command(setfacl, "-m", "u:65534:rwx", dir).CombinedOutput()
	if posixErr != nil {
		if nfs4, err := exec.Command(setfacl, "-m", "u:65534:w:allow", dir).CombinedOutput(); err != nil {
			t.Skipf("this file system takes no access list entry: %s / %s", strings.TrimSpace(string(posix)), strings.TrimSpace(string(nfs4)))
		}
	}
	if info, _ := os.Stat(dir); info.Mode().Perm()&0o022 != 0 && posixErr != nil {
		t.Fatalf("the mode shows the entry (%v), so this does not test the access list", info.Mode())
	}
	why := judge()
	// A POSIX entry raises the mask, which is the mode's group bits, so on
	// Linux the mode alone already shows the write and is what refuses it
	// (seen on CI's ubuntu-24.04). Only where the mode does not show it is
	// the access list the reason, and that is the case this test is for.
	if info, _ := os.Stat(dir); info.Mode().Perm()&0o022 != 0 {
		if why == "" {
			t.Errorf("a directory whose mode shows a write by others was judged safe")
		}
		t.Skipf("the entry raised the mode to %v, so the mode refused it (%q) and the access list was not read", info.Mode(), why)
	}
	if !strings.Contains(why, "uid 65534") || !strings.Contains(why, "access list") {
		t.Errorf("a directory uid 65534 may write through its access list was judged %q", why)
	}
}
