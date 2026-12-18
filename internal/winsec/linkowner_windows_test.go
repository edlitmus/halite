package winsec

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// The owner of a link is read from the link, not from what it points at,
// and a link that belongs to Users is named (finding 124 of the
// 2026-12-10 audit, DIVERGENCE 5.929).
func TestALinkOwnedByUsersIsNamedAndItsTargetIsNotAsked(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("this account cannot make a symbolic link: %v", err)
	}
	if owner, err := LinkOwnerUntrusted(link); err != nil || owner != "" {
		t.Fatalf("a link this account made: owner %q, %v; want it trusted", owner, err)
	}

	usersSID, err := windows.StringToSid(users)
	if err != nil {
		t.Fatal(err)
	}
	wide, _ := windows.UTF16PtrFromString(link)
	h, err := windows.CreateFile(wide, windows.WRITE_OWNER, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Skipf("cannot open the link to change its owner: %v", err)
	}
	enablePrivilege("SeRestorePrivilege")
	err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, usersSID, nil, nil, nil)
	windows.CloseHandle(h)
	if err != nil {
		t.Skipf("this account cannot give a link to Users, so an untrusted link cannot be made here: %v", err)
	}

	owner, err := LinkOwnerUntrusted(link)
	if err != nil {
		t.Fatal(err)
	}
	if !mentionsUsers([]string{owner}) {
		t.Errorf("a link owned by Users was reported as owned by %q", owner)
	}
	if targetOwner, _ := Owner(target); mentionsUsers([]string{targetOwner}) {
		t.Errorf("changing the link's owner changed the target's: the test did not make what it meant to")
	}
}
