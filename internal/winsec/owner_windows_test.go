package winsec

import "testing"

// A private path owned by an account that is not SYSTEM, Administrators
// or this one is taken over by Restrict, and named by Others. An owner
// may always rewrite the list, so a standard user who created
// %PROGRAMDATA%\Halostat before the first run kept full control of it
// (finding 93 of the 2026-12-10 audit, DIVERGENCE 5.968).
func TestASquattedOwnerIsNamedAndTakenOver(t *testing.T) {
	path := privateFile(t)
	if err := SetOwner(path, users); err != nil {
		t.Skipf("this account cannot give a file to Users, so a squatted owner cannot be made here: %v", err)
	}
	others, err := Others(path)
	if err != nil {
		t.Fatal(err)
	}
	if !mentionsUsers(others) {
		t.Errorf("a file owned by Users is reported private: %v", others)
	}
	if err := Restrict(path); err != nil {
		t.Fatalf("Restrict on a squatted file: %v", err)
	}
	if owner, _ := Owner(path); owner == users || mentionsUsers([]string{owner}) {
		t.Errorf("Restrict left Users the owner")
	}
	if others, _ := Others(path); len(others) != 0 {
		t.Errorf("after Restrict, others remain: %v", others)
	}
}

// RestrictDir, which guards %PROGRAMDATA%\Halostat itself, takes over a
// squatted directory as Restrict takes over a file.
func TestASquattedDirectoryIsTakenOver(t *testing.T) {
	dir := t.TempDir()
	if err := SetOwner(dir, users); err != nil {
		t.Skipf("this account cannot give a directory to Users, so a squatted owner cannot be made here: %v", err)
	}
	if err := RestrictDir(dir); err != nil {
		t.Fatalf("RestrictDir on a squatted directory: %v", err)
	}
	if owner, _ := Owner(dir); mentionsUsers([]string{owner}) {
		t.Errorf("RestrictDir left Users the owner")
	}
	if others, _ := Others(dir); len(others) != 0 {
		t.Errorf("after RestrictDir, others remain: %v", others)
	}
}
