package builtin

import (
	"os"
	"path/filepath"
	"testing"
)

// resolveTrusted follows a chain of links this account made, a relative
// one through a directory link included, to the file at the end
// (finding 124 of the 2026-12-10 audit, DIVERGENCE 5.929; the refusal of
// an untrusted owner is winsec's TestALinkOwnedByUsersIsNamedAndItsTargetIsNotAsked).
func TestResolveTrustedFollowsLinksThisAccountMade(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, "dirlink")); err != nil {
		t.Skipf("this account cannot make a symbolic link: %v", err)
	}
	if err := os.Symlink(filepath.Join("dirlink", "file"), filepath.Join(dir, "filelink")); err != nil {
		t.Fatal(err)
	}
	got, err := resolveTrusted(filepath.Join(dir, "filelink"))
	if err != nil {
		t.Fatal(err)
	}
	gotInfo, err := os.Lstat(got)
	if err != nil || gotInfo.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("resolved to %s, which is not the file at the end: %v", got, err)
	}
	wantInfo, _ := os.Stat(filepath.Join(real, "file"))
	if !os.SameFile(gotInfo, wantInfo) {
		t.Errorf("resolved to %s, not to %s", got, filepath.Join(real, "file"))
	}
}
