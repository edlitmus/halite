//go:build unix

package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
)

// prepare is given the open temporary file, so what it does lands on the
// file this package created even when the directory's owner has renamed
// that name away and put a link to another file there. By name, after the
// close, root's chown in prepare went through such a link and gave
// /etc/shadow to the account (finding 64 of the 2026-12-10 audit). The
// test changes the mode rather than the owner, because a test that is not
// root cannot chown, and the path a chmod takes is the same.
func TestPrepareActsOnTheFileWrittenNotOnWhatItsNameNowNames(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "shadow")
	if err := os.WriteFile(victim, []byte("root:x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeAttributes = func(name string) {
		if err := os.Rename(name, name+".moved"); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(victim, name); err != nil {
			t.Error(err)
		}
	}
	defer func() { beforeAttributes = nil }()

	_ = WritePrepared(filepath.Join(dir, "record"), []byte("new"), 0o600, func(tmp *os.File) error {
		return tmp.Chmod(0o644)
	})
	info, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("prepare reached the file the temporary name was made to name: its mode is now %v", info.Mode().Perm())
	}
}
