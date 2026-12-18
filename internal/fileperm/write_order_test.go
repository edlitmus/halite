//go:build unix

package fileperm

import (
	"os"
	"path/filepath"
	"testing"
)

// The file is private, and still empty, before the data is written to it.
// The data was written first and the file restricted after, so a file that
// already had a wide mode held the secret, readable, in between (finding
// 130 of the 2026-12-10 audit, DIVERGENCE 5.957).
func TestWriteFileRestrictsBeforeTheDataArrives(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	var seen os.FileInfo
	beforeWriteForTest = func(p string) { seen, _ = os.Stat(p) }
	t.Cleanup(func() { beforeWriteForTest = nil })

	if err := WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if seen == nil {
		t.Fatal("the write was never reached")
	}
	if seen.Mode().Perm()&0o077 != 0 || seen.Size() != 0 {
		t.Errorf("as the data was written the file was mode %v and %d bytes, want private and empty",
			seen.Mode().Perm(), seen.Size())
	}
	if got, _ := os.ReadFile(path); string(got) != "secret" {
		t.Errorf("the file holds %q", got)
	}
}
