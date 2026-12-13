package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// Where the filesystem refuses POSIX semantics (FAT, many network shares)
// the replace falls back to MoveFileEx and still lands. The refusal is a
// stand-in, because a runner's NTFS never refuses: what is exercised is
// the fallback path itself, and that a refusal is not reported as the
// rename failing. A real FAT volume was measured on the issue 799 draft
// (DIVERGENCE 5.718).
func TestAFallbackReplaceLandsWhereThereIsNoPOSIXRename(t *testing.T) {
	refused := 0
	saved := setRenameInfo
	setRenameInfo = func(windows.Handle, uint32, *byte, uint32) error {
		refused++
		return windows.ERROR_INVALID_PARAMETER
	}
	t.Cleanup(func() { setRenameInfo = saved })

	dir := t.TempDir()
	path := filepath.Join(dir, "job.json")
	if err := Write(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("new"), 0o600); err != nil {
		t.Fatalf("a replace with POSIX semantics refused did not fall back: %v", err)
	}
	if refused == 0 {
		t.Fatal("the POSIX rename was never attempted, so the fallback was not what replaced the file")
	}
	body, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "new" {
		t.Errorf("after the fallback replace the file says %q", body)
	}
}

// An "Access is denied" from a replace can come from either rename, and
// they read the same. A refused fallback names itself and why it ran, and
// keeps the errno that retry and callers test for (DIVERGENCE 5.831).
func TestARefusedFallbackReplaceSaysItWasTheFallback(t *testing.T) {
	saved := setRenameInfo
	setRenameInfo = func(windows.Handle, uint32, *byte, uint32) error {
		return windows.ERROR_INVALID_PARAMETER
	}
	t.Cleanup(func() { setRenameInfo = saved })

	err := replaceReadOnlyFile(t)
	for _, want := range []string{"MoveFileEx", windows.ERROR_INVALID_PARAMETER.Error()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not say %q: %v", want, err)
		}
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Errorf("the error no longer matches MoveFileEx's errno: %v", err)
	}
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		t.Errorf("the error matches the POSIX refusal, which retry must not classify: %v", err)
	}
}

// The other half: a POSIX rename that is itself refused must not be
// blamed on MoveFileEx, which never ran.
func TestARefusedPOSIXReplaceDoesNotNameTheFallback(t *testing.T) {
	if err := replaceReadOnlyFile(t); strings.Contains(err.Error(), "MoveFileEx") {
		t.Errorf("the POSIX rename's refusal names the fallback: %v", err)
	}
}

// replaceReadOnlyFile attempts a replace that any rename refuses, and
// returns the refusal.
func replaceReadOnlyFile(t *testing.T) error {
	t.Helper()
	dir := t.TempDir()
	from := filepath.Join(dir, "new")
	to := filepath.Join(dir, "old")
	for _, p := range []string{from, to} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(to, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(to, 0o600) })
	err := Rename(from, to)
	if err == nil {
		t.Fatal("a read-only file was replaced; there is no error to read")
	}
	return err
}
