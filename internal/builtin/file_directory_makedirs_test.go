package builtin

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/halostat/halostat/internal/value"
)

// `file.directory` with `makedirs: true` and no `dir_mode` makes the
// parents 0755, as the parameter says. It failed instead, every time,
// with "The dir_mode for … is invalid: empty mode": the signature fills
// dir_mode with "", so the "0755" fallback was dead. DIVERGENCE 5.854.1.
func TestFileDirectoryMakedirsWithoutADirMode(t *testing.T) {
	base := t.TempDir()
	leaf := filepath.Join(base, "a", "b", "leaf")
	res, err := New().States.Call(newCtx(false), "file.directory",
		value.MapOf("name", leaf, "makedirs", true, "mode", "0700"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Result == nil || !*res.Result {
		t.Fatalf("makedirs without a dir_mode: result %v, %q", res.Result, res.Comment)
	}
	if runtime.GOOS == "windows" {
		return // a mode there is not what decides access; the directories were made
	}
	for dir, want := range map[string]os.FileMode{
		filepath.Join(base, "a"):      0o755,
		filepath.Join(base, "a", "b"): 0o755,
		leaf:                          0o700,
	} {
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s is %o, want %o", dir, fi.Mode().Perm(), want)
		}
	}

	// A dir_mode given is still the one used.
	other := filepath.Join(base, "c", "leaf")
	res, err = New().States.Call(newCtx(false), "file.directory",
		value.MapOf("name", other, "makedirs", true, "dir_mode", "0750"))
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(base, "c")); res.Result == nil || !*res.Result || err != nil || fi.Mode().Perm() != 0o750 {
		t.Errorf("an explicit dir_mode: %v, %q, %v", res.Result, res.Comment, err)
	}
}
