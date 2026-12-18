package fileserver

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// On a filesystem that folds case, a hidden file asked for in other
// letters stays hidden, and the listing agrees with the fetch. The rules
// were matched against the name in the request, so `Secret.KEY` fetched
// what `*.key` hid (finding 131 of the 2026-12-10 audit, DIVERGENCE 5.958).
// On one that does not fold, nothing changes.
func TestIgnoreRulesFoldCaseWhereTheFilesystemDoes(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"Secret.KEY", "PRIVATE/token", "init.sls"} {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if foldsCase(dir) {
		t.Skip("this filesystem folds case; the test needs one that does not, to tell the two answers apart")
	}
	roots := func() *Roots {
		r := NewRoots(map[string][]string{"base": {dir}})
		r.IgnoreGlobs = []string{"*.key"}
		if err := r.SetIgnoreRegexes([]string{`^private/`}); err != nil {
			t.Fatal(err)
		}
		return r
	}

	sensitive := roots()
	if _, err := sensitive.Resolve("base", "Secret.KEY"); err != nil {
		t.Errorf("on a filesystem that does not fold, a name the rule does not match was hidden: %v", err)
	}

	real := foldsCase
	foldsCase = func(string) bool { return true }
	t.Cleanup(func() { foldsCase = real })
	folding := roots()
	for _, asked := range []string{"Secret.KEY", "PRIVATE/token"} {
		if _, err := folding.Resolve("base", asked); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("on a filesystem that folds, %s was served: %v", asked, err)
		}
	}
	listed, err := folding.List("base")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(listed, []string{"init.sls"}) {
		t.Errorf("on a filesystem that folds, the listing is %v, want only init.sls", listed)
	}
}
