//go:build !windows

package grains

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/value"
)

// **A grain provider someone else could have written is not run**
// (DIVERGENCE 5.852).
//
// The node runs grains.d's programs as root. On a host running the hub
// too, the configuration root belonged to the hub's account, which could
// put a program there. The provider and its directory must each be owned
// by root or by this process's account, and writable by neither group nor
// others; anything else is skipped with a warning and the rest of
// collection goes on. The marker file is how the test knows whether the
// program ran, which a missing grain alone would not show.
//
// What this cannot show unprivileged is an owner other than root and
// itself; TestLiveGrainsProviderOwnedByAnotherAccountIsNotRun does that as
// root.
func TestGrainsProviderOthersCouldWriteIsNotRun(t *testing.T) {
	provider := func(t *testing.T, dir string, mode os.FileMode) (marker string) {
		t.Helper()
		marker = filepath.Join(t.TempDir(), "ran")
		body := "#!/bin/sh\ntouch " + marker + "\nprintf '{\"planted\": true}'\n"
		path := filepath.Join(dir, "planted")
		if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return marker
	}
	collect := func(dir string) (*value.Map, []Warning) {
		g := value.NewMap(4)
		return g, mergeGrainsDir(g, dir, 10*time.Second)
	}

	for _, tc := range []struct {
		name            string
		dirMode, mode   os.FileMode
		runs            bool
		warningMentions string
	}{
		{"ours, 0755 in a 0755 directory", 0o755, 0o755, true, ""},
		{"ours, 0700 in a 0700 directory", 0o700, 0o700, true, ""},
		{"group-writable provider", 0o755, 0o775, false, "writable by its group or by others"},
		{"world-writable provider", 0o755, 0o757, false, "writable by its group or by others"},
		{"world-writable directory", 0o777, 0o755, false, "writable by its group or by others"},
		{"group-writable directory", 0o775, 0o755, false, "writable by its group or by others"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "grains.d")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			marker := provider(t, dir, tc.mode)
			if err := os.Chmod(dir, tc.dirMode); err != nil {
				t.Fatal(err)
			}
			g, warnings := collect(dir)
			_, ran := os.Stat(marker)
			if tc.runs {
				if ran != nil || len(warnings) != 0 {
					t.Fatalf("a provider this node owns was not run: %v %v", ran, warnings)
				}
				if v, _ := g.Get("planted"); v != true {
					t.Errorf("its grain was not merged: %v", g)
				}
				return
			}
			if ran == nil {
				t.Fatal("the provider ran")
			}
			if g.Len() != 0 {
				t.Errorf("grains were merged from it: %v", g)
			}
			if len(warnings) != 1 || !strings.Contains(warnings[0].Msg, tc.warningMentions) {
				t.Errorf("warnings %v do not say %q", warnings, tc.warningMentions)
			}
		})
	}

	// A static file is still read in a directory like that: it is YAML,
	// not a program, and the node itself writes grains there.
	dir := filepath.Join(t.TempDir(), "grains.d")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dir, 0o777)
	if err := os.WriteFile(filepath.Join(dir, "static.yaml"), []byte("role: web\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if g, w := collect(dir); len(w) != 0 {
		t.Errorf("a static file was refused: %v", w)
	} else if v, _ := g.Get("role"); v != "web" {
		t.Errorf("a static file was not merged: %v", g)
	}
}
