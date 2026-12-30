package builtin

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/grains"
)

// **A grain provider another account owns is not run as root**
// (DIVERGENCE 5.852).
//
// On a host running the hub and the node, the configuration root used to
// belong to the hub's account, which could put a program in grains.d that
// the root node then ran. The node now runs a provider only when it and
// its directory belong to root or to the node's own account. This needs
// root, to make a file another account owns; the unit test covers the
// modes. A root-owned provider in a root-owned directory is the control:
// without it, "nothing ran" could mean the collector ran nothing at all.
func TestLiveGrainsProviderOwnedByAnotherAccountIsNotRun(t *testing.T) {
	if os.Getenv("HALOSTAT_SYSTEM_LIVE") != "1" {
		t.Skip("set HALOSTAT_SYSTEM_LIVE=1 to run grain providers as root")
	}
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no owner to compare; DIVERGENCE 5.852 leaves it open")
	}
	if os.Geteuid() != 0 {
		t.Skip("making a file another account owns needs root")
	}
	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Skipf("no nobody account to own the planted file: %v", err)
	}
	uid, _ := strconv.Atoi(nobody.Uid)
	gid, _ := strconv.Atoi(nobody.Gid)

	plant := func(t *testing.T, dirOwner, fileOwner int) (dir, marker string) {
		t.Helper()
		dir = filepath.Join(t.TempDir(), "grains.d")
		marker = filepath.Join(t.TempDir(), "ran")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "planted")
		body := "#!/bin/sh\n/usr/bin/touch " + marker + "\nprintf '{\"planted\": true}'\n"
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		if fileOwner != 0 {
			if err := os.Chown(path, fileOwner, gid); err != nil {
				t.Fatal(err)
			}
		}
		if dirOwner != 0 {
			if err := os.Chown(dir, dirOwner, gid); err != nil {
				t.Fatal(err)
			}
		}
		return dir, marker
	}
	for _, tc := range []struct {
		name                string
		dirOwner, fileOwner int
		runs                bool
	}{
		{"root's provider in root's directory", 0, 0, true},
		{"nobody's provider in root's directory", 0, uid, false},
		{"root's provider in nobody's directory", uid, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, marker := plant(t, tc.dirOwner, tc.fileOwner)
			g, warnings := grains.Collect(grains.Options{NodeID: "live", GrainsDir: dir, ProviderTimeout: 10 * time.Second})
			_, statErr := os.Stat(marker)
			ran := statErr == nil
			planted, _ := g.Get("planted")
			if ran != tc.runs || (planted == true) != tc.runs {
				t.Fatalf("ran=%v, planted grain=%v, want %v; warnings %v", ran, planted, tc.runs, warnings)
			}
			if !tc.runs {
				t.Logf("refused as it should be: %v", warnings)
			}
		})
	}
}
