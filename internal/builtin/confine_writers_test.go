package builtin

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// allowIPTablesSavePath and allowMdadmConfPath let a test write its own
// file, which the functions otherwise refuse as they refuse /etc/shadow.
func allowIPTablesSavePath(t *testing.T, path string) {
	t.Helper()
	old := IPTablesSavePaths
	IPTablesSavePaths = map[string]string{"ipv4": path}
	t.Cleanup(func() { IPTablesSavePaths = old })
}

func allowMdadmConfPath(t *testing.T, path string) {
	t.Helper()
	old := MdadmConfPaths
	MdadmConfPaths = append(slices.Clone(old), path)
	t.Cleanup(func() { MdadmConfPaths = old })
}

// iptables.save, mdadm.save_config and mdadm.destroy write only the
// files their tools read at boot (findings 35 and 72 of the 2026-12-10
// audit). `path` was anywhere, written as root, so a firewall or RAID
// grant replaced /etc/shadow, or made it 0644. The refusal comes before
// any command runs, and leaves the file as it was.
func TestTheBootFileWritersRefuseEveryOtherPath(t *testing.T) {
	victim := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(victim, []byte("root:x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		call func(*exec.Context) (any, error)
	}{
		{"iptables.save", func(c *exec.Context) (any, error) {
			return iptablesSaveFn(c, value.MapOf("path", victim))
		}},
		{"mdadm.save_config", func(c *exec.Context) (any, error) {
			return mdadmSaveConfigFn(c, value.MapOf("path", victim))
		}},
		{"mdadm.destroy", func(c *exec.Context) (any, error) {
			return mdadmDestroyFn(c, value.MapOf("device", "/dev/md0", "path", victim))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &exec.RecordingRunner{}
			c := &exec.Context{Runner: rec, Lookup: func(name string) string { return "/sbin/" + name }}
			_, err := tc.call(c)
			if err == nil || !strings.Contains(err.Error(), "is not one") {
				t.Errorf("%s with path %s gave %v, want a refusal", tc.name, victim, err)
			}
			if ran := rec.RanCommands(); len(ran) != 0 {
				t.Errorf("%s ran %v before refusing", tc.name, ran)
			}
			if body, _ := os.ReadFile(victim); string(body) != "root:x\n" {
				t.Errorf("%s changed the file: %q", tc.name, body)
			}
		})
	}
}

// A path the list holds is still written.
func TestTheBootFileWritersStillWriteTheirOwnFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.v4")
	allowIPTablesSavePath(t, path)
	c := &exec.Context{
		Runner: &exec.RecordingRunner{Default: exec.Result{Stdout: iptablesSaveSample}},
		Lookup: func(name string) string { return "/sbin/" + name },
	}
	if _, err := iptablesSaveFn(c, value.MapOf("path", path)); err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(path); !strings.Contains(string(body), "*filter") {
		t.Errorf("the ruleset was not written: %q", body)
	}
}
