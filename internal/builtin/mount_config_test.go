package builtin

import (
	"os"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/value"
)

// The mount tests name a table under the temporary directory.
func init() { fstabTestRoot = os.TempDir() }

// `config` names the mount table and nothing else. set_fstab wrote a line
// of the caller's choosing to any file it named, as root, so a wildcard
// grant of mount.* wrote into a cron table (finding 102 of the 2026-12-10
// audit, DIVERGENCE 5.928).
func TestMountConfigIsTheMountTableOnly(t *testing.T) {
	for _, config := range []string{"/etc/crontab", "/etc/fstab/../crontab", "/root/.profile", "relative/fstab"} {
		args := value.MapOf("name", "/srv/data", "device", "/dev/sdb1", "fstype", "xfs", "config", config)
		if _, err := fstabPathOf(args); err == nil || !strings.Contains(err.Error(), "not the mount table") {
			t.Errorf("config %q was taken: %v", config, err)
		}
	}
	for _, config := range []string{"", FstabPath, "/etc/./fstab"} {
		if got, err := fstabPathOf(value.MapOf("config", config)); err != nil || got != FstabPath {
			t.Errorf("config %q: %q, %v; want the mount table", config, got, err)
		}
	}
}
