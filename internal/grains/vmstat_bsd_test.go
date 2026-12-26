//go:build !linux && !windows

package grains

import (
	"os"
	"strings"
	"testing"
)

// vm_stat as a real Mac printed it: mini-me, a Mac mini on macOS 27.3
// (arm64), captured 2026-12-26 for issue 1267. psutil's figure is
// free_count + inactive_count, and vm_stat prints free less speculative,
// so the three lines sum to it: (7252 + 244664 + 758) pages of 16384 bytes.
func TestDarwinAvailableReadsACapturedVmStat(t *testing.T) {
	raw, err := os.ReadFile("testdata/vm_stat-macos-27.3-arm64.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := darwinAvailable(string(raw))
	if want := int64((7252 + 244664 + 758) * 16384 / (1024 * 1024)); !ok || got != want {
		t.Fatalf("darwinAvailable = %d, %v; want %d MiB", got, ok, want)
	}

	// Without one of the three lines the figure would be wrong, so there
	// is none.
	partial := strings.Replace(string(raw), "Pages speculative:", "Pages other:", 1)
	if got, ok := darwinAvailable(partial); ok {
		t.Errorf("darwinAvailable gave %d MiB from a vm_stat with no speculative line", got)
	}
}
