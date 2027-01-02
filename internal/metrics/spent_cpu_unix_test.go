//go:build unix

package metrics

import (
	"testing"

	"golang.org/x/sys/unix"
)

// spentCPU is the CPU this process has used, user and system added here
// rather than by the reader under test, so a reader that drops a half
// still disagrees with it.
func spentCPU(t *testing.T) float64 {
	t.Helper()
	var usage unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &usage); err != nil {
		t.Fatal(err)
	}
	return float64(unix.TimevalToNsec(usage.Utime)+unix.TimevalToNsec(usage.Stime)) / 1e9
}
