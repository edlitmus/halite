package metrics

import "testing"

// spentCPU is the CPU this process has used, kernel and user added here
// rather than by the reader under test, so a reader that drops a half
// still disagrees with it. Filetimes count 100 ns intervals.
func spentCPU(t *testing.T) float64 {
	t.Helper()
	_, kernel, user, ok := processTimes()
	if !ok {
		t.Fatal("GetProcessTimes failed")
	}
	ticks := uint64(kernel.HighDateTime)<<32 | uint64(kernel.LowDateTime)
	ticks += uint64(user.HighDateTime)<<32 | uint64(user.LowDateTime)
	return float64(ticks) / 1e7
}
