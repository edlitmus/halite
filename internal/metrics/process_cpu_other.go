//go:build !unix && !windows

package metrics

// cpuSeconds is not read where there is neither getrusage nor
// GetProcessTimes (plan9, js, wasip1): the family is absent there.
func cpuSeconds() (float64, bool) { return 0, false }
