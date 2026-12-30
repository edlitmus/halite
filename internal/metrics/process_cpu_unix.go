//go:build unix

package metrics

import "golang.org/x/sys/unix"

// cpuSeconds is user plus system CPU time of this process, from
// getrusage(RUSAGE_SELF): every thread the process has had, which is the
// figure `ps -o time=` and top add up, and what the Prometheus client
// libraries export as process_cpu_seconds_total.
func cpuSeconds() (float64, bool) {
	var usage unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &usage); err != nil {
		return 0, false
	}
	nanos := unix.TimevalToNsec(usage.Utime) + unix.TimevalToNsec(usage.Stime)
	return float64(nanos) / 1e9, true
}
