//go:build !linux && !windows && !freebsd

package grains

// freebsdAvailable is never reached off FreeBSD: MemoryAvailable switches
// on runtime.GOOS first.
func freebsdAvailable() (int64, bool) { return 0, false }
