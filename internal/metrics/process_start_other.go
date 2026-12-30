//go:build !linux && !darwin && !windows && !(freebsd && (amd64 || arm64))

package metrics

// startTime is not read on the tier-3 BSDs, illumos and Solaris, or on
// FreeBSD on an architecture whose kinfo_proc layout nobody here has
// checked. The family is absent there rather than approximated with the
// moment this package initialised: that is a fact about this program,
// not the kernel's record of when the process began, and a series that
// means one thing on four platforms and another on the fifth is worse
// than a missing one (DIVERGENCE 5.1005).
func startTime() (float64, bool) { return 0, false }
