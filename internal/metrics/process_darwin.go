package metrics

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// residentBytes is not read on macOS. The kernel gives a process's
// resident size through task_info or proc_pidinfo, neither of which
// this build can call without cgo, and macOS is not a production
// platform here (CLAUDE.md: four FreeBSD hosts to one Ubuntu). So the
// family is absent rather than approximated.
func residentBytes() (float64, bool) { return 0, false }

// openFDs counts /dev/fd, which on macOS lists every descriptor the
// process has open, not only 0, 1 and 2.
func openFDs() (float64, bool) { return countDir("/dev/fd") }

func maxFDs() (float64, bool) {
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		return 0, false
	}
	return float64(lim.Cur), true
}

// startTime is p_starttime from kern.proc.pid, which x/sys/unix decodes
// into a typed kinfo_proc, so no offset is written here. Unlike the
// FreeBSD reader this one has not been run on the machine that wrote it:
// the macOS leg of CI is what holds it to `ps` (process_test.go).
func startTime() (float64, bool) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", os.Getpid())
	if err != nil || int(info.Proc.P_pid) != os.Getpid() {
		return 0, false
	}
	started := info.Proc.P_starttime
	if started.Sec <= 0 {
		return 0, false
	}
	return float64(started.Sec) + float64(started.Usec)/1e6, true
}
