//go:build unix

package bridge

import (
	"os"
	"syscall"
)

// signalGroup signals the process group the sandbox made for proc
// (sandbox_unix.go, Setpgid). An extension started without one leads no
// group, and the signal then reaches nothing.
func signalGroup(proc *os.Process, sig syscall.Signal) {
	_ = syscall.Kill(-proc.Pid, sig)
}
