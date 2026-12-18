package builtin

import "testing"

// Only a `shutdown` owned by root is a pending shutdown. Any account can
// name a process `shutdown`, and that held off every reboot a kernel
// update needed and, on FreeBSD, made reboot.cancel signal it and report
// the real reboot cancelled (finding 105 of the 2026-12-10 audit,
// DIVERGENCE 5.953).
func TestOnlyRootsShutdownIsAPendingShutdown(t *testing.T) {
	impostor := psProcess{PID: 4100, User: "mallory", Command: "shutdown -r +10"}
	real := psProcess{PID: 4200, User: "root", Command: "/sbin/shutdown -r +10"}
	second := psProcess{PID: 4300, User: "root", Command: "shutdown -p +30"}

	if got := rebootPendingInProcs([]psProcess{impostor}); got.found {
		t.Errorf("another account's process named shutdown was a pending shutdown: %+v", got)
	}
	if got := rebootPendingInProcs([]psProcess{impostor, real}); !got.found || got.pid != 4200 {
		t.Errorf("root's shutdown beside an impostor was read as %+v, want pid 4200", got)
	}
	got := rebootPendingInProcs([]psProcess{real, second})
	if !got.found || got.pid != 0 || len(got.pids) != 2 {
		t.Errorf("two root shutdowns were read as %+v, want both listed and no single pid", got)
	}
}
