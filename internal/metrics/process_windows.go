//go:build windows

package metrics

import "golang.org/x/sys/windows"

// processTimes is GetProcessTimes on this process: its creation time and
// the CPU time it has used, in kernel and in user mode.
func processTimes() (creation, kernel, user windows.Filetime, ok bool) {
	var exit windows.Filetime
	handle, err := windows.GetCurrentProcess()
	if err != nil {
		return creation, kernel, user, false
	}
	if err := windows.GetProcessTimes(handle, &creation, &exit, &kernel, &user); err != nil {
		return creation, kernel, user, false
	}
	return creation, kernel, user, true
}

func cpuSeconds() (float64, bool) {
	_, kernel, user, ok := processTimes()
	if !ok {
		return 0, false
	}
	// A FILETIME duration is a count of 100 ns ticks.
	ticks := uint64(kernel.HighDateTime)<<32 | uint64(kernel.LowDateTime)
	ticks += uint64(user.HighDateTime)<<32 | uint64(user.LowDateTime)
	return float64(ticks) / 1e7, true
}

func startTime() (float64, bool) {
	creation, _, _, ok := processTimes()
	if !ok {
		return 0, false
	}
	return float64(creation.Nanoseconds()) / 1e9, true
}
