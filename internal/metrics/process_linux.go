package metrics

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// residentBytes is the second field of /proc/self/statm, which is the
// resident set in pages, the figure `ps -o rss=` prints (in KiB).
func residentBytes() (float64, bool) {
	raw, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 2 {
		return 0, false
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return float64(pages) * float64(os.Getpagesize()), true
}

// openFDs counts /proc/self/fd, less the descriptor the count itself
// holds open on that directory while it reads it: the figure is this
// process's descriptors as anything outside it would count them.
func openFDs() (float64, bool) { return countDir("/proc/self/fd") }

func maxFDs() (float64, bool) { return rlimitNofile() }

// userHZ is the unit of /proc's times. The kernel exports them in
// USER_HZ, which is 100 on every Linux architecture this project ships,
// whatever CONFIG_HZ is.
const userHZ = 100

// startTime is when the kernel says this process began: field 22 of
// /proc/self/stat, in ticks after boot, added to the boot time in
// /proc/stat. It is what prometheus/procfs does, and it is the kernel's
// record rather than the moment Go's runtime got going, so a wrapper that
// exec'd this binary does not move it.
func startTime() (float64, bool) {
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0, false
	}
	// The command name is field 2, in parentheses, and may itself hold
	// spaces and parentheses; everything after the last ')' splits
	// cleanly. That leaves state as fields[0], so field 22 is fields[19].
	text := string(stat)
	fields := strings.Fields(text[strings.LastIndexByte(text, ')')+1:])
	if len(fields) < 20 {
		return 0, false
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, false
	}
	boot, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(boot), "\n") {
		value, ok := strings.CutPrefix(line, "btime ")
		if !ok {
			continue
		}
		bootSeconds, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		if err != nil {
			return 0, false
		}
		return float64(bootSeconds) + float64(ticks)/userHZ, true
	}
	return 0, false
}

func rlimitNofile() (float64, bool) {
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		return 0, false
	}
	return float64(lim.Cur), true
}
