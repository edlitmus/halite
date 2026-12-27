package main

import "golang.org/x/sys/unix"

// fileTable is the system-wide descriptor limit and how many are open.
func fileTable() (maxFiles, openFiles int, ok bool) {
	limit, err := unix.SysctlUint32("kern.maxfiles")
	if err != nil {
		return 0, 0, false
	}
	open, err := unix.SysctlUint32("kern.openfiles")
	if err != nil {
		return 0, 0, false
	}
	return int(limit), int(open), true
}
