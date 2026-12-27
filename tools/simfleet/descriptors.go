package main

import (
	"fmt"
	"net"
	"os"
)

// The kernel's file table is one table for the whole host. On 2026-12-27
// a `simfleet run` on beastie filled it (kern.maxfiles was 25000), and for
// ten minutes every service there -- the live hub, prometheus, loki,
// snmpd -- was refused descriptors until the machine was rebooted. The
// per-process limit did not stop it: Go raises its soft RLIMIT_NOFILE to
// the hard limit at start, and kern.maxfilesperproc was larger than
// kern.maxfiles. So the harness asks the table itself before it connects,
// and refuses a run that would leave the rest of the host too little.

// descriptorsPerConnection is how many of this host's descriptors one
// node connection costs: its own end, and the hub's when the hub is here.
func descriptorsPerConnection(hub string) int {
	if hubIsLocal(hub) {
		return 2
	}
	return 1
}

func hubIsLocal(hub string) bool {
	host, _, err := net.SplitHostPort(hub)
	if err != nil {
		host = hub
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// descriptorReserve is what a run must leave for everything else on the
// host: a tenth of the table, and never less than 2048.
func descriptorReserve(maxFiles int) int {
	return max(maxFiles/10, 2048)
}

// headroomError is the refusal, or nil when the run fits.
func headroomError(need, maxFiles, openFiles int) error {
	reserve := descriptorReserve(maxFiles)
	free := maxFiles - openFiles - reserve
	if need <= free {
		return nil
	}
	return fmt.Errorf("this run needs about %d file descriptors, and the host's file table (kern.maxfiles %d, %d open) "+
		"has %d to spare after keeping %d for everything else; filling it starves every service on the host, "+
		"so give a smaller -n, split the range over several drivers, or raise kern.maxfiles", need, maxFiles, openFiles, max(free, 0), reserve)
}

// checkDescriptorHeadroom refuses a run whose connections would not fit in
// the host's file table. Where the table cannot be read it says so and
// lets the run go ahead, rather than refuse on a number nobody measured.
func checkDescriptorHeadroom(hub string, connections int) error {
	maxFiles, openFiles, ok := fileTable()
	if !ok {
		fmt.Fprintln(os.Stderr, "simfleet: cannot read this host's file table, so the run is not checked against it")
		return nil
	}
	return headroomError(connections*descriptorsPerConnection(hub), maxFiles, openFiles)
}
