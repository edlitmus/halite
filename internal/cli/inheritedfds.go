//go:build unix

package cli

import (
	"golang.org/x/sys/unix"
)

// CloseInheritedDescriptors closes every descriptor from 3 up that this
// process did not open itself, and returns how many it closed. A service
// calls it first thing, before anything that opens a file, and logs the
// number once the logger exists.
//
// Why a service has any: FreeBSD's rc.d starts the daemons through
// daemon(8), and daemon(8) hands its child every descriptor that is not
// close-on-exec, `-f` included (that flag only repoints 0-2 at
// /dev/null). A root service restarted from a shell that held a few
// hundred files therefore held them for as long as it ran: the estate's
// Prometheus showed all three daemons on beastie sitting at about 250
// open descriptors for nine days. #1303.
//
// How a descriptor is told to be inherited: Go opens everything it
// creates with O_CLOEXEC (os, net and the runtime's poller alike), so a
// descriptor of 3 or more that is open and lacks FD_CLOEXEC came from
// the parent. That is the whole criterion, and it is why this cannot be
// closefrom(3): that would also close the poller's own descriptor, which
// by now may exist.
//
// halostat accepts no descriptor from its parent (there is no LISTEN_FDS
// handling), so there is nothing to keep. A service that grows one must
// read it before it calls this.
func CloseInheritedDescriptors() int {
	closed := 0
	for _, fd := range descriptorCandidates() {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC != 0 {
			continue
		}
		if unix.Close(fd) == nil {
			closed++
		}
	}
	return closed
}
