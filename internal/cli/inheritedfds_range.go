//go:build unix

package cli

import "syscall"

// maxDescriptorProbe bounds descriptorRange when the limit is unset or
// absurd. shortcut: a descriptor numbered above this is not found; raise
// it if a platform's limit is ever seen to exceed it.
const maxDescriptorProbe = 1 << 20

// descriptorRange is every number from 3 to the soft limit. The only way
// to enumerate on FreeBSD: /dev/fd lists 0-2 alone without fdescfs
// mounted, which it is not by default. It costs one fcntl per number,
// measured at 80 ms for FreeBSD 15.2's limit of 104856 (#1303).
func descriptorRange() []int {
	var limit syscall.Rlimit
	top := maxDescriptorProbe
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err == nil && uint64(limit.Cur) < uint64(top) {
		top = int(limit.Cur)
	}
	fds := make([]int, 0, top)
	for fd := 3; fd < top; fd++ {
		fds = append(fds, fd)
	}
	return fds
}
