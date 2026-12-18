package builtin

import (
	"errors"
	"syscall"
	"unsafe"
)

// The kernel's struct acl, <sys/acl.h>.
type freebsdACL struct {
	maxcnt, cnt uint32
	spare       [4]int32
	entries     [254]daclEntry
}

// dirACL reads the NFSv4 access list of path, or its POSIX.1e one where
// the file system has that kind instead. A file system with neither has
// no list, and the mode is the whole answer.
func dirACL(path string) (entries []daclEntry, nfs4 bool, err error) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return nil, false, err
	}
	for _, kind := range []struct {
		typ  uintptr
		nfs4 bool
	}{{4, true}, {2, false}} {
		acl := freebsdACL{maxcnt: 254}
		_, _, errno := syscall.Syscall(syscall.SYS___ACL_GET_LINK, uintptr(unsafe.Pointer(p)), kind.typ, uintptr(unsafe.Pointer(&acl)))
		if errno == 0 {
			return append([]daclEntry(nil), acl.entries[:min(acl.cnt, 254)]...), kind.nfs4, nil
		}
		if !errors.Is(errno, syscall.EINVAL) && !errors.Is(errno, syscall.EOPNOTSUPP) {
			return nil, false, errno
		}
	}
	return nil, false, nil
}
