//go:build freebsd

package builtin

import (
	"encoding/binary"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// FreeBSD's open(2) flags that Go's syscall package does not name.
// O_PATH opens without the access an ordinary open needs, so a device
// node is not opened (a tape rewinds on open); O_EMPTY_PATH then reopens
// that very descriptor for real. Both since FreeBSD 14, values from
// /usr/include/fcntl.h on 15.2.
const (
	aclOPath      = 0x00400000
	aclOEmptyPath = 0x02000000
)

// aclReopen opens the file an O_PATH descriptor holds for reading,
// through O_EMPTY_PATH: the descriptor itself, not a name.
func aclReopen(pathOnly *os.File) (*os.File, error) {
	empty, err := syscall.BytePtrFromString("")
	if err != nil {
		return nil, err
	}
	fd, _, errno := syscall.Syscall6(syscall.SYS_OPENAT, pathOnly.Fd(), uintptr(unsafe.Pointer(empty)),
		syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|aclOEmptyPath, 0, 0, 0)
	if errno != 0 {
		return nil, fmt.Errorf("it could not be reopened for its ACL: %w", errno)
	}
	return os.NewFile(fd, pathOnly.Name()), nil
}

// fpathconf names from /usr/include/sys/unistd.h. Each answers 1 on a
// filesystem whose ACLs are of that family (measured: ZFS answers 1 to
// _PC_ACL_NFS4 and 0 to _PC_ACL_EXTENDED; a UFS mounted with `acls` the
// other way round; devfs 0 to both).
const (
	aclPCExtended = 59 // _PC_ACL_EXTENDED, POSIX.1e
	aclPCNFSv4    = 64 // _PC_ACL_NFS4
)

// aclFamilyFD names the ACL family of an open file's filesystem, or ""
// for one that keeps none (UFS mounted without `acls`), which the caller
// leaves to the path it had before descriptors.
//
// The family is asked of fpathconf rather than read off an EINVAL from
// __acl_get_fd, which is what this first did: the kernel gives EINVAL
// for a buffer whose acl_maxcnt is unset too, and this code once left it
// unset, so every ZFS file read as "not NFSv4" and quietly went the old
// way. A filesystem's family is not something an error should decide.
func aclFamilyFD(f *os.File) (string, error) {
	for _, family := range []struct {
		name string
		pc   uintptr
	}{{aclFamilyNFSv4, aclPCNFSv4}, {aclFamilyPOSIX, aclPCExtended}} {
		answer, _, errno := syscall.Syscall(syscall.SYS_FPATHCONF, f.Fd(), family.pc, 0)
		if errno != 0 {
			return "", fmt.Errorf("its filesystem's ACL family could not be asked: %w", errno)
		}
		if answer == 1 {
			return family.name, nil
		}
	}
	return "", nil
}

func aclGetFD(f *os.File, aclType uintptr) ([]byte, error) {
	buf := make([]byte, aclStructSize)
	binary.NativeEndian.PutUint32(buf[0:4], aclStructMaxEntries)
	_, _, errno := syscall.Syscall(syscall.SYS___ACL_GET_FD, f.Fd(), aclType, uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return nil, fmt.Errorf("its ACL could not be read: %w", errno)
	}
	return buf, nil
}

func aclSetFD(f *os.File, aclType uintptr, buf []byte) error {
	_, _, errno := syscall.Syscall(syscall.SYS___ACL_SET_FD, f.Fd(), aclType, uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return fmt.Errorf("its ACL could not be set: %w", errno)
	}
	return nil
}

// aclReadNFSv4FD reads an open file's NFSv4 ACL. isNFSv4 is false, with
// no error, when the file's filesystem keeps some other family.
func aclReadNFSv4FD(f *os.File) (entries []aclEntry, isNFSv4 bool, err error) {
	family, err := aclFamilyFD(f)
	if err != nil || family != aclFamilyNFSv4 {
		return nil, false, err
	}
	buf, err := aclGetFD(f, aclTypeNFSv4)
	if err != nil {
		return nil, false, err
	}
	entries, err = decodeNFSv4ACL(buf, aclHostNames)
	return entries, true, err
}

// aclWriteNFSv4FD replaces an open file's NFSv4 ACL with entries.
func aclWriteNFSv4FD(f *os.File, entries []aclEntry) error {
	buf, err := encodeNFSv4ACL(entries, aclHostNames)
	if err != nil {
		return err
	}
	return aclSetFD(f, aclTypeNFSv4, buf)
}

// aclReadPOSIXFD reads an open file's POSIX.1e access ACL, or with
// isDefault a directory's default one. A directory with no default ACL
// reads as none: measured, the kernel returns zero entries rather than
// an error, as getfacl -d prints only its header.
func aclReadPOSIXFD(f *os.File, isDefault bool) ([]aclEntry, error) {
	buf, err := aclGetFD(f, aclPOSIXType(isDefault))
	if err != nil {
		return nil, err
	}
	return decodePOSIXACL(buf, aclHostNames)
}

func aclWritePOSIXFD(f *os.File, isDefault bool, entries []aclEntry) error {
	buf, err := encodePOSIXACL(entries, aclHostNames)
	if err != nil {
		return err
	}
	return aclSetFD(f, aclPOSIXType(isDefault), buf)
}

func aclPOSIXType(isDefault bool) uintptr {
	if isDefault {
		return aclTypeDefault
	}
	return aclTypeAccess
}

func aclStateApplyNFSv4FD(c *exec.Context, f *os.File, target string, req aclStateRequest, changes *value.Map) error {
	entries, _, err := aclReadNFSv4FD(f)
	if err != nil {
		return err
	}
	changed := false
	for _, name := range req.names {
		var plan aclPlan
		if req.remove {
			plan, _, err = planNFSv4Remove(target, entries, req.tag, name, "")
		} else {
			plan, err = planNFSv4Set(target, entries, req.tag, name, req.perms, "", "allow")
		}
		if err != nil {
			return err
		}
		if !plan.changed {
			continue
		}
		changed = true
		entries = plan.next
		aclMergeChange(changes, target, plan.change)
	}
	if !changed || c.Test {
		return nil
	}
	return aclWriteNFSv4FD(f, entries)
}
