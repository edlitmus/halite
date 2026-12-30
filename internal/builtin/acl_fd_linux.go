//go:build linux

package builtin

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"unsafe"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// Linux's O_PATH, which Go's syscall package does not name: 010000000
// in asm-generic/fcntl.h and in glibc's x86_64 bits/fcntl-linux.h (read on
// Ubuntu 24.04). Other architectures' headers were not read; DIVERGENCE
// 5.888.3.
const aclOPath = 0x200000

// xattrSizeMax is XATTR_SIZE_MAX, the largest value the kernel will hand
// back, so one read never comes back ERANGE.
const xattrSizeMax = 65536

// aclReopen opens the file an O_PATH descriptor holds for reading.
// Linux has no O_EMPTY_PATH for open; /proc/self/fd/N is the descriptor's
// own magic link, which the kernel resolves to the open file itself and
// not to whatever now has its name (measured: the reopened descriptor
// had the O_PATH one's device and inode). It needs /proc, and without
// it the open fails and the state refuses the path rather than go back
// to names.
func aclReopen(pathOnly *os.File) (*os.File, error) {
	f, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(int(pathOnly.Fd())),
		syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("it could not be reopened for its ACL through /proc: %w", err)
	}
	return f, nil
}

func aclXattrName(isDefault bool) string {
	if isDefault {
		return aclXattrDefault
	}
	return aclXattrAccess
}

// aclGetXattr reads one attribute; absent is (nil, ENODATA).
func aclGetXattr(f *os.File, name string) ([]byte, error) {
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, xattrSizeMax)
	n, _, errno := syscall.Syscall6(syscall.SYS_FGETXATTR, f.Fd(), uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if errno != 0 {
		return nil, errno
	}
	return buf[:n], nil
}

func aclSetXattr(f *os.File, name string, value []byte) error {
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(syscall.SYS_FSETXATTR, f.Fd(), uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(&value[0])), uintptr(len(value)), 0, 0)
	if errno != 0 {
		return fmt.Errorf("its ACL could not be set: %w", errno)
	}
	return nil
}

// aclFamilyFD names the ACL family of an open file's filesystem, or ""
// for one that keeps none. Linux has only POSIX.1e, and a filesystem
// without it answers the attribute with EOPNOTSUPP (measured on sysfs;
// ext4 and tmpfs answer ENODATA for a file that has no ACL of its own).
func aclFamilyFD(f *os.File) (string, error) {
	_, err := aclGetXattr(f, aclXattrAccess)
	switch {
	case err == nil, errors.Is(err, syscall.ENODATA):
		return aclFamilyPOSIX, nil
	case errors.Is(err, syscall.EOPNOTSUPP):
		return "", nil
	}
	return "", fmt.Errorf("its filesystem's ACL family could not be asked: %w", err)
}

// aclReadPOSIXFD reads an open file's access ACL, or with isDefault a
// directory's default one. No attribute is the ACL the mode spells for
// access, and none at all for default, as getfacl prints them.
func aclReadPOSIXFD(f *os.File, isDefault bool) ([]aclEntry, error) {
	raw, err := aclGetXattr(f, aclXattrName(isDefault))
	switch {
	case errors.Is(err, syscall.ENODATA) && isDefault:
		return nil, nil
	case errors.Is(err, syscall.ENODATA):
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		return posixACLFromMode(info.Mode()), nil
	case err != nil:
		return nil, fmt.Errorf("its ACL could not be read: %w", err)
	}
	return decodePOSIXXattr(raw, aclHostNames)
}

// aclWritePOSIXFD replaces the ACL. An access ACL of only the three
// required entries is folded into the mode by the kernel, which removes
// the attribute -- what setfacl leaves too, since it makes the same call.
func aclWritePOSIXFD(f *os.File, isDefault bool, entries []aclEntry) error {
	raw, err := encodePOSIXXattr(entries, aclHostNames)
	if err != nil {
		return err
	}
	return aclSetXattr(f, aclXattrName(isDefault), raw)
}

// aclStateApplyNFSv4FD is never reached on Linux, whose aclFamilyFD
// never answers NFSv4; it exists because the shared code names it.
func aclStateApplyNFSv4FD(*exec.Context, *os.File, string, aclStateRequest, *value.Map) error {
	return errors.New("Linux keeps no NFSv4 ACLs")
}
