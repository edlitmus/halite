//go:build freebsd

package builtin

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"unsafe"

	"github.com/edlitmus/halite/internal/exec"
	"github.com/edlitmus/halite/internal/value"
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

// aclOpenInTree opens the file a recursive state walked to, for its ACL
// to be read and set through the descriptor rather than through its
// name (finding 66, DIVERGENCE 5.888.1).
//
// Resolution goes through os.Root, which refuses any step, symbolic link
// or `..`, that leaves the state's tree -- measured: a link to
// /etc/hosts placed in the tree is refused with "path escapes from
// parent". O_NOFOLLOW makes a link in the last place the link itself,
// which is refused below as not a directory or regular file. A link on
// the way that stays inside the tree is followed (measured: dlink/x
// opened d/x); that lands the state's own entry on another file the same
// state covers, which is not a privilege anybody gains.
//
// A hard link is not something resolution can see, so the opened file is
// checked instead: a regular file with a second name may be a root file
// linked into the tree, which FreeBSD lets any account do by default
// (security.bsd.hardlink_check_uid=0). Checked on the descriptor, so it
// is the file that will be changed. It is not airtight: an account that
// made such a link before the open and removes it between the open and
// this check leaves a file with one name -- the root file's own -- and
// nothing on the descriptor tells the two apart. That window is two
// syscalls long, where the name-based check left a whole tool run.
//
// Only a directory or a regular file is accepted. Setting an ACL needs a
// descriptor opened for reading (__acl_set_fd on an O_PATH one fails
// with EBADF, measured), and opening a device or a socket for reading is
// not something a state should do to a file it walked to.
func aclOpenInTree(root *os.Root, rel string) (*os.File, error) {
	pathOnly, err := root.OpenFile(rel, aclOPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer pathOnly.Close()
	info, err := pathOnly.Stat()
	if err != nil {
		return nil, err
	}
	switch {
	case info.IsDir():
	case info.Mode().IsRegular():
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
			return nil, fmt.Errorf("it has %d names, so it may be another file linked into the tree "+
				"by an account that can write there; remove the extra name", st.Nlink)
		}
	default:
		return nil, fmt.Errorf("it is a %s; a recursive ACL state sets ACLs on directories and regular files only",
			aclFileKind(info.Mode()))
	}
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

func aclFileKind(mode os.FileMode) string {
	switch {
	case mode&os.ModeSymlink != 0:
		return "symbolic link"
	case mode&os.ModeNamedPipe != 0:
		return "named pipe"
	case mode&os.ModeSocket != 0:
		return "socket"
	case mode&os.ModeDevice != 0:
		return "device"
	}
	return "special file"
}

// _PC_ACL_NFS4, from /usr/include/sys/unistd.h: fpathconf answers 1 on
// a filesystem whose ACLs are NFSv4 (measured: ZFS 1; devfs 0).
const aclPCNFSv4 = 64

// aclReadNFSv4FD reads an open file's NFSv4 ACL. isNFSv4 is false, with
// no error, when the file's filesystem does not keep NFSv4 ACLs (UFS
// keeps POSIX.1e by default; ZFS has only NFSv4), so the caller can fall
// back to the path it had before descriptors.
//
// The family is asked of fpathconf rather than read off an EINVAL from
// __acl_get_fd, which is what this first did: the kernel gives EINVAL
// for a buffer whose acl_maxcnt is unset too, and this code once left it
// unset, so every ZFS file read as "not NFSv4" and quietly went the old
// way. A filesystem's family is not something an error should decide.
func aclReadNFSv4FD(f *os.File) (entries []aclEntry, isNFSv4 bool, err error) {
	answer, _, errno := syscall.Syscall(syscall.SYS_FPATHCONF, f.Fd(), aclPCNFSv4, 0)
	if errno != 0 {
		return nil, false, fmt.Errorf("its filesystem's ACL family could not be asked: %w", errno)
	}
	if answer != 1 {
		return nil, false, nil
	}
	buf := make([]byte, aclStructSize)
	binary.NativeEndian.PutUint32(buf[0:4], aclStructMaxEntries)
	_, _, errno = syscall.Syscall(syscall.SYS___ACL_GET_FD, f.Fd(), aclTypeNFSv4, uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return nil, false, fmt.Errorf("its ACL could not be read: %w", errno)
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
	_, _, errno := syscall.Syscall(syscall.SYS___ACL_SET_FD, f.Fd(), aclTypeNFSv4, uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return fmt.Errorf("its ACL could not be set: %w", errno)
	}
	return nil
}

// aclHostNames spells ids the way getfacl does: the account's name when
// it has one, and the number otherwise.
var aclHostNames = aclStructNames{
	userName: func(id uint32) string {
		s := strconv.FormatUint(uint64(id), 10)
		if u, err := user.LookupId(s); err == nil {
			return u.Username
		}
		return s
	},
	groupName: func(id uint32) string {
		s := strconv.FormatUint(uint64(id), 10)
		if g, err := user.LookupGroupId(s); err == nil {
			return g.Name
		}
		return s
	},
	userID: func(name string) (uint32, error) {
		u, err := lookupUser(name)
		if err != nil {
			return 0, err
		}
		id, err := strconv.ParseUint(u.Uid, 10, 32)
		return uint32(id), err
	},
	groupID: func(name string) (uint32, error) {
		g, err := lookupGroup(name)
		if err != nil {
			return 0, err
		}
		id, err := strconv.ParseUint(g.Gid, 10, 32)
		return uint32(id), err
	},
}

// aclStateApplyByDescriptor carries out one recursive state's names on
// one walked path through a descriptor opened beneath the state's root,
// deciding with the same plans acl.set and acl.remove use and writing
// the ACL once. handled is false where this does not apply -- a default
// ACL, which NFSv4 has none of and acl.set refuses in its own words, or a
// filesystem whose ACLs are POSIX.1e -- and the caller then goes the way
// it went before descriptors.
func aclStateApplyByDescriptor(c *exec.Context, tree *os.Root, root, target string, req aclStateRequest, changes *value.Map) (handled bool, err error) {
	if req.isDefault {
		return false, nil
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return true, err
	}
	f, err := aclOpenInTree(tree, rel)
	if err != nil {
		return true, err
	}
	defer f.Close()
	entries, isNFSv4, err := aclReadNFSv4FD(f)
	if err != nil || !isNFSv4 {
		return isNFSv4 || err != nil, err
	}
	changed := false
	for _, name := range req.names {
		var plan aclNFSv4Plan
		if req.remove {
			plan, _, err = planNFSv4Remove(target, entries, req.tag, name, "")
		} else {
			plan, err = planNFSv4Set(target, entries, req.tag, name, req.perms, "", "allow")
		}
		if err != nil {
			return true, err
		}
		if !plan.changed {
			continue
		}
		changed = true
		entries = plan.next
		aclMergeChange(changes, target, plan.change)
	}
	if !changed || c.Test {
		return true, nil
	}
	return true, aclWriteNFSv4FD(f, entries)
}
