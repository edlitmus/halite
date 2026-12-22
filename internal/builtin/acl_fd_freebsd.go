//go:build freebsd

package builtin

import (
	"encoding/binary"
	"errors"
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
// the ACL once. handled is false where this does not apply -- a
// filesystem that keeps no ACLs, or a default ACL on NFSv4, which has
// none and which acl.set refuses in its own words -- and the caller then
// goes the way it went before descriptors.
func aclStateApplyByDescriptor(c *exec.Context, tree *os.Root, root, target string, req aclStateRequest, changes *value.Map) (handled bool, err error) {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return true, err
	}
	f, err := aclOpenInTree(tree, rel)
	if err != nil {
		return true, err
	}
	defer f.Close()
	family, err := aclFamilyFD(f)
	switch {
	case err != nil:
		return true, err
	case family == aclFamilyNFSv4 && !req.isDefault:
		return true, aclStateApplyNFSv4FD(c, f, target, req, changes)
	case family == aclFamilyPOSIX:
		return true, aclStateApplyPOSIXFD(c, f, target, req, changes)
	}
	return false, nil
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

// aclStateApplyPOSIXFD is the POSIX.1e half: the access ACL, or with a
// default acl_type the directory's default ACL, which a default state
// walks to directories only -- checked again on the descriptor, since
// the walk was by name.
func aclStateApplyPOSIXFD(c *exec.Context, f *os.File, target string, req aclStateRequest, changes *value.Map) error {
	if req.isDefault {
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return errors.New("it is no longer a directory, and only a directory has a default ACL")
		}
	}
	var want string
	if !req.remove {
		var err error
		if want, err = canonicalPOSIXPerms(req.perms); err != nil {
			return err
		}
	}
	access, err := aclReadPOSIXFD(f, false)
	if err != nil {
		return err
	}
	current, which := access, "access"
	if req.isDefault {
		if current, err = aclReadPOSIXFD(f, true); err != nil {
			return err
		}
		which = "default"
	}
	changed := false
	for _, name := range req.names {
		var plan aclPlan
		if req.remove {
			if err := aclValidatePOSIXRemoval(req.tag, name); err != nil {
				return err
			}
			plan = planPOSIXRemove(target, current, which, req.tag, name, req.isDefault)
		} else {
			if err := aclValidatePOSIXEntry(req.tag, name, "", "allow", -1); err != nil {
				return err
			}
			plan = planPOSIXSet(target, current, access, which, req.tag, name, want, req.isDefault)
		}
		if !plan.changed {
			continue
		}
		changed = true
		current = plan.next
		aclMergeChange(changes, target, plan.change)
	}
	if !changed || c.Test {
		return nil
	}
	return aclWritePOSIXFD(f, req.isDefault, current)
}
