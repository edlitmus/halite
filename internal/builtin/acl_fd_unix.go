//go:build freebsd || linux

package builtin

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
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
// (security.bsd.hardlink_check_uid=0), and Linux too where
// fs.protected_hardlinks is 0 (it is 1 on Ubuntu 24.04, measured, but it
// is a setting, not a property of Linux). Checked on the descriptor, so it
// is the file that will be changed. It is not airtight: an account that
// made such a link before the open and removes it between the open and
// this check leaves a file with one name -- the root file's own -- and
// nothing on the descriptor tells the two apart. That window is two
// syscalls long, where the name-based check left a whole tool run.
//
// Only a directory or a regular file is accepted. Setting an ACL needs a
// descriptor opened for reading (__acl_set_fd on an O_PATH one fails
// with EBADF, and so do Linux's fgetxattr and fsetxattr, all measured),
// and opening a device or a socket for reading is not something a state
// should do to a file it walked to. aclReopen, one per platform, turns
// the O_PATH descriptor into that readable one without resolving any
// name again.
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
	aclBeforeReopen()
	return aclReopen(pathOnly)
}

// aclBeforeReopen is the moment between the O_PATH open and the reopen:
// the name has been resolved once and must not be again. A test replaces
// it to swap the name there.
var aclBeforeReopen = func() {}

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
