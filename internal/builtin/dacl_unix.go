//go:build unix

package builtin

import "fmt"

// daclEntry is one entry of a directory's access list, in the shape both
// FreeBSD's struct acl_entry and Linux's xattr hold it.
type daclEntry struct {
	tag, id, perm uint32
	kind, flags   uint16
}

// The values are FreeBSD's <sys/acl.h>; Linux's posix_acl_xattr.h uses the
// same tags and the same write bit.
const (
	daclUserObj      = 0x01
	daclUser         = 0x02
	daclGroupObj     = 0x04
	daclGroup        = 0x08
	daclMask         = 0x10
	daclOther        = 0x20
	daclEveryone     = 0x40
	daclPosixWrite   = 0x0002
	daclAllow        = 0x0100
	daclInheritOnly  = 0x0008
	daclNFS4Changing = 0x10 | 0x20 | 0x100 | 0x2000 | 0x4000 // add file, add subdirectory, delete child, write ACL, write owner
)

// daclWriter names an entry of a directory's access list that lets an
// account other than its owner, root or group 0 change what the directory
// holds, or is "" when none does.
//
// componentUnsafe judged a directory by its mode alone, and an access list
// grants what the mode does not show: on ZFS an NFSv4 entry is not
// reflected in the mode at all, and under POSIX.1e a named user's write is
// shown only as the group's bits, which componentUnsafe forgives when the
// group is 0. An account so named could swap a directory's entry between
// the check and the write (finding 125 of the 2026-12-10 audit, DIVERGENCE
// 5.970). Deny entries are not weighed against allows: that would refuse
// less, and nothing here needs to refuse less.
func daclWriter(entries []daclEntry, nfs4 bool, gid uint32) string {
	mask := ^uint32(0)
	if !nfs4 {
		for _, e := range entries {
			if e.tag == daclMask {
				mask = e.perm
			}
		}
	}
	for _, e := range entries {
		if nfs4 {
			if e.kind != daclAllow || e.flags&daclInheritOnly != 0 || e.perm&daclNFS4Changing == 0 {
				continue
			}
		} else {
			perm := e.perm
			if e.tag == daclUser || e.tag == daclGroupObj || e.tag == daclGroup {
				perm &= mask
			}
			if perm&daclPosixWrite == 0 {
				continue
			}
		}
		switch e.tag {
		case daclUserObj, daclMask:
		case daclUser:
			if !linkTrusted("", e.id) {
				return fmt.Sprintf("uid %d", e.id)
			}
		case daclGroupObj:
			if gid != 0 {
				return fmt.Sprintf("its group, gid %d,", gid)
			}
		case daclGroup:
			if e.id != 0 {
				return fmt.Sprintf("gid %d", e.id)
			}
		case daclOther, daclEveryone:
			return "every account"
		default:
			return fmt.Sprintf("an entry of kind %#x", e.tag)
		}
	}
	return ""
}
