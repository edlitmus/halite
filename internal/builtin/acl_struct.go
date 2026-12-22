package builtin

import (
	"encoding/binary"
	"fmt"
	"sort"
)

// FreeBSD's `struct acl` (/usr/include/sys/acl.h), which __acl_get_fd
// and __acl_set_fd copy in and out: two unsigned ints (the entry
// capacity and count), four spare ints, then ACL_MAX_ENTRIES entries of
// tag, id and permissions (uint32 each) and entry type and flags
// (uint16 each). 4088 bytes, measured with unsafe.Sizeof against a
// buffer the kernel filled on beastie (FreeBSD 15.2) -- not taken from
// the header alone. Both families use it: NFSv4 on ZFS, and POSIX.1e on
// UFS, where type and flags are 0 (measured on a UFS memory disk
// mounted with `acls`).
//
// It is encoded here as bytes rather than as a Go struct so that the
// translation to and from getfacl's spelling is plain code that every
// CI platform tests, and only the two syscalls are FreeBSD's.
const (
	aclStructMaxEntries = 254
	aclStructHeader     = 4 + 4 + 4*4
	aclStructEntrySize  = 4 + 4 + 4 + 2 + 2
	aclStructSize       = aclStructHeader + aclStructMaxEntries*aclStructEntrySize

	aclTypeAccess  = 2 // ACL_TYPE_ACCESS
	aclTypeDefault = 3 // ACL_TYPE_DEFAULT
	aclTypeNFSv4   = 4 // ACL_TYPE_NFS4

	aclTagOwner    = 0x01 // ACL_USER_OBJ: getfacl's owner@, or POSIX.1e's user::
	aclTagUser     = 0x02 // ACL_USER
	aclTagGroupObj = 0x04 // ACL_GROUP_OBJ: group@, or group::
	aclTagGroup    = 0x08 // ACL_GROUP
	aclTagMask     = 0x10 // ACL_MASK, POSIX.1e only
	aclTagOther    = 0x20 // ACL_OTHER, POSIX.1e only
	aclTagEveryone = 0x40 // ACL_EVERYONE, NFSv4 only

	aclEntryAllow = 0x0100
	aclEntryDeny  = 0x0200

	aclUndefinedID = 0xffffffff
)

// nfsv4PermBits holds the kernel's bit for each of nfsv4PermLetters'
// columns, in the same order. Read off one captured file: owner@'s
// 0xf6f8 is the `rw-p--aARWcCos` getfacl printed for it, and
// user:nobody's 0x19 the `rwx` setfacl was given.
var nfsv4PermBits = []uint32{
	0x0008, // r ACL_READ_DATA
	0x0010, // w ACL_WRITE_DATA
	0x0001, // x ACL_EXECUTE
	0x0020, // p ACL_APPEND_DATA
	0x0100, // D ACL_DELETE_CHILD
	0x0800, // d ACL_DELETE
	0x0200, // a ACL_READ_ATTRIBUTES
	0x0400, // A ACL_WRITE_ATTRIBUTES
	0x0040, // R ACL_READ_NAMED_ATTRS
	0x0080, // W ACL_WRITE_NAMED_ATTRS
	0x1000, // c ACL_READ_ACL
	0x2000, // C ACL_WRITE_ACL
	0x4000, // o ACL_WRITE_OWNER
	0x8000, // s ACL_SYNCHRONIZE
}

// posixPermLetters and posixPermBits are POSIX.1e's three columns:
// ACL_READ, ACL_WRITE and ACL_EXECUTE.
var (
	posixPermLetters = []byte("rwx")
	posixPermBits    = []uint32{0x4, 0x2, 0x1}
)

// nfsv4FlagBits matches nfsv4FlagLetters. The two columns that letter
// table leaves 0 are ACL_ENTRY_SUCCESSFUL_ACCESS and _FAILED_ACCESS,
// which only an audit or alarm entry carries; an entry holding either
// is refused by decoding instead, since getfacl's spelling as this
// package reads it has nowhere to keep them and writing the ACL back
// would drop them.
var nfsv4FlagBits = []uint16{0x01, 0x02, 0x08, 0x04, 0, 0, 0x80}

// aclStructNames turns an entry's numeric id into the name getfacl
// prints, and back. Passed in so the codec stays free of the account
// database and its tests need no particular users.
type aclStructNames struct {
	userName, groupName func(id uint32) string
	userID, groupID     func(name string) (uint32, error)
}

// aclRawEntry is one entry of a struct acl as the kernel holds it.
type aclRawEntry struct {
	tag, id, perm uint32
	typ, flags    uint16
}

func readACLStruct(buf []byte) ([]aclRawEntry, error) {
	if len(buf) != aclStructSize {
		return nil, fmt.Errorf("an ACL buffer is %d bytes, not the %d of FreeBSD's struct acl", len(buf), aclStructSize)
	}
	count := binary.NativeEndian.Uint32(buf[4:8])
	if count > aclStructMaxEntries {
		return nil, fmt.Errorf("the kernel reported %d ACL entries, more than the %d struct acl holds", count, aclStructMaxEntries)
	}
	raws := make([]aclRawEntry, count)
	for i := range raws {
		raw := buf[aclStructHeader+i*aclStructEntrySize:]
		raws[i] = aclRawEntry{
			tag:   binary.NativeEndian.Uint32(raw[0:4]),
			id:    binary.NativeEndian.Uint32(raw[4:8]),
			perm:  binary.NativeEndian.Uint32(raw[8:12]),
			typ:   binary.NativeEndian.Uint16(raw[12:14]),
			flags: binary.NativeEndian.Uint16(raw[14:16]),
		}
	}
	return raws, nil
}

func writeACLStruct(raws []aclRawEntry) ([]byte, error) {
	if len(raws) > aclStructMaxEntries {
		return nil, fmt.Errorf("%d ACL entries do not fit the %d struct acl holds", len(raws), aclStructMaxEntries)
	}
	buf := make([]byte, aclStructSize)
	binary.NativeEndian.PutUint32(buf[0:4], aclStructMaxEntries)
	binary.NativeEndian.PutUint32(buf[4:8], uint32(len(raws)))
	for i, r := range raws {
		raw := buf[aclStructHeader+i*aclStructEntrySize:]
		binary.NativeEndian.PutUint32(raw[0:4], r.tag)
		binary.NativeEndian.PutUint32(raw[4:8], r.id)
		binary.NativeEndian.PutUint32(raw[8:12], r.perm)
		binary.NativeEndian.PutUint16(raw[12:14], r.typ)
		binary.NativeEndian.PutUint16(raw[14:16], r.flags)
	}
	return buf, nil
}

// decodeNFSv4ACL reads a `struct acl` the kernel filled into entries
// spelled exactly as getfacl prints them, so that everything downstream
// -- findACLEntry, the comparison against a caller's canonical
// permissions -- treats them as it treats a parsed getfacl run.
func decodeNFSv4ACL(buf []byte, names aclStructNames) ([]aclEntry, error) {
	raws, err := readACLStruct(buf)
	if err != nil {
		return nil, err
	}
	entries := make([]aclEntry, 0, len(raws))
	for i, r := range raws {
		var entry aclEntry
		switch r.tag {
		case aclTagOwner:
			entry.tag = "owner@"
		case aclTagGroupObj:
			entry.tag = "group@"
		case aclTagEveryone:
			entry.tag = "everyone@"
		case aclTagUser:
			entry.tag, entry.qualifier = "user", names.userName(r.id)
		case aclTagGroup:
			entry.tag, entry.qualifier = "group", names.groupName(r.id)
		default:
			return nil, fmt.Errorf("ACL entry %d has tag %#x, which is not an NFSv4 entry this build reads", i, r.tag)
		}
		switch r.typ {
		case aclEntryAllow:
			entry.typ = "allow"
		case aclEntryDeny:
			entry.typ = "deny"
		default:
			return nil, fmt.Errorf("ACL entry %d is of type %#x; only allow and deny entries are read, "+
				"and writing this ACL back would lose it", i, r.typ)
		}
		if entry.permissions, err = aclBitsToColumns(r.perm, nfsv4PermLetters, nfsv4PermBits); err != nil {
			return nil, fmt.Errorf("ACL entry %d: %w", i, err)
		}
		if entry.flags, err = aclFlagsToColumns(r.flags); err != nil {
			return nil, fmt.Errorf("ACL entry %d: %w", i, err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// encodeNFSv4ACL is decodeNFSv4ACL's inverse, for __acl_set_fd. It takes
// entries in getfacl's column spelling, the only spelling an entry has
// once it has been through decodeNFSv4ACL or canonicalPerms.
func encodeNFSv4ACL(entries []aclEntry, names aclStructNames) ([]byte, error) {
	raws := make([]aclRawEntry, 0, len(entries))
	for _, entry := range entries {
		r := aclRawEntry{id: aclUndefinedID}
		var err error
		switch entry.tag {
		case "owner@":
			r.tag = aclTagOwner
		case "group@":
			r.tag = aclTagGroupObj
		case "everyone@":
			r.tag = aclTagEveryone
		case "user":
			r.tag = aclTagUser
			r.id, err = names.userID(entry.qualifier)
		case "group":
			r.tag = aclTagGroup
			r.id, err = names.groupID(entry.qualifier)
		default:
			return nil, fmt.Errorf("%q is not an NFSv4 ACL tag", entry.tag)
		}
		if err != nil {
			return nil, err
		}
		switch entry.typ {
		case "allow":
			r.typ = aclEntryAllow
		case "deny":
			r.typ = aclEntryDeny
		default:
			return nil, fmt.Errorf("%q is not an NFSv4 entry type", entry.typ)
		}
		if r.perm, err = aclColumnsToBits(entry.permissions, nfsv4PermLetters, nfsv4PermBits); err != nil {
			return nil, err
		}
		if r.flags, err = aclColumnsToFlags(entry.flags); err != nil {
			return nil, err
		}
		raws = append(raws, r)
	}
	return writeACLStruct(raws)
}

// decodePOSIXACL reads a POSIX.1e `struct acl` -- an access ACL, or a
// directory's default one -- into entries as getfacl prints them:
// `user::rw-`, `user:nobody:rwx`, `mask::rwx` and so on, with no flags
// and no type.
func decodePOSIXACL(buf []byte, names aclStructNames) ([]aclEntry, error) {
	raws, err := readACLStruct(buf)
	if err != nil {
		return nil, err
	}
	return posixEntriesFromRaws(raws, names)
}

// posixEntriesFromRaws is the half of decoding that FreeBSD's struct acl
// and Linux's system.posix_acl_* attribute share: the two kernels use the
// same tag numbers and the same three permission bits (measured on each,
// against getfacl), and differ only in how the entries are laid out.
func posixEntriesFromRaws(raws []aclRawEntry, names aclStructNames) ([]aclEntry, error) {
	var err error
	entries := make([]aclEntry, 0, len(raws))
	for i, r := range raws {
		if r.typ != 0 || r.flags != 0 {
			return nil, fmt.Errorf("POSIX.1e ACL entry %d carries an NFSv4 type %#x or flags %#x", i, r.typ, r.flags)
		}
		var entry aclEntry
		switch r.tag {
		case aclTagOwner:
			entry.tag = "user"
		case aclTagUser:
			entry.tag, entry.qualifier = "user", names.userName(r.id)
		case aclTagGroupObj:
			entry.tag = "group"
		case aclTagGroup:
			entry.tag, entry.qualifier = "group", names.groupName(r.id)
		case aclTagMask:
			entry.tag = "mask"
		case aclTagOther:
			entry.tag = "other"
		default:
			return nil, fmt.Errorf("ACL entry %d has tag %#x, which is not a POSIX.1e entry this build reads", i, r.tag)
		}
		if entry.permissions, err = aclBitsToColumns(r.perm, posixPermLetters, posixPermBits); err != nil {
			return nil, fmt.Errorf("ACL entry %d: %w", i, err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// encodePOSIXACL is decodePOSIXACL's inverse. The entries come out
// sorted by tag and then id, which is what libc's _posix1e_acl_sort does
// to every POSIX.1e ACL before acl_set_fd hands it to the kernel
// (lib/libc/posix1e/acl_set.c), so the order is the one setfacl leaves.
//
// An empty qualifier names the owner or the owning group, as getfacl
// spells `user::` and `group::`.
func encodePOSIXACL(entries []aclEntry, names aclStructNames) ([]byte, error) {
	raws, err := posixRawsFromEntries(entries, names)
	if err != nil {
		return nil, err
	}
	return writeACLStruct(raws)
}

// posixRawsFromEntries is encoding's shared half. Linux needs the same
// order: its kernel refuses an attribute whose entries are out of it
// with EINVAL (measured on Ubuntu 24.04, kernel 6.18), where FreeBSD's
// libc sorts before the kernel sees them.
func posixRawsFromEntries(entries []aclEntry, names aclStructNames) ([]aclRawEntry, error) {
	raws := make([]aclRawEntry, 0, len(entries))
	for _, entry := range entries {
		r := aclRawEntry{id: aclUndefinedID}
		var err error
		switch {
		case entry.tag == "user" && entry.qualifier == "":
			r.tag = aclTagOwner
		case entry.tag == "user":
			r.tag = aclTagUser
			r.id, err = names.userID(entry.qualifier)
		case entry.tag == "group" && entry.qualifier == "":
			r.tag = aclTagGroupObj
		case entry.tag == "group":
			r.tag = aclTagGroup
			r.id, err = names.groupID(entry.qualifier)
		case entry.tag == "mask" && entry.qualifier == "":
			r.tag = aclTagMask
		case entry.tag == "other" && entry.qualifier == "":
			r.tag = aclTagOther
		default:
			return nil, fmt.Errorf("%s:%s is not a POSIX.1e ACL entry", entry.tag, entry.qualifier)
		}
		if err != nil {
			return nil, err
		}
		if r.perm, err = aclColumnsToBits(entry.permissions, posixPermLetters, posixPermBits); err != nil {
			return nil, err
		}
		raws = append(raws, r)
	}
	sort.SliceStable(raws, func(i, j int) bool {
		if raws[i].tag != raws[j].tag {
			return raws[i].tag < raws[j].tag
		}
		return raws[i].id < raws[j].id
	})
	return raws, nil
}

func aclBitsToColumns(bits uint32, letters []byte, table []uint32) (string, error) {
	out := make([]byte, len(letters))
	var known uint32
	for i, bit := range table {
		known |= bit
		out[i] = '-'
		if bits&bit != 0 {
			out[i] = letters[i]
		}
	}
	if extra := bits &^ known; extra != 0 {
		return "", fmt.Errorf("permission bits %#x have no column in getfacl's spelling", extra)
	}
	return string(out), nil
}

func aclColumnsToBits(columns string, letters []byte, table []uint32) (uint32, error) {
	if len(columns) != len(letters) {
		return 0, fmt.Errorf("%q is not getfacl's %d-column permission field", columns, len(letters))
	}
	var bits uint32
	for i := range columns {
		switch columns[i] {
		case '-':
		case letters[i]:
			bits |= table[i]
		default:
			return 0, fmt.Errorf("%q is not getfacl's permission field: column %d holds %q", columns, i, columns[i])
		}
	}
	return bits, nil
}

func aclFlagsToColumns(bits uint16) (string, error) {
	out := make([]byte, len(nfsv4FlagLetters))
	var known uint16
	for i, bit := range nfsv4FlagBits {
		out[i] = '-'
		if bit == 0 {
			continue
		}
		known |= bit
		if bits&bit != 0 {
			out[i] = nfsv4FlagLetters[i]
		}
	}
	if extra := bits &^ known; extra != 0 {
		return "", fmt.Errorf("flag bits %#x have no column in getfacl's spelling", extra)
	}
	return string(out), nil
}

func aclColumnsToFlags(columns string) (uint16, error) {
	if len(columns) != len(nfsv4FlagLetters) {
		return 0, fmt.Errorf("%q is not getfacl's %d-column flag field", columns, len(nfsv4FlagLetters))
	}
	var bits uint16
	for i := range columns {
		switch {
		case columns[i] == '-':
		case nfsv4FlagBits[i] != 0 && columns[i] == nfsv4FlagLetters[i]:
			bits |= nfsv4FlagBits[i]
		default:
			return 0, fmt.Errorf("%q is not getfacl's flag field: column %d holds %q", columns, i, columns[i])
		}
	}
	return bits, nil
}
