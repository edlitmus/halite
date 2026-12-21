package builtin

import (
	"encoding/binary"
	"fmt"
	"os"
)

// Linux keeps a POSIX.1e ACL in an extended attribute,
// system.posix_acl_access or, on a directory, system.posix_acl_default,
// and fgetxattr and fsetxattr read and write it through a descriptor.
// The value is a little-endian version, 2, then eight bytes an entry:
// tag (u16), permissions (u16), id (u32), with 0xffffffff where the
// entry names nobody. Measured on Ubuntu 24.04 (kernel 6.18, ext4) by
// reading back what setfacl wrote; see the captured values in the tests.
// The tags and bits are FreeBSD's POSIX.1e ones, which is why this shares
// posixEntriesFromRaws with the struct acl codec.
//
// Decoded here rather than in a linux-only file so that every CI platform
// tests the translation, as with the FreeBSD codec.
const (
	aclXattrAccess  = "system.posix_acl_access"
	aclXattrDefault = "system.posix_acl_default"

	aclXattrVersion   = 2
	aclXattrHeader    = 4
	aclXattrEntrySize = 2 + 2 + 4
)

func decodePOSIXXattr(buf []byte, names aclStructNames) ([]aclEntry, error) {
	if len(buf) < aclXattrHeader || (len(buf)-aclXattrHeader)%aclXattrEntrySize != 0 {
		return nil, fmt.Errorf("a POSIX ACL attribute of %d bytes is not a version header and whole entries", len(buf))
	}
	if version := binary.LittleEndian.Uint32(buf); version != aclXattrVersion {
		return nil, fmt.Errorf("a POSIX ACL attribute is version %d, not the %d this build reads", version, aclXattrVersion)
	}
	raws := make([]aclRawEntry, 0, (len(buf)-aclXattrHeader)/aclXattrEntrySize)
	for raw := buf[aclXattrHeader:]; len(raw) > 0; raw = raw[aclXattrEntrySize:] {
		raws = append(raws, aclRawEntry{
			tag:  uint32(binary.LittleEndian.Uint16(raw[0:2])),
			perm: uint32(binary.LittleEndian.Uint16(raw[2:4])),
			id:   binary.LittleEndian.Uint32(raw[4:8]),
		})
	}
	return posixEntriesFromRaws(raws, names)
}

// encodePOSIXXattr is decodePOSIXXattr's inverse, sorted as the kernel
// demands. No entries encodes to the header alone.
func encodePOSIXXattr(entries []aclEntry, names aclStructNames) ([]byte, error) {
	raws, err := posixRawsFromEntries(entries, names)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, aclXattrHeader, aclXattrHeader+len(raws)*aclXattrEntrySize)
	binary.LittleEndian.PutUint32(buf, aclXattrVersion)
	for _, r := range raws {
		buf = binary.LittleEndian.AppendUint16(buf, uint16(r.tag))
		buf = binary.LittleEndian.AppendUint16(buf, uint16(r.perm))
		buf = binary.LittleEndian.AppendUint32(buf, r.id)
	}
	return buf, nil
}

// posixACLFromMode is the access ACL a file without the attribute has.
// Linux stores an ACL of only the three required entries as the mode
// and no attribute at all -- measured: writing one removed the
// attribute and set the mode, and reading it back gave ENODATA -- so
// the attribute's absence means these three, which is what getfacl
// prints for such a file.
func posixACLFromMode(mode os.FileMode) []aclEntry {
	perm := mode.Perm()
	columns := func(bits os.FileMode) string {
		out := []byte("---")
		for i, bit := range []os.FileMode{4, 2, 1} {
			if bits&bit != 0 {
				out[i] = posixPermLetters[i]
			}
		}
		return string(out)
	}
	return []aclEntry{
		{tag: "user", permissions: columns(perm >> 6 & 7)},
		{tag: "group", permissions: columns(perm >> 3 & 7)},
		{tag: "other", permissions: columns(perm & 7)},
	}
}
