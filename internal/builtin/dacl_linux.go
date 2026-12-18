package builtin

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

// dirACL reads path's POSIX access list from the xattr the kernel keeps it
// in: a four-byte version, then eight bytes an entry. A file system without
// one has no list, and the mode is the whole answer.
func dirACL(path string) ([]daclEntry, bool, error) {
	buf := make([]byte, 4+8*256)
	n, err := syscall.Getxattr(path, "system.posix_acl_access", buf)
	if errors.Is(err, syscall.ENODATA) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return parseLinuxACL(buf[:n])
}

func parseLinuxACL(b []byte) ([]daclEntry, bool, error) {
	if len(b) < 4 || binary.LittleEndian.Uint32(b) != 2 || (len(b)-4)%8 != 0 {
		return nil, false, fmt.Errorf("an access list of %d bytes in a form this does not read", len(b))
	}
	var out []daclEntry
	for b = b[4:]; len(b) > 0; b = b[8:] {
		out = append(out, daclEntry{
			tag:  uint32(binary.LittleEndian.Uint16(b)),
			perm: uint32(binary.LittleEndian.Uint16(b[2:])),
			id:   binary.LittleEndian.Uint32(b[4:]),
		})
	}
	return out, false, nil
}
