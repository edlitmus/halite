package builtin

import (
	"encoding/binary"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// capturedNFSv4Struct is what __acl_get_fd(ACL_TYPE_NFS4) returned for
// a directory on beastie (FreeBSD 15.2, ZFS, 2026-12-21) after
// `setfacl -m user:nobody:rwx:fd:deny,group:wheel:rR::allow`, and
// capturedNFSv4Getfacl is what getfacl printed for the same directory
// straight afterwards. Both were taken from the machine, not written.
var capturedNFSv4Struct = [][5]uint32{
	// tag, id, perm, type, flags
	{0x2, 65534, 0x19, 0x200, 0x3},
	{0x8, 0, 0x48, 0x100, 0x0},
	{0x1, 0xffffffff, 0xf6f9, 0x100, 0x0},
	{0x4, 0xffffffff, 0x9249, 0x100, 0x0},
	{0x40, 0xffffffff, 0x9249, 0x100, 0x0},
}

const capturedNFSv4Getfacl = `# file: d
# owner: ed
# group: wheel
       user:nobody:rwx-----------:fd-----:deny
       group:wheel:r-------R-----:-------:allow
            owner@:rwxp--aARWcCos:-------:allow
            group@:r-x---a-R-c--s:-------:allow
         everyone@:r-x---a-R-c--s:-------:allow
`

var capturedNFSv4Names = aclStructNames{
	userName:  func(id uint32) string { return map[uint32]string{65534: "nobody"}[id] },
	groupName: func(id uint32) string { return map[uint32]string{0: "wheel"}[id] },
	userID: func(name string) (uint32, error) {
		if name == "nobody" {
			return 65534, nil
		}
		return 0, fmt.Errorf("user %q does not exist on this node", name)
	},
	groupID: func(name string) (uint32, error) {
		if name == "wheel" {
			return 0, nil
		}
		return 0, fmt.Errorf("group %q does not exist on this node", name)
	},
}

func capturedStructBytes(t *testing.T, rows [][5]uint32) []byte {
	t.Helper()
	buf := make([]byte, aclStructSize)
	binary.NativeEndian.PutUint32(buf[0:4], aclStructMaxEntries)
	binary.NativeEndian.PutUint32(buf[4:8], uint32(len(rows)))
	for i, row := range rows {
		raw := buf[aclStructHeader+i*aclStructEntrySize:]
		binary.NativeEndian.PutUint32(raw[0:4], row[0])
		binary.NativeEndian.PutUint32(raw[4:8], row[1])
		binary.NativeEndian.PutUint32(raw[8:12], row[2])
		binary.NativeEndian.PutUint16(raw[12:14], uint16(row[3]))
		binary.NativeEndian.PutUint16(raw[14:16], uint16(row[4]))
	}
	return buf
}

func TestADecodedKernelACLReadsAsGetfaclPrintedIt(t *testing.T) {
	_, _, want, err := parseACLOutput(capturedNFSv4Getfacl)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeNFSv4ACL(capturedStructBytes(t, capturedNFSv4Struct), capturedNFSv4Names)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decoded\n%+v\ngetfacl printed\n%+v", got, want)
	}
}

func TestEncodingGetfaclsEntriesGivesTheKernelsBytesBack(t *testing.T) {
	_, _, entries, err := parseACLOutput(capturedNFSv4Getfacl)
	if err != nil {
		t.Fatal(err)
	}
	got, err := encodeNFSv4ACL(entries, capturedNFSv4Names)
	if err != nil {
		t.Fatal(err)
	}
	if want := capturedStructBytes(t, capturedNFSv4Struct); !reflect.DeepEqual(got, want) {
		t.Fatal("the encoded struct acl differs from the one the kernel returned")
	}
}

// Writing an ACL back means writing every entry that was read; an entry
// the codec cannot spell must stop the write, not vanish from it.
func TestAKernelEntryWithNoGetfaclSpellingIsRefused(t *testing.T) {
	cases := map[string][5]uint32{
		"audit entry":         {0x2, 65534, 0x8, 0x400, 0},
		"successful_access":   {0x2, 65534, 0x8, 0x100, 0x10},
		"unknown perm bit":    {0x1, 0xffffffff, 0x10000, 0x100, 0},
		"POSIX.1e mask entry": {0x10, 0xffffffff, 0x4, 0x100, 0},
	}
	for name, row := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := decodeNFSv4ACL(capturedStructBytes(t, [][5]uint32{row}), capturedNFSv4Names)
			if err == nil {
				t.Fatal("decoded an entry it cannot write back")
			}
		})
	}
}

func TestEncodingRefusesANameThisNodeDoesNotHave(t *testing.T) {
	entries := []aclEntry{{tag: "user", qualifier: "ghost", permissions: "r-------------", flags: "-------", typ: "allow"}}
	_, err := encodeNFSv4ACL(entries, capturedNFSv4Names)
	if err == nil || !strings.Contains(err.Error(), "ghost") {
		t.Fatalf("want a refusal naming ghost, got %v", err)
	}
}

// capturedPOSIXDefault is what __acl_get_fd(ACL_TYPE_DEFAULT) returned
// for a directory on a UFS memory disk mounted with `acls` on beastie
// (FreeBSD 15.2, 2026-12-21), after `setfacl -d -m
// u::rwx,g::r-x,o::---,group:operator:rw`, and capturedPOSIXGetfacl is
// what `getfacl -d` printed for it straight afterwards.
var capturedPOSIXDefault = [][5]uint32{
	{0x1, 0xffffffff, 0x7, 0, 0},
	{0x4, 0xffffffff, 0x5, 0, 0},
	{0x8, 5, 0x6, 0, 0},
	{0x10, 0xffffffff, 0x7, 0, 0},
	{0x20, 0xffffffff, 0x0, 0, 0},
}

const capturedPOSIXGetfacl = `# file: ../ufs/d
# owner: ed
# group: wheel
user::rwx
group::r-x
group:operator:rw-
mask::rwx
other::---
`

var capturedPOSIXNames = aclStructNames{
	userName:  capturedNFSv4Names.userName,
	groupName: func(id uint32) string { return map[uint32]string{0: "wheel", 5: "operator"}[id] },
	userID:    capturedNFSv4Names.userID,
	groupID: func(name string) (uint32, error) {
		if id, ok := map[string]uint32{"wheel": 0, "operator": 5}[name]; ok {
			return id, nil
		}
		return 0, fmt.Errorf("group %q does not exist on this node", name)
	},
}

func TestADecodedPOSIXACLReadsAsGetfaclPrintedIt(t *testing.T) {
	_, _, want, err := parseACLOutput(capturedPOSIXGetfacl)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodePOSIXACL(capturedStructBytes(t, capturedPOSIXDefault), capturedPOSIXNames)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decoded\n%+v\ngetfacl printed\n%+v", got, want)
	}
}

// The encoder sorts as libc does before acl_set_fd, so entries given in
// any order come out in the kernel's.
func TestEncodingPOSIXEntriesInAnyOrderGivesTheKernelsBytesBack(t *testing.T) {
	_, _, entries, err := parseACLOutput(capturedPOSIXGetfacl)
	if err != nil {
		t.Fatal(err)
	}
	reversed := make([]aclEntry, len(entries))
	for i, e := range entries {
		reversed[len(entries)-1-i] = e
	}
	got, err := encodePOSIXACL(reversed, capturedPOSIXNames)
	if err != nil {
		t.Fatal(err)
	}
	if want := capturedStructBytes(t, capturedPOSIXDefault); !reflect.DeepEqual(got, want) {
		t.Fatal("the encoded struct acl differs from the one the kernel returned")
	}
}

func TestAPOSIXEntryWithNFSv4FieldsOrTagsIsRefused(t *testing.T) {
	for name, row := range map[string][5]uint32{
		"allow type":     {0x1, 0xffffffff, 0x7, 0x100, 0},
		"inherit flag":   {0x1, 0xffffffff, 0x7, 0, 0x1},
		"everyone@ tag":  {0x40, 0xffffffff, 0x7, 0, 0},
		"NFSv4 perm bit": {0x1, 0xffffffff, 0x8, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodePOSIXACL(capturedStructBytes(t, [][5]uint32{row}), capturedPOSIXNames); err == nil {
				t.Fatal("decoded an entry that is not POSIX.1e")
			}
		})
	}
}
