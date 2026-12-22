package builtin

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"reflect"
	"testing"
)

// Captured on system76-pc (Ubuntu 24.04, kernel 6.18, ext4, acl 2.3.2)
// as root: `setfacl -m u:nobody:rwx,g:nogroup:r f` then `getfacl f`, and
// `setfacl -d -m u:nobody:rx,g:adm:w d` then `getfacl -d d`, with each
// attribute read through fgetxattr on the same file.
const (
	capturedXattrAccessHex  = "0200000001000600ffffffff02000700feff000004000400ffffffff08000400feff000010000700ffffffff20000000ffffffff"
	capturedXattrDefaultHex = "0200000001000700ffffffff02000500feff000004000500ffffffff080002000400000010000700ffffffff20000000ffffffff"

	capturedXattrAccessGetfacl = `# file: f
# owner: root
# group: root
user::rw-
user:nobody:rwx
group::r--
group:nogroup:r--
mask::rwx
other::---

`
	capturedXattrDefaultGetfacl = `# file: d
# owner: root
# group: root
user::rwx
user:nobody:r-x
group::r-x
group:adm:-w-
mask::rwx
other::---

`
)

var capturedXattrNames = aclStructNames{
	userName:  func(id uint32) string { return map[uint32]string{65534: "nobody"}[id] },
	groupName: func(id uint32) string { return map[uint32]string{4: "adm", 65534: "nogroup"}[id] },
	userID: func(name string) (uint32, error) {
		if name == "nobody" {
			return 65534, nil
		}
		return 0, fmt.Errorf("user %q does not exist on this node", name)
	},
	groupID: func(name string) (uint32, error) {
		if id, ok := map[string]uint32{"adm": 4, "nogroup": 65534}[name]; ok {
			return id, nil
		}
		return 0, fmt.Errorf("group %q does not exist on this node", name)
	},
}

func capturedXattrCases(t *testing.T) []struct {
	name    string
	raw     []byte
	getfacl string
} {
	t.Helper()
	access, err := hex.DecodeString(capturedXattrAccessHex)
	if err != nil {
		t.Fatal(err)
	}
	def, err := hex.DecodeString(capturedXattrDefaultHex)
	if err != nil {
		t.Fatal(err)
	}
	return []struct {
		name    string
		raw     []byte
		getfacl string
	}{
		{"access", access, capturedXattrAccessGetfacl},
		{"default", def, capturedXattrDefaultGetfacl},
	}
}

func TestALinuxACLAttributeDecodesAsGetfaclPrintedIt(t *testing.T) {
	for _, tc := range capturedXattrCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			_, _, want, err := parseACLOutput(tc.getfacl)
			if err != nil {
				t.Fatal(err)
			}
			got, err := decodePOSIXXattr(tc.raw, capturedXattrNames)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("decoded\n%+v\ngetfacl printed\n%+v", got, want)
			}
		})
	}
}

// The kernel refuses entries out of order (EINVAL, measured), so the
// encoder must sort them whatever order a plan left them in.
func TestEncodingALinuxACLInAnyOrderGivesTheKernelsBytesBack(t *testing.T) {
	for _, tc := range capturedXattrCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			_, _, entries, err := parseACLOutput(tc.getfacl)
			if err != nil {
				t.Fatal(err)
			}
			reversed := make([]aclEntry, len(entries))
			for i, e := range entries {
				reversed[len(entries)-1-i] = e
			}
			got, err := encodePOSIXXattr(reversed, capturedXattrNames)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tc.raw) {
				t.Fatalf("encoded %x\nthe kernel held %x", got, tc.raw)
			}
		})
	}
}

func TestAMalformedLinuxACLAttributeIsRefused(t *testing.T) {
	access, err := hex.DecodeString(capturedXattrAccessHex)
	if err != nil {
		t.Fatal(err)
	}
	wrongVersion := append([]byte{1}, access[1:]...)
	for name, raw := range map[string][]byte{
		"short header":   access[:3],
		"partial entry":  access[:len(access)-1],
		"version 1":      wrongVersion,
		"NFSv4-only tag": {2, 0, 0, 0, 0x40, 0, 7, 0, 0xff, 0xff, 0xff, 0xff},
	} {
		if entries, err := decodePOSIXXattr(raw, capturedXattrNames); err == nil {
			t.Errorf("%s decoded as %+v", name, entries)
		}
	}
}

// A file with no attribute has the ACL its mode spells, as getfacl
// prints it: captured from `getfacl` on a 0640 file and a 0751
// directory with no ACL, on the same host.
func TestNoAttributeReadsAsTheACLTheModeSpells(t *testing.T) {
	for mode, want := range map[os.FileMode][]aclEntry{
		0o640: {{tag: "user", permissions: "rw-"}, {tag: "group", permissions: "r--"}, {tag: "other", permissions: "---"}},
		0o751: {{tag: "user", permissions: "rwx"}, {tag: "group", permissions: "r-x"}, {tag: "other", permissions: "--x"}},
	} {
		if got := posixACLFromMode(mode); !reflect.DeepEqual(got, want) {
			t.Errorf("%o read as %+v, want %+v", mode, got, want)
		}
	}
}
