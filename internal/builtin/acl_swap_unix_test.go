//go:build unix

package builtin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
)

// A path turned into a link after the walk is refused before getfacl or
// setfacl reads it, whether the link is the file itself or a directory on
// the way to it (finding 66 of the 2026-12-10 audit).
//
// The swap is made at aclStateWalked. It used to be made at the first
// command the state ran, which was the same moment until FreeBSD's NFSv4
// trees went through descriptors and ran no command at all: the swap
// never happened there and the state rightly succeeded. Whichever branch
// a platform takes -- names behind aclTargetUnchanged, or a descriptor
// behind aclOpenInTree -- it now meets the swap.
func TestARecursiveACLStateRefusesAPathSwappedForALinkAfterTheWalk(t *testing.T) {
	for _, tc := range []struct {
		name string
		swap func(root, victim string) error
	}{
		{"file became a symbolic link", func(root, victim string) error {
			f := filepath.Join(root, "sub", "g")
			if err := os.Remove(f); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(victim, "shadow"), f)
		}},
		{"directory became a symbolic link", func(root, victim string) error {
			sub := filepath.Join(root, "sub")
			if err := os.Rename(sub, sub+".moved"); err != nil {
				return err
			}
			return os.Symlink(victim, sub)
		}},
		{"file became a hard link", func(root, victim string) error {
			f := filepath.Join(root, "sub", "g")
			if err := os.Remove(f); err != nil {
				return err
			}
			return os.Link(filepath.Join(victim, "g"), f)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := aclTree(t)
			victim := t.TempDir()
			for _, n := range []string{"shadow", "g"} {
				if err := os.WriteFile(filepath.Join(victim, n), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			rec := &exec.RecordingRunner{Default: exec.Result{Stdout: aclCapture(t, "debian13", "trivial-file")}}
			rec.Responses = map[string]exec.Result{
				"getfacl " + root:                       {Stdout: aclCapture(t, "debian13", "default-dir")},
				"getfacl " + filepath.Join(root, "sub"): {Stdout: aclCapture(t, "debian13", "default-dir")},
			}
			c := aclContext(nil)
			c.Runner = rec
			swapped := false
			aclStateWalked = func() {
				swapped = true
				if err := tc.swap(root, victim); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { aclStateWalked = func() {} })
			res := aclStateCall(t, c, "acl.present",
				aclArgs("name", root, "acl_type", "user", "acl_name", "nobody", "perms", "rwx", "recurse", true))
			if !swapped {
				t.Fatal("the swap was never made, so nothing was tested")
			}
			if res.Succeeded() {
				t.Errorf("the state succeeded over a swapped path: %+v", res)
			}
			for _, ran := range rec.RanCommands() {
				if strings.HasSuffix(ran, filepath.Join("sub", "g")) {
					t.Errorf("%q ran on the swapped path", ran)
				}
			}
		})
	}
}
