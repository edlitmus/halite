//go:build unix

package builtin

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edlitmus/halite/internal/exec"
)

// swapAfterWalk runs swap once, at the first command: that is root's own
// getfacl, after the walk, where an account that can write the tree has
// its chance to change it.
type swapAfterWalk struct {
	*exec.RecordingRunner
	swap func()
}

func (s *swapAfterWalk) Run(ctx context.Context, cmd exec.Command) (exec.Result, error) {
	if s.swap != nil {
		s.swap()
		s.swap = nil
	}
	return s.RecordingRunner.Run(ctx, cmd)
}

// A path turned into a link after the walk is refused before getfacl or
// setfacl reads it, whether the link is the file itself or a directory on
// the way to it (finding 66 of the 2026-12-10 audit).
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
			c.Runner = &swapAfterWalk{RecordingRunner: rec, swap: func() {
				if err := tc.swap(root, victim); err != nil {
					t.Fatal(err)
				}
			}}
			res := aclStateCall(t, c, "acl.present",
				aclArgs("name", root, "acl_type", "user", "acl_name", "nobody", "perms", "rwx", "recurse", true))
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
