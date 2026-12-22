//go:build unix

package builtin

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// aclTargetUnchanged is checked again just before a recursive state reads
// or writes each path, because the paths were collected by a walk that may
// be minutes old. Anybody who can write a directory in the tree can turn
// a file, or a directory on the way to one, into a symbolic link after the
// walk, and getfacl and setfacl follow it: root then put the operator's
// entry -- group devs:rwx, say -- on /etc/shadow (finding 66 of the
// 2026-12-10 audit). A regular file with a second name is refused too,
// since FreeBSD lets an account hard-link a file it does not own by
// default, and the second name may be the one in this tree.
//
// This narrows the window to one tool run; it does not close it. Closing
// it needs the ACL set through a descriptor, and FreeBSD has no path that
// names one (/dev/fd needs fdescfs, which is not mounted by default), so
// setfacl cannot be handed one. DIVERGENCE 5.888. On FreeBSD trees with
// NFSv4 or POSIX.1e ACLs, and on Linux filesystems that keep ACLs, the
// state now goes through aclStateApplyByDescriptor instead (5.888.1,
// 5.888.2, 5.888.3), which sets the ACL with fsetxattr on Linux rather
// than handing setfacl a /proc/self/fd name.
func aclTargetUnchanged(root, target string) error {
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == "." {
		return err
	}
	parts := strings.Split(rel, string(filepath.Separator))
	at := root
	for i, part := range parts {
		at = filepath.Join(at, part)
		info, err := os.Lstat(at)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s became a symbolic link after the tree under %s was walked; "+
				"an account that can write there may be pointing this ACL at another file", at, root)
		}
		last := i == len(parts)-1
		if !last && !info.IsDir() {
			return fmt.Errorf("%s is no longer a directory since the tree under %s was walked", at, root)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); last && ok && info.Mode().IsRegular() && st.Nlink > 1 {
			return fmt.Errorf("%s has %d names, so it may be another file linked into the tree "+
				"by an account that can write there; remove the extra name", at, st.Nlink)
		}
	}
	return nil
}
