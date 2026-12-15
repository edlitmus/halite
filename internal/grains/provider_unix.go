//go:build !windows

package grains

import (
	"fmt"
	"os"
	"syscall"
)

// isRunnable reports whether a file in grains.d is a program to run
// rather than a document to parse.
//
// The execute bit is the whole answer on unix.
func isRunnable(path string, info os.FileInfo) bool {
	return info.Mode()&0o111 != 0
}

// providerArgv is how a grain provider is invoked. On unix the file runs
// itself, through its shebang.
func providerArgv(path string) []string { return []string{path} }

// providerTrusted refuses a grain provider, or the grains.d holding it,
// that an account other than root or this process's could have written.
//
// **The node runs what is in grains.d as root, every collection**
// (DIVERGENCE 5.852). `make install` used to give the configuration root
// to the hub's service account, so on a host running both, that account
// could make grains.d and put a program in it, and the root node ran it.
// The install no longer does, but this is the check at the point of use:
// a provider is run only when its owner is root or the node's own account
// and neither its group nor others may write it, and the same of the
// directory, whose entries anyone with write on it can replace. os.Stat
// follows a symlink, so a link is judged by the file it reaches.
func providerTrusted(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: its owner cannot be read, so it is not run", path)
	}
	if uid := int(st.Uid); uid != 0 && uid != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not root or this node's account, so it is not run", path, uid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by its group or by others (mode %#o), so it is not run", path, info.Mode().Perm())
	}
	return nil
}
