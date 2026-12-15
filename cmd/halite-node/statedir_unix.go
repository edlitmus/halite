//go:build !windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

// stateEntryTrusted refuses an entry in a state directory, or the
// directory itself, that an account other than root or this process's
// could have written, or that is a symlink or a hard link to a file
// somewhere else. See stateMove.run for why each of those matters.
func stateEntryTrusted(path string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: its owner cannot be read", path)
	}
	if uid := int(st.Uid); uid != 0 && uid != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not root or this node's account", path, uid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by its group or by others (mode %#o)", path, info.Mode().Perm())
	}
	if info.Mode().IsRegular() && st.Nlink > 1 {
		return fmt.Errorf("%s has %d hard links, so it is also a file somewhere else", path, st.Nlink)
	}
	return nil
}
