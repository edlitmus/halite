//go:build freebsd || darwin || netbsd

package fileserver

import (
	"io/fs"
	"syscall"
)

// fileID is the device, inode, modification time and change time of a
// file, for DigestCache. These platforms name the times Mtimespec and
// Ctimespec.
func fileID(info fs.FileInfo) (dev, ino uint64, mtime, ctime int64, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, 0, 0, false
	}
	return uint64(st.Dev), uint64(st.Ino),
		int64(st.Mtimespec.Sec)*1e9 + int64(st.Mtimespec.Nsec), int64(st.Ctimespec.Sec)*1e9 + int64(st.Ctimespec.Nsec), true
}
