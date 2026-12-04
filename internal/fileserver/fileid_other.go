//go:build !(linux || openbsd || solaris || freebsd || darwin || netbsd)

package fileserver

import "io/fs"

// fileID has no answer here: os.FileInfo on Windows carries no inode and
// no change time, and reading them some other way has not been written.
// DigestCache keeps nothing, and every fetch is hashed, as before it
// existed.
func fileID(fs.FileInfo) (dev, ino uint64, mtime, ctime int64, ok bool) {
	return 0, 0, 0, 0, false
}
