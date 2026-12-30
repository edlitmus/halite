//go:build unix

package fileperm

import (
	"fmt"
	"os"
	"syscall"
)

// Geteuid and Chown are variables so that the one thing here that needs
// root, handing ownership to someone else, can be exercised by a test that
// is not root. The root-only tests in this package skip everywhere a
// developer or the CI runner is an ordinary user, which was every run until
// this seam: the code that makes `keys accept` work as root had no test that
// ever ran, and the token store's directory was missed for that reason.
// DIVERGENCE 5.285.
//
// It lives in fileperm rather than keystore because keystore imports pki and
// pki writes the same directory: pki could not import keystore (a cycle),
// and a copy would be two paths that must agree. DIVERGENCE 5.834.
var (
	Geteuid = os.Geteuid
	Chown   = os.Chown
)

// InheritOwner gives a file the ownership of the directory holding it,
// when this process is root and the directory belongs to someone else.
//
// The operator runs `halostat-hub keys accept` as root; the hub runs as an
// unprivileged service account. Without this the accepted record is
// written owned by root into a directory owned by that account, and the
// hub cannot read the record it was just told to honour — the node's
// next enrollment fails with `permission denied` on a file the operator
// can see perfectly well.
//
// Only downward: a process that is not root cannot change ownership, and
// a directory this process already owns needs nothing done.
func InheritOwner(path, dir string) error {
	uid, gid, change, err := ownerToGive(dir)
	if err != nil || !change {
		return err
	}
	return Chown(path, uid, gid)
}

// InheritOwnerFile is InheritOwner for a file this process created and
// still has open, such as atomicfile's temporary file: the descriptor is
// that file whatever its name has been made to say since.
func InheritOwnerFile(f *os.File, dir string) error {
	uid, gid, change, err := ownerToGive(dir)
	if err != nil || !change {
		return err
	}
	return FChown(f, uid, gid)
}

// ownerToGive is dir's owner and group, and whether a file this process
// makes there should be given them: only when this process is root and
// they are not its own.
func ownerToGive(dir string) (uid, gid int, change bool, err error) {
	if Geteuid() != 0 {
		return 0, 0, false, nil
	}
	info, err := os.Stat(dir)
	if err != nil {
		return 0, 0, false, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false, nil
	}
	if int(st.Uid) == Geteuid() && int(st.Gid) == os.Getegid() {
		return 0, 0, false, nil
	}
	return int(st.Uid), int(st.Gid), true, nil
}

// FChown is Chown for a file this process has open, and a variable for the
// same reason Chown is.
var FChown = func(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }

// InheritOwnerOpen is InheritOwner for a file this process has open at
// path, and it refuses what InheritOwner would follow.
//
// The directory belongs to someone else -- that is the only case in which
// anything is done -- so that someone can put a symbolic link, or a hard
// link to /etc/shadow, at the name before root opens it. A chown by name
// then hands the target to them, and they are root (finding 82 of the
// 2026-12-10 audit, DIVERGENCE 5.887). So the open file is checked rather
// than the name: it must be a regular file with one link, and the name
// must still be that file, which a link at open time or a swap afterwards
// both fail. The chown is then of the descriptor, which no rename moves.
func InheritOwnerOpen(f *os.File, path, dir string) error {
	uid, gid, change, err := ownerToGive(dir)
	if err != nil || !change {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || st.Nlink != 1 {
		return fmt.Errorf("%s is not a regular file with one link; refusing to give it to the owner of %s, who could have put it there", path, dir)
	}
	named, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, named) {
		return fmt.Errorf("%s is a symbolic link, or was replaced after it was opened; refusing to give it to the owner of %s, who could have put it there", path, dir)
	}
	return FChown(f, uid, gid)
}
