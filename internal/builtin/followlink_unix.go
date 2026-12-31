//go:build unix

package builtin

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/halostat/halostat/internal/atomicfile"
)

// linkTrusted says whether path, owned by uid, is is one only this node
// could have made or changed: root, and the account the node runs as,
// which as root is the same thing.
//
// It is not the account a state names with `user:`. That is the obvious
// third candidate and the wrong one: the account a home directory or an
// app directory was handed to is exactly the account that can plant the
// link, and trusting it would turn `file.managed` with `user: deploy`
// into a way for deploy to have root give it any file on the machine.
//
// A variable so that a test, which cannot be root, can make files it made
// look like another account's. The path is for that, and only that: what
// is trusted is decided by the owner, never by where a file is.
var linkTrusted = func(path string, uid uint32) bool {
	return uid == 0 || uid == uint32(os.Geteuid())
}

// walked is one directory on the way to a link: its path as resolved, its
// stat, and, when an account other than root could change what is at or
// below it, why.
type walked struct {
	path   string
	info   os.FileInfo
	unsafe string
}

// resolveTrusted resolves path, an existing symbolic link, the way
// filepath.EvalSymlinks does, a component at a time, and refuses any link
// on the way that another account could have made or redirected.
//
// A link is followed only when it, and every directory on the way to it,
// is owned by root (or the account this node runs as) and sits in a
// directory nobody else can write -- or in a sticky one, where nobody
// else can rename or remove it. That is Linux's fs.protected_symlinks
// rule, which only covers sticky world-writable directories, extended to
// the ordinary ones: a home directory, or an app directory handed over
// with `user:`, is not sticky, and its owner can put a link in it
// whatever the kernel's setting. DIVERGENCE 5.558.
//
// **Every link is checked, not only the one named.** A root-owned
// `/etc/app.conf -> /srv/app/app.conf` with /srv/app the app account's is
// a planted link one step removed: the account makes app.conf a link to
// /etc/shadow and the first link leads root there.
//
// What comes *after* the last link is not checked, and that is on
// purpose. A trusted link is the operator's own; following it is the same
// as having named the file it points to, and a file named directly in a
// directory an account can write is what file states have always written
// (with the rename writeAtomic does, which replaces whatever is there
// rather than writing through it).
//
// Because everything up to and including the last link is in directories
// only root can change, nothing can be swapped under the check between
// here and the write. Group write is tolerated only for group 0 (root on
// Linux, wheel on the BSDs), whose members can become root anyway.
func resolveTrusted(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	rootInfo, err := os.Lstat("/")
	if err != nil {
		return "", err
	}
	root := walked{path: "/", info: rootInfo, unsafe: componentUnsafe("/", rootInfo, rootInfo)}
	stack := []walked{root}
	rest := splitPath(abs)
	for hops := 0; len(rest) > 0; {
		name := rest[0]
		rest = rest[1:]
		cur := stack[len(stack)-1]
		if name == ".." {
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		next := filepath.Join(cur.path, name)
		info, err := os.Lstat(next)
		if err != nil {
			to, _ := os.Readlink(path)
			return "", fmt.Errorf("%s is a symbolic link to %s, which does not resolve: %w", path, to, err)
		}
		why := cur.unsafe
		if why == "" {
			why = componentUnsafe(next, info, cur.info)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			stack = append(stack, walked{path: next, info: info, unsafe: why})
			continue
		}
		if hops++; hops > 255 {
			return "", fmt.Errorf("%s: %w", path, syscall.ELOOP)
		}
		to, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if why != "" {
			return "", untrustedLink(path, next, to, why)
		}
		if filepath.IsAbs(to) {
			stack = []walked{root}
		}
		rest = append(splitPath(to), rest...)
	}
	return stack[len(stack)-1].path, nil
}

// componentUnsafe says why another account could change what is at path,
// whose stat is info, in the directory whose stat is parent; or "".
func componentUnsafe(path string, info, parent os.FileInfo) string {
	st, ok := info.Sys().(*syscall.Stat_t)
	pst, pok := parent.Sys().(*syscall.Stat_t)
	if !ok || !pok {
		return fmt.Sprintf("the owner of %s could not be read", path)
	}
	what := "it"
	if info.IsDir() {
		what = path + ", a directory on the way to it,"
	}
	if !linkTrusted(path, uint32(st.Uid)) {
		return fmt.Sprintf("%s belongs to uid %d", what, st.Uid)
	}
	if parent.Mode()&os.ModeSticky != 0 {
		return ""
	}
	perm := parent.Mode().Perm()
	if perm&0o002 != 0 || (perm&0o020 != 0 && pst.Gid != 0) {
		return fmt.Sprintf("%s is in %s, which accounts other than its owner can write", what, filepath.Dir(path))
	}
	entries, nfs4, err := dirACL(filepath.Dir(path))
	if err != nil {
		return fmt.Sprintf("the access list of %s could not be read: %v", filepath.Dir(path), err)
	}
	if who := daclWriter(entries, nfs4, pst.Gid); who != "" {
		return fmt.Sprintf("%s is in %s, which %s can write through its access list", what, filepath.Dir(path), who)
	}
	return ""
}

// untrustedLink is the refusal, named the way noLink names its own
// (ssh_account.go): the path the state was given, and the link that
// failed when that is a different one further along.
func untrustedLink(path, link, to, why string) error {
	where := fmt.Sprintf("%s is a symbolic link to %s,", path, to)
	if a, err := os.Lstat(path); err != nil || !sameLink(a, link) {
		where = fmt.Sprintf("%s leads through %s, a symbolic link to %s,", path, link, to)
	}
	return fmt.Errorf("%s and it was not followed: %s, so another account could have made it point anywhere. "+
		"A file this node writes as root is not written through such a link; name the file it should change instead",
		where, why)
}

func sameLink(a fs.FileInfo, link string) bool {
	b, err := os.Lstat(link)
	return err == nil && os.SameFile(a, b)
}

func splitPath(p string) []string {
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s != "" && s != "." {
			out = append(out, s)
		}
	}
	return out
}

// openDirTrusted opens dir, a directory, as an os.Root, refusing any
// symbolic link on the way to it that another account could have made or
// redirected -- resolveTrusted's rule, applied to the directories above a
// path rather than only to a link at its end. DIVERGENCE 5.854.
//
// **Why the directories, and not only the last name.** os.Lstat and
// os.OpenRoot(filepath.Dir(path)) look at a path's last component without
// following it, and follow every component before it. An account that
// owns a directory above a root state's `name` -- its home, an app
// directory handed to it with `user:` -- can make a subdirectory of it a
// link to /usr. `file.directory name=/home/deploy/app/bin user=deploy`
// then saw /usr/bin as the existing directory it was asked about, opened
// /usr as the directory holding it, found /usr root's and trusted, and
// gave /usr/bin to deploy. The last component was never a link, so
// followLink and resolveTrusted were never asked.
//
// **One component at a time, from /, so that nothing can be swapped
// between the check and the use.** Each name is looked at with Lstat in
// the directory already open, and a directory is then opened from that
// same handle and compared with what Lstat saw: a name replaced by a
// link in between opens something else, and is refused. A trusted link
// is followed as resolveTrusted follows it; once a directory on the way
// is one another account can change, every link below it is refused,
// because that account could have put it there.
//
// What it does not do is refuse a directory another account owns. That
// is where the state's file is, and changeEntryAt already treats such a
// directory as one it cannot trust; refusing the path would refuse every
// state that manages a user's own files.
func openDirTrusted(dir string) (*os.Root, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	type open struct {
		root   *os.Root
		path   string
		info   os.FileInfo
		unsafe string
	}
	var stack []open
	closeAll := func() {
		for _, o := range stack {
			o.root.Close()
		}
	}
	fromRoot := func() error {
		for _, o := range stack {
			o.root.Close()
		}
		stack = nil
		r, err := os.OpenRoot("/")
		if err != nil {
			return err
		}
		info, err := r.Stat(".")
		if err != nil {
			r.Close()
			return err
		}
		stack = []open{{root: r, path: "/", info: info, unsafe: componentUnsafe("/", info, info)}}
		return nil
	}
	if err := fromRoot(); err != nil {
		return nil, err
	}
	rest := splitPath(abs)
	for hops := 0; len(rest) > 0; {
		name := rest[0]
		rest = rest[1:]
		cur := stack[len(stack)-1]
		if name == ".." {
			if len(stack) > 1 {
				cur.root.Close()
				stack = stack[:len(stack)-1]
			}
			continue
		}
		next := filepath.Join(cur.path, name)
		info, err := cur.root.Lstat(name)
		if err != nil {
			closeAll()
			return nil, err
		}
		why := cur.unsafe
		if why == "" {
			why = componentUnsafe(next, info, cur.info)
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			if hops++; hops > 255 {
				closeAll()
				return nil, fmt.Errorf("%s: %w", dir, syscall.ELOOP)
			}
			to, err := cur.root.Readlink(name)
			if err != nil {
				closeAll()
				return nil, err
			}
			if why != "" {
				closeAll()
				return nil, fmt.Errorf("%s leads through %s, a symbolic link to %s, and it was not followed: %s, "+
					"so another account could have made it point anywhere. A file this node changes as root "+
					"is not reached through such a link; name the directory it is in instead", dir, next, to, why)
			}
			if filepath.IsAbs(to) {
				if err := fromRoot(); err != nil {
					return nil, err
				}
			}
			rest = append(splitPath(to), rest...)
		case info.IsDir():
			sub, err := cur.root.OpenRoot(name)
			if err != nil {
				closeAll()
				return nil, err
			}
			opened, err := sub.Stat(".")
			if err != nil || !os.SameFile(info, opened) {
				sub.Close()
				closeAll()
				return nil, fmt.Errorf("%s changed while it was being opened, so it was not changed", next)
			}
			stack = append(stack, open{root: sub, path: next, info: opened, unsafe: why})
		default:
			closeAll()
			return nil, fmt.Errorf("%s: %w", next, syscall.ENOTDIR)
		}
	}
	last := stack[len(stack)-1]
	for _, o := range stack[:len(stack)-1] {
		o.root.Close()
	}
	return last.root, nil
}

// writeAtomic writes a file the only way a configuration management system
// should: to a temporary file in the *target directory*, fsynced, then
// renamed into place.
//
// The temporary file goes in the target directory rather than in /tmp so
// that the rename is within one filesystem and is therefore atomic; a
// cross-device rename degrades to a copy, and a copy that is interrupted
// leaves a half-written configuration file behind. SPEC section 13.5.
//
// internal/atomicfile holds the idiom, which six packages had a copy of.
//
// **A replaced file keeps its owner and group.** The rename puts a new
// file in place, owned by whoever ran the write, and nothing here used to
// put the old owner back: only file.managed did, after DIVERGENCE 5.253,
// so every other writer -- file.replace, file.line, file.append,
// file.blockreplace, file.comment, file.sed, file.serialize, and the
// modules that rewrite /etc/hosts, sysctl.conf, fstab and the rest --
// turned a `postgres:postgres 0640` file into `root:root 0640` (issue 321,
// M-20). That is the 5.253 outage, waiting in forty other places.
//
// The temporary file is given the owner before the rename, so there is no
// moment at which the file is in place with the wrong one. A caller that
// was asked for a user or group still applies it afterwards and wins. An
// unprivileged run cannot give a file to another account, and that is
// tolerated rather than failed, which is what it got before; as root, which
// is how a node runs, it does not happen. The ACL and the other extended
// attributes (SELinux context included) are carried by atomicfile itself, for
// every writer, not only this one (DIVERGENCE 5.492).
//
// **It writes inside the directory it means, not through a path.** The
// temporary file was created with os.CreateTemp(filepath.Dir(path)) and
// renamed by path, so the kernel resolved every directory above the file
// at each of those calls. A directory another account had swapped for a
// link -- `~/.config/app -> /etc/profile.d` -- put root's file where the
// link led: the write half of audit findings 6 and 14, which 5.854 left
// open when it refused the chown that followed. The directory is now opened
// by openDirTrusted, which refuses such a link by name, and the file is
// written inside that handle, so a swap after the check changes nothing.
// The old owner is put back on the open temporary file rather than by name,
// for the reason WritePreparedIn gives. Every writer comes through here, so
// the system modules are held to the same rule; a link only root could
// have made, such as macOS's /etc -> private/etc, is still followed.
// DIVERGENCE 5.857.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	root, err := openDirTrusted(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	defer root.Close()
	if err := writeAtomicIn(root, filepath.Base(path), data, mode); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

// writeAtomicIn is writeAtomic for name inside root, which may hold
// directories: file.recurse writes a tree this way, inside its destination.
// A link inside root is followed only while it stays inside, which the
// root decides at each call (DIVERGENCE 5.857).
func writeAtomicIn(root *os.Root, name string, data []byte, mode os.FileMode) error {
	was, err := root.Lstat(name)
	if err != nil || !was.Mode().IsRegular() {
		return atomicfile.WritePreparedIn(root, name, data, mode, nil)
	}
	st, ok := was.Sys().(*syscall.Stat_t)
	if !ok {
		return atomicfile.WritePreparedIn(root, name, data, mode, nil)
	}
	return atomicfile.WritePreparedIn(root, name, data, mode, func(tmp *os.File) error {
		// Tolerated when unprivileged, as it always was: an account
		// cannot give a file to another.
		if err := tmp.Chown(int(st.Uid), int(st.Gid)); err != nil && !errors.Is(err, fs.ErrPermission) {
			return err
		}
		return nil
	})
}

// symlinkIn makes name in root a link to target, and readlinkIn reads one;
// renameBetween renames between two directories that openDirTrusted
// opened. On Unix the first two are the root's own, which do not resolve
// name outside root. DIVERGENCE 5.861.
func symlinkIn(root *os.Root, target, name string) error { return root.Symlink(target, name) }

func readlinkIn(root *os.Root, name string) (string, error) { return root.Readlink(name) }

// renameBetween renames inside one root when the two names are in the
// same directory. Across two directories there is no portable renameat --
// golang.org/x/sys/unix is not vendored, and syscall has it on Linux only
// -- so the rename is by path, after both directories have been opened and
// checked: a directory swapped for a link in the moment between the check
// and the rename still redirects it. That window is recorded, not closed.
// DIVERGENCE 5.861.
func renameBetween(src *os.Root, sbase string, dst *os.Root, dbase, source, dest string) error {
	if sameDir(source, dest) {
		return src.Rename(sbase, dbase)
	}
	return atomicfile.Rename(source, dest)
}

// linkBetween is renameBetween for file.hardlink: inside one root when the
// two names share a directory, and by path, after both directories were
// opened and checked, when they do not, for the same want of a portable
// linkat. DIVERGENCE 5.861.1.
func linkBetween(src *os.Root, sbase string, dst *os.Root, dbase, source, dest string) error {
	if sameDir(source, dest) {
		return src.Link(sbase, dbase)
	}
	return os.Link(source, dest)
}
