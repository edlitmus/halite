package builtin

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// The file states below act on a path inside the directory that holds it,
// opened by openDirTrusted, rather than on the path: file.absent,
// file.symlink, file.touch, file.copy and file.rename. Each did its
// remove, link, rename or read by path, and the kernel resolved every
// directory on the way at the moment of the call, so a directory above the
// path that another account had made a link sent root wherever the link
// led: `file.absent name=/home/deploy/app/conf` with `~/app -> /etc`
// removed /etc/conf. 5.854 and 5.857 closed this for the chmod, chown and
// write; these were the rest. A link only root could have made is still
// followed. DIVERGENCE 5.861.

// openParentTrusted opens the directory holding p with openDirTrusted and
// returns it with p's last element, which every call on the root names.
func openParentTrusted(p string) (*os.Root, string, error) {
	base := filepath.Base(p)
	if base == string(filepath.Separator) || base == "." || base == ".." {
		return nil, "", fmt.Errorf("%s names no entry in a directory", p)
	}
	root, err := openDirTrusted(filepath.Dir(p))
	if err != nil {
		return nil, "", err
	}
	return root, base, nil
}

// readFileTrusted reads a file a state was given as its source. A link at
// the path itself is held to followLink's rule, and the directories above
// the file it leads to to openDirTrusted's; file.copy read with
// os.ReadFile, so `source: /home/deploy/notes` with notes made a link to
// /etc/shadow copied shadow wherever the state's name said, as root.
func readFileTrusted(p string) ([]byte, os.FileInfo, error) {
	real, err := followLink(p)
	if err != nil {
		return nil, nil, err
	}
	root, base, err := openParentTrusted(real)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	f, err := root.Open(base)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if info.IsDir() {
		return nil, nil, fmt.Errorf("%s is a directory", p)
	}
	data, err := io.ReadAll(f)
	return data, info, err
}

// copyTreeIn copies sbase in src, a file or a directory tree, to dbase in
// dst, keeping modes and recreating links rather than following them. It is
// file.rename's fallback when the rename crosses filesystems, and it reads
// and writes only inside the two roots, so a link under the source cannot
// add a file from elsewhere to the copy.
func copyTreeIn(src *os.Root, sbase string, dst *os.Root, dbase string) error {
	return fs.WalkDir(src.FS(), sbase, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(sbase, filepath.FromSlash(p))
		if err != nil {
			return err
		}
		target := dbase
		if rel != "." {
			target = filepath.Join(dbase, rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return dst.MkdirAll(target, info.Mode().Perm())
		case info.Mode()&os.ModeSymlink != 0:
			link, err := readlinkIn(src, filepath.FromSlash(p))
			if err != nil {
				return err
			}
			return symlinkIn(dst, link, target)
		default:
			return copyOneFileIn(src, filepath.FromSlash(p), dst, target, info.Mode().Perm())
		}
	})
}

func copyOneFileIn(src *os.Root, name string, dst *os.Root, target string, mode fs.FileMode) error {
	in, err := src.Open(name)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := dst.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// movePathIn moves sbase in src to dbase in dst, recreating a link rather
// than following it, as Salt's file.rename does. source and dest are the
// two full paths, for renameBetween and for messages.
//
// A rename across a mount boundary fails, and /etc and /var are separate
// filesystems often enough that a state moving a file between them is
// ordinary. The failure is not distinguished by errno: falling back to a
// copy on any rename failure costs one failed call and works everywhere.
// If the copy fails too, the rename's error is the one reported, because
// it is the one that describes the real problem.
func movePathIn(src *os.Root, sbase string, dst *os.Root, dbase, source, dest string) error {
	if info, err := src.Lstat(sbase); err == nil && info.Mode()&os.ModeSymlink != 0 {
		target, err := readlinkIn(src, sbase)
		if err != nil {
			return err
		}
		if err := symlinkIn(dst, target, dbase); err != nil {
			return err
		}
		return src.Remove(sbase)
	}
	renameErr := renameBetween(src, sbase, dst, dbase, source, dest)
	if renameErr == nil {
		return nil
	}
	if err := copyTreeIn(src, sbase, dst, dbase); err != nil {
		return renameErr
	}
	return src.RemoveAll(sbase)
}

// sameDir reports whether two paths are in the same directory, which is
// when renameBetween can rename inside one root.
func sameDir(a, b string) bool {
	return filepath.Clean(filepath.Dir(a)) == filepath.Clean(filepath.Dir(b))
}

// isNotExist is errors.Is(err, fs.ErrNotExist), for the states below.
func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// The file execution functions below act the same way, and for the same
// reason: file.remove, file.rmdir, file.mkdir, file.makedirs, file.move,
// file.hardlink, file.truncate, file.seek_write and file.copy's read of its
// source each went by path, so `file.remove path=/home/deploy/app/conf`
// with `~/app -> /etc` removed /etc/conf as root, as the states did before
// 5.861. DIVERGENCE 5.861.1.

// mkdirAllTrusted is os.MkdirAll made from the deepest directory of p that
// exists, opened by openDirTrusted, and inside it. The directories it makes
// are root's and new, so nothing can be planted in them, and nothing above
// the first is resolved again by path; this is not the check-then-act
// checkDirsAbove leaves the states' `makedirs` with (5.861). The mode is
// masked to its permission bits, which is all os.Root.MkdirAll accepts and
// all os.MkdirAll applied; the leaf gets the rest from applyMode.
func mkdirAllTrusted(p string, mode os.FileMode) error {
	abs, err := filepath.Abs(p)
	if err != nil {
		return err
	}
	for dir := abs; ; dir = filepath.Dir(dir) {
		root, err := openDirTrusted(dir)
		if err == nil {
			defer root.Close()
			rel, err := filepath.Rel(dir, abs)
			if err != nil || rel == "." {
				return err
			}
			return root.MkdirAll(rel, mode.Perm())
		}
		if !isNotExist(err) || filepath.Dir(dir) == dir {
			return err
		}
	}
}

// openFileTrusted opens an existing file for file.truncate and
// file.seek_write, which opened it by path and so followed a link at the
// name as well as every link above it. The link at the name is held to
// followLink's rule (5.558), and the directory of the file it leads to is
// opened by openDirTrusted.
func openFileTrusted(p string, flag int) (*os.File, error) {
	real, err := followLink(p)
	if err != nil {
		return nil, err
	}
	root, base, err := openParentTrusted(real)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.OpenFile(base, flag, 0)
}
