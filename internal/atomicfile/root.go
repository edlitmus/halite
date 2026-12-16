package atomicfile

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// WriteIn is Write for a name inside an os.Root: every component of name
// is resolved by the root, so a symlink anywhere on the way -- one that
// was already on disk, or one an archive created a moment earlier -- is
// followed only while it stays inside the root, and refused when it
// leaves.
//
// It exists for archive extraction (DIVERGENCE 5.300). Write takes a path
// and lets the kernel resolve it, and a path under a directory that an
// archive has just populated is a path whose meaning the archive chose:
// `a/b -> ..` and then `a/b/L -> ../..` makes `L/x` two levels above the
// destination while every name in the archive is lexically inside it.
// Checking the name and then writing the path is the check-then-act that
// cannot be made safe, because what the path means is decided by the
// disk at the moment of the write, not by the check. The root decides it
// at that moment.
//
// It is otherwise the same idiom as Write -- temporary file in the
// destination directory, mode applied through internal/fileperm before
// the rename, synced, renamed, directory synced -- and it lives here so
// that it is not a seventh copy (TestNothingElseWritesThroughATempFileAndARename).
// The temporary file is made by hand because os.CreateTemp takes a
// directory path, which is the thing that must not be resolved outside
// the root. Its suffix comes from crypto/rand, as SPEC section 25.3
// requires of everything but the template seed (TestNoMathRand); O_EXCL
// is what makes a collision harmless either way.
//
// The rename replaces whatever is at name, including a symlink, rather
// than writing through it: rename(2) does not follow its last component.
func WriteIn(root *os.Root, name string, data []byte, mode os.FileMode) error {
	return WriteInFrom(root, name, bytes.NewReader(data), mode)
}

// WriteInFrom is WriteIn for contents that are read as they are written,
// so that an archive entry of a gigabyte costs a buffer and not a
// gigabyte. A read error, or a reader that gives up part way, removes the
// temporary file and leaves whatever was at name alone -- the same
// guarantee as a failed write, and the reason this reads into the
// temporary file rather than into memory first.
func WriteInFrom(root *os.Root, name string, r io.Reader, mode os.FileMode) error {
	return writeInFrom(root, name, r, mode, nil)
}

// WritePreparedIn is WriteIn for a file that may be replacing one, with
// what Write does for that file: the replaced file's extended attributes
// are carried to the new one (DIVERGENCE 5.492), and `prepare`, which may
// be nil, runs on the new file before the rename.
//
// It is how a file state writes (DIVERGENCE 5.857). Write takes a path and
// lets the kernel resolve every directory on it at the moment of the
// create and again at the rename, so a directory above the path that
// another account swapped for a link put root's file wherever the link
// led. A caller opens the directory it means, checking each component on
// the way (internal/builtin's openDirTrusted), and writes inside that.
//
// `prepare` is given the open temporary file, not its name: the directory
// may be an account's, and the account can rename the name away and link
// another file there, so a chown by name could land on that other file.
// The descriptor is the file this function created, whatever its name now
// says -- the same reasoning as keepExtendedAttributes' (DIVERGENCE 5.566).
func WritePreparedIn(root *os.Root, name string, data []byte, mode os.FileMode, prepare func(tmp *os.File) error) error {
	return Bounded(func() error {
		keep := func(tmp *os.File) error {
			if err := keepExtendedAttributesIn(tmp, root, name, mode); err != nil {
				return err
			}
			if prepare != nil {
				return prepare(tmp)
			}
			return nil
		}
		return writeInFrom(root, name, bytes.NewReader(data), mode, keep)
	})
}

func writeInFrom(root *os.Root, name string, r io.Reader, mode os.FileMode, prepare func(tmp *os.File) error) error {
	dir, base := filepath.Dir(name), filepath.Base(name)
	var (
		tmp     *os.File
		tmpName string
		err     error
	)
	for range 10000 {
		tmpName = filepath.Join(dir, "."+base+"."+rand.Text())
		tmp, err = root.OpenFile(tmpName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil || !errors.Is(err, fs.ErrExist) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	// Removed only if the rename has not taken the name; see writePrepared.
	renamed := false
	defer func() {
		if !renamed {
			_ = removeTempIn(root, tmpName)
		}
	}()
	if err := chmodTemp(tmp, mode); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", name, err)
	}
	if _, err := io.Copy(tmp, r); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", name, err)
	}
	if prepare != nil {
		if err := prepare(tmp); err != nil {
			tmp.Close()
			return fmt.Errorf("writing %s: %w", name, err)
		}
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", name, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	if err := renameIn(root, tmpName, name); err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	renamed = true
	if d, err := root.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
