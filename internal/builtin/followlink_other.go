//go:build !unix

package builtin

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/halostat/halostat/internal/atomicfile"
)

// resolveTrusted resolves the links in path one at a time, and refuses a
// link whose owner is not trusted to say where this process writes.
//
// It called filepath.EvalSymlinks and asked nobody. A symbolic link needs
// SeCreateSymbolicLinkPrivilege, which Developer Mode gives every account,
// so a standard user who could write to a directory a file state writes
// into pointed a link anywhere, and the node wrote the state's contents
// there as SYSTEM (finding 124 of the 2026-12-10 audit, DIVERGENCE 5.969).
// The Unix rule, followlink_unix.go's, judges a link by its owner too.
//
// Windows normalises `..` in a path lexically, before any link is read,
// so joining a link's target with the rest of the path and cleaning it is
// the resolution Windows itself would make.
func resolveTrusted(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	for hops := 0; ; hops++ {
		link, rest, err := firstLink(abs)
		if err != nil {
			to, _ := os.Readlink(path)
			return "", fmt.Errorf("%s is a symbolic link to %s, which does not resolve: %w", path, to, err)
		}
		if link == "" {
			return abs, nil
		}
		if hops >= 255 {
			return "", fmt.Errorf("%s: more than 255 symbolic links", path)
		}
		owner, err := linkOwnerUntrusted(link)
		if err != nil {
			return "", err
		}
		if owner != "" {
			return "", fmt.Errorf("%s passes through the symbolic link %s, which %s made; a link must "+
				"be made by SYSTEM, Administrators or this account to say where this process writes",
				path, link, owner)
		}
		to, err := os.Readlink(link)
		if err != nil {
			return "", fmt.Errorf("reading the symbolic link %s: %w", link, err)
		}
		if !filepath.IsAbs(to) {
			to = filepath.Join(filepath.Dir(link), to)
		}
		abs = filepath.Join(to, rest)
	}
}

// firstLink is the first component of the absolute path abs that is a
// symbolic link, and what follows it; or "" when none is.
func firstLink(abs string) (link, rest string, err error) {
	volume := filepath.VolumeName(abs)
	parts := strings.FieldsFunc(abs[len(volume):], func(r rune) bool { return os.IsPathSeparator(uint8(r)) })
	cur := volume + string(filepath.Separator)
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return "", "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return cur, filepath.Join(parts[i+1:]...), nil
		}
	}
	return "", "", nil
}

// openDirTrusted, without Unix ownership to judge a link by, opens dir as
// it is; see resolveTrusted above for what that leaves unchecked.
func openDirTrusted(dir string) (*os.Root, error) { return os.OpenRoot(dir) }

// writeAtomic, where there is no Unix owner to judge a link by, writes by
// path as it always has; followlink_unix.go's writes inside a directory
// opened by openDirTrusted, which here would check nothing. It stays on
// atomicfile.Write for the replace-and-retry handling Windows needs, which
// the root-relative rename does not have. The owner is not put back:
// keepOwnership does nothing on this platform. DIVERGENCE 5.857.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	return atomicfile.Write(path, data, mode)
}

// writeAtomicIn is writeAtomic for name inside root.
func writeAtomicIn(root *os.Root, name string, data []byte, mode os.FileMode) error {
	return atomicfile.WritePreparedIn(root, name, data, mode, nil)
}

// symlinkIn, readlinkIn and renameBetween work by path here, as these
// states always did on this platform: openDirTrusted checks nothing that
// a root would add to, and a link's target as Windows stores it, and the
// retries atomicfile.Rename makes for a file another process holds open,
// are what the states were tested with. DIVERGENCE 5.861.
func symlinkIn(root *os.Root, target, name string) error {
	return os.Symlink(target, filepath.Join(root.Name(), name))
}

func readlinkIn(root *os.Root, name string) (string, error) {
	return os.Readlink(filepath.Join(root.Name(), name))
}

func renameBetween(src *os.Root, sbase string, dst *os.Root, dbase, source, dest string) error {
	return atomicfile.Rename(source, dest)
}

func linkBetween(src *os.Root, sbase string, dst *os.Root, dbase, source, dest string) error {
	return os.Link(source, dest)
}
