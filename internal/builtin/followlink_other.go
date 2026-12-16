//go:build !unix

package builtin

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/edlitmus/halite/internal/atomicfile"
)

// resolveTrusted, where there is no Unix ownership to judge a link by,
// resolves it as before and does not check who made it. On Windows a
// symbolic link needs SeCreateSymbolicLinkPrivilege, which an ordinary
// account does not hold unless Developer Mode is on; that is a narrower
// hole than the Unix one, but it is not checked, and nothing here has
// been run against it. The Unix rule is followlink_unix.go's.
func resolveTrusted(path string) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		to, _ := os.Readlink(path)
		return "", fmt.Errorf("%s is a symbolic link to %s, which does not resolve: %w", path, to, err)
	}
	return real, nil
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
