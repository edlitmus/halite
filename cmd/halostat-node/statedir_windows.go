package main

import (
	"fmt"
	"os"
)

// stateEntryTrusted on Windows refuses only a symlink. Ownership there is
// an access list rather than a uid and a mode, the node's directories
// sit under %PROGRAMDATA%\Halostat, whose list the installer sets, and no
// hub runs as a lesser account beside a Windows node; the check that
// matters on unix has nothing to compare here. Recorded as not done in
// DIVERGENCE 5.853 rather than pretended.
func stateEntryTrusted(path string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", path)
	}
	return nil
}
