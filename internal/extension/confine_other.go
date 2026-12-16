//go:build !unix

package extension

import (
	"errors"
	"os"
)

// ConfinedSupported is false: this platform does not drop an extension to
// another account, and the bridge refuses one that asks (sandbox_windows).
const ConfinedSupported = false

var errNoDrop = errors.New("an extension account is a Unix arrangement")

// Account is who a confined extension runs as.
type Account struct {
	Name     string
	UID, GID int
}

func LookupAccount(user, group string) (*Account, error) { return nil, errNoDrop }

// ConfinedRoot is unused here: extensions stay where they are, and the
// bridge refuses each one that asks to run as another account.
func ConfinedRoot(stateDir string) string { return "" }

// Confine does nothing here, for the same reason.
func Confine(user, group, bundles, work string) (*Account, error) { return nil, nil }

func CanDrop() error { return errNoDrop }

func PrepareConfinedDirs(bundles, work string, acct *Account) error { return errNoDrop }

func shareBundle(dir string, manifest *Manifest, gid int) error { return errNoDrop }

func shareParent(dir string, gid int) error { return errNoDrop }

func prepareWorkDir(dir string, acct *Account) error { return errNoDrop }

func checkReachable(path string, acct *Account, need os.FileMode) error { return errNoDrop }
