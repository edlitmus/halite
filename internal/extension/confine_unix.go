//go:build unix

package extension

import (
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"syscall"

	"github.com/halostat/halostat/internal/bridge"
	"github.com/halostat/halostat/internal/fileperm"
)

// The pieces that let an extension run as `extension_user` (DIVERGENCE
// 5.862). Each one exists because the account the extension drops to is
// not the account that fetched it, and nothing had made the two agree:
// the bundle was the fetcher's alone (0700 and 0600), its working
// directory was made 0700 by the fetcher, and both sat inside a
// `state_dir` the account could not enter. The first start failed
// `fork/exec <executable>: permission denied`, naming the executable
// rather than any of the three.

// ConfinedSupported says whether this platform drops an extension to
// another account at all. Windows refuses to (bridge.applyPlatform).
const ConfinedSupported = true

// Account is who a confined extension runs as.
type Account struct {
	Name     string
	UID, GID int
}

// LookupAccount resolves `extension_user` and `extension_group` the way
// the drop itself does, so that what is shared with the account and the
// account the process becomes cannot disagree.
func LookupAccount(user, group string) (*Account, error) {
	uid, gid, err := bridge.AccountIDs(user, group)
	if err != nil {
		return nil, err
	}
	// Bounded once here, because every chown below takes an int: on a
	// 32-bit platform an id above MaxInt32 would wrap to a negative one,
	// and -1 to a chown means "leave this unchanged".
	if uid > math.MaxInt32 || gid > math.MaxInt32 {
		return nil, fmt.Errorf("the account %s has uid %d and gid %d, and an extension account's must be below 2^31", user, uid, gid)
	}
	return &Account{Name: user, UID: int(uid), GID: int(gid)}, nil
}

// CanDrop says why this process cannot start another as a different
// account, or nil. Only root can; a hub running as its own account with
// `extension_user` set failed every start with "operation not permitted",
// naming the executable rather than the setting.
func CanDrop() error {
	if euid := os.Geteuid(); euid != 0 {
		return fmt.Errorf("extension_user is set, and only root can start a process as another account; "+
			"this process runs as uid %d, so no extension is started. Run it as root, or unset extension_user", euid)
	}
	return nil
}

// ConfinedRoot is where a program keeps its extensions when they run as
// `extension_user`: beside `state_dir`, never inside it. The state
// directory stays 0700, the program's alone, and the account is given a
// way to its bundle and its working directory and to nothing else there.
func ConfinedRoot(stateDir string) string { return filepath.Clean(stateDir) + "-ext" }

// Confine is what a program does when `extension_user` is set, before it
// loads or fetches an extension: refuse unless it can drop to another
// account, resolve the account, and make the cache and the working root
// usable by it. Nil and no error when user is empty.
func Confine(user, group, bundles, work string) (*Account, error) {
	if user == "" {
		return nil, nil
	}
	if err := CanDrop(); err != nil {
		return nil, err
	}
	acct, err := LookupAccount(user, group)
	if err != nil {
		return nil, err
	}
	if err := PrepareConfinedDirs(bundles, work, acct); err != nil {
		return nil, fmt.Errorf("preparing the extension directories for %s: %w", user, err)
	}
	return acct, nil
}

// PrepareConfinedDirs makes the cache and the working directories' parent
// usable by the account and by nobody else: the cache owned by this
// process and the account's group, 0750, which the account may read and
// search but not change; the working root 0711, which it may pass
// through to its own directory but not list.
//
// The working root first: os.MkdirAll gives the parents it makes the
// leaf's mode, so made the other way round `<state_dir>-ext` came out
// 0750 and owned by root's group, and the account could reach neither.
func PrepareConfinedDirs(bundles, work string, acct *Account) error {
	for _, d := range []struct {
		path string
		mode os.FileMode
		gid  int
	}{
		{work, 0o711, -1},
		{bundles, 0o750, acct.GID},
	} {
		if err := fileperm.MkdirAll(d.path, d.mode); err != nil {
			return err
		}
		if err := lchownDir(d.path, -1, d.gid); err != nil {
			return err
		}
		if err := fileperm.Apply(d.path, d.mode); err != nil {
			return err
		}
	}
	return nil
}

// shareBundle gives a verified bundle, still in staging, to the account's
// group: directories and the manifest's executables 0750, everything else
// 0640. Owned by this process still, so the extension can read and run
// its bundle and cannot change it; nobody else can read it, which is what
// the 0700 and 0600 it replaces were for. Every path in staging was
// written by the sync itself, but it is walked without following links
// all the same.
func shareBundle(dir string, manifest *Manifest, gid int) error {
	executable := map[string]bool{}
	for _, rel := range manifest.Executables {
		executable[filepath.Join(dir, filepath.FromSlash(rel))] = true
	}
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		mode := os.FileMode(0o640)
		switch {
		case entry.Type()&fs.ModeSymlink != 0:
			return fmt.Errorf("%s is a link, which a bundle does not hold", path)
		case entry.IsDir() || executable[path]:
			mode = 0o750
		}
		if err := os.Lchown(path, -1, gid); err != nil {
			return err
		}
		return fileperm.Apply(path, mode)
	})
}

// shareParent gives the account's group passage through a directory the
// sync made above a bundle (`<cache>/<name>`), which install makes 0700.
func shareParent(dir string, gid int) error {
	if err := lchownDir(dir, -1, gid); err != nil {
		return err
	}
	return fileperm.Apply(dir, 0o750)
}

// prepareWorkDir makes an extension's working directory and gives it to
// the account, 0700.
//
// Only the directory itself changes hands, never what is in it. After its
// first run the account owns it, and could leave a hard link there to any
// file on the machine; a recursive chown run as root would then give that
// file away. A directory left by a run before this, as the agent, keeps
// its contents the agent's: the extension can add files and cannot change
// those.
func prepareWorkDir(dir string, acct *Account) error {
	if err := fileperm.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := lchownDir(dir, acct.UID, acct.GID); err != nil {
		return err
	}
	return fileperm.Apply(dir, 0o700)
}

// lchownDir changes the owner of a directory, refusing anything else: the
// paths here are made by this process inside directories only it may
// write, so a link in their place is a fault, not something to follow.
func lchownDir(path string, uid, gid int) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory (%s)", path, info.Mode().Type())
	}
	return os.Lchown(path, uid, gid)
}

// checkReachable says whether the account can get to path and use it: it
// must be able to search every directory above it, and to read and
// execute (an executable) or read, write and search (a working directory)
// the path itself.
//
// It reads the modes rather than trying as the account, which would need
// a process of that account's. Supplementary groups are not consulted, so
// a directory reachable only through one is reported as unreachable: a
// false refusal names the directory to fix, and a false pass would be the
// failure this replaces.
func checkReachable(path string, acct *Account, need os.FileMode) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	var dirs []string
	for d := filepath.Dir(abs); ; d = filepath.Dir(d) {
		dirs = append([]string{d}, dirs...)
		if d == filepath.Dir(d) {
			break
		}
	}
	for _, d := range dirs {
		if err := allows(d, acct, 0o1); err != nil {
			return err
		}
	}
	return allows(abs, acct, need)
}

// allows checks one path's mode against what the account needs, as the
// kernel would: the owner's bits if it is the owner, else the group's if
// the group is its group, else everyone else's.
func allows(path string, acct *Account, need os.FileMode) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	perm := info.Mode().Perm()
	var granted os.FileMode
	switch {
	case acct.UID == 0:
		return nil
	case uint64(st.Uid) == uint64(acct.UID):
		granted = perm >> 6 & 0o7
	case uint64(st.Gid) == uint64(acct.GID):
		granted = perm >> 3 & 0o7
	default:
		granted = perm & 0o7
	}
	if granted&need != need {
		return fmt.Errorf("the account %s cannot reach %s: it is %04o, owned by uid %d and gid %d",
			acct.Name, path, perm, st.Uid, st.Gid)
	}
	return nil
}
