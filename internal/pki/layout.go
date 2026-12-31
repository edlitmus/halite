package pki

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/fileperm"
)

// Role is which service a key directory belongs to.
//
// `pki_dir` is a root, and each role keeps its key material in a directory of
// its own under it. The hub and the node used to share one flat directory, so
// on a hub host a node's renewal wrote the bundle it was sent over the hub's
// own ca.crt: during a CA rotation that appended the ML-DSA-87 CA to the
// hub's bundle on every renewal, the hub saw its CAs change, asked the node
// to renew again, and used up the node's limit of eight renewals
// (issue 997 item 3, DIVERGENCE 5.836).
type Role string

const (
	// RoleHub is the hub and everything that holds the hub's side of the
	// trust: `halostat-hub`, and `halostat-api`, whose operator certificate
	// is issued by the hub's CA and lives beside it.
	RoleHub Role = "hub"
	// RoleNode is `halostat-node`.
	RoleNode Role = "node"
)

// RoleFiles is the one place a pki_dir root becomes a role's directory.
// No I/O. Every caller that has a root goes through here or through
// OpenRole, so the hub's path and the node's cannot be spelled two ways.
func RoleFiles(root string, role Role) Files {
	return Files{Dir: filepath.Join(root, string(role))}
}

// RandomKeyFile is the template random key's name. It is declared in
// internal/render, which pki must not import; layout_test.go holds the two
// equal.
const randomKeyFile = "template-random.key"

type ownership int

const (
	ownedByNobody ownership = iota
	ownedByHub
	ownedByNode
	sharedByBoth
)

// whoOwns says which role a top-level file of the old flat layout belongs to.
//
// Prefixes rather than a closed list, because the hub and node make files
// whose names carry a timestamp or a suffix (`node.key.renewed.<time>`,
// `hub.key.replaced.<time>`, `node.crt.new`), and a list would leave those
// behind at the top level to be found by somebody later. A name this does
// not recognise is left where it is and is not the migration's to move.
//
// Three files are in both roles' use on a shared host, and are the reason
// this is more than a prefix check: ca.crt is the hub's CA bundle and the
// node's trust copy; ca-retired.crt is what a rotation retired, kept by the
// hub on `finish` and by the node when it adopts a bundle; and
// template-random.key is one key read by both (DIVERGENCE 5.799).
func whoOwns(name string) ownership {
	switch name {
	case CACertFile, CARetiredFile, randomKeyFile:
		return sharedByBoth
	case CAKeyFile:
		return ownedByHub
	}
	switch {
	// node- as well as node.: the ML-DSA-87 pair is node-mldsa87.*, and
	// with node. alone a rolled-back node's pair stayed at the top level.
	case strings.HasPrefix(name, "node."), strings.HasPrefix(name, "node-"):
		return ownedByNode
	case strings.HasPrefix(name, "ca-"),
		strings.HasPrefix(name, "hub."),
		strings.HasPrefix(name, "hub-"),
		strings.HasPrefix(name, OperatorPrefix),
		strings.HasPrefix(name, "extension-"),
		strings.HasPrefix(name, "signer-"):
		return ownedByHub
	}
	return ownedByNobody
}

// migrationAction is one thing OpenRole did, or would do, to one file.
type migrationAction struct {
	name   string
	kind   string // "moved", "copied", "already moved"
	reason string
}

func (a migrationAction) String() string {
	if a.reason == "" {
		return fmt.Sprintf("%s %s", a.kind, a.name)
	}
	return fmt.Sprintf("%s %s (%s)", a.kind, a.name, a.reason)
}

// OpenRole is RoleFiles after bringing an old flat pki_dir up to the layout.
//
// # The migration
//
// Before this layout, `<root>/ca.key`, `<root>/node.key` and the rest sat
// side by side. When a role starts and finds files of its own at the top
// level, they move into its directory, one rename each. A rename keeps the
// owner, the mode and the inode, so nothing about the files changes but
// where they are, and a crash between two renames loses nothing: the next
// start finds the remainder at the top level, beside a directory that does
// not have them, and finishes.
//
// It does not trigger on "the directory is absent" for exactly that reason.
// It reconciles every time, which costs one ReadDir of a small directory.
//
// # What is refused
//
// A file at the top level whose name is also in the role's directory with
// different bytes is not something this can resolve: the top-level one may
// be the key a node still uses, or the one an old binary wrote after a
// downgrade. Nothing is moved, and the error names every such file. The
// same bytes in both places is a rename that was interrupted after the copy
// of a shared file and is cleaned up.
//
// # The shared files
//
// On a host that runs a hub and a node the top-level ca.crt is both the
// hub's bundle and the node's trust copy, and whichever role starts first has
// to leave the other able to find its own. The test is whether the other
// role's own files are still at the top level: the node's are node.key and
// node.crt, the hub's is ca.key, which only a hub has. If they are, the
// shared file is *copied* and the original stays for the other role to take;
// if not, there is nobody else to leave it for and it is moved. So the last
// role to migrate takes the original, a hub-only host moves ca.crt, and a
// node-only host moves it too. The copy keeps the original's mode, and its
// owner when this process is root.
//
// # What is not handled
//
// relay_pki_dir is a separate setting, an identity the relay holds as a node
// of its upstream, and is not under this. An old binary started on a migrated
// directory will not find its files; going back means moving them up again.
func OpenRole(root string, role Role, report func(string)) (Files, error) {
	files := RoleFiles(root, role)
	if err := reconcileLegacy(root, role, files, report); err != nil {
		return files, err
	}
	return files, nil
}

// maxMigrationAttempts bounds the retry when a file this plan relied on has
// gone: the hub and the node starting at once on a shared host, one taking
// the original of ca.crt while the other copies it.
const maxMigrationAttempts = 3

var errCannotList = errors.New("the key directory cannot be listed by this account")

func reconcileLegacy(root string, role Role, files Files, report func(string)) error {
	var err error
	for attempt := 0; attempt < maxMigrationAttempts; attempt++ {
		var actions []migrationAction
		actions, err = reconcileOnce(root, role, files)
		for _, a := range actions {
			if report != nil {
				report("pki_dir layout: " + a.String() + " into " + files.Dir)
			}
		}
		if errors.Is(err, errCannotList) {
			if report != nil {
				report("pki_dir layout: not checked, " + err.Error())
			}
			return nil
		}
		if err == nil || !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return err
}

func reconcileOnce(root string, role Role, files Files) ([]migrationAction, error) {
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if errors.Is(err, fs.ErrPermission) {
		// An account that may not list pki_dir may not move anything in it
		// either, and the reads that follow say so in their own words. Failing
		// here instead would stop `doctor` run by the wrong account from
		// reporting anything at all.
		return nil, fmt.Errorf("%w: %v", errCannotList, err)
	}
	if err != nil {
		return nil, fmt.Errorf("reading the key directory %s: %w", root, err)
	}
	var top []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			top = append(top, e.Name())
		}
	}

	mine := ownedByHub
	if role == RoleNode {
		mine = ownedByNode
	}
	otherIsHere := otherRoleHasFilesAt(role, top)

	var plan []migrationAction
	var conflicts []string
	for _, name := range top {
		switch whoOwns(name) {
		case mine:
			same, exists, err := sameAsInRoleDir(root, files, name)
			switch {
			case err != nil:
				return nil, err
			case !exists:
				plan = append(plan, migrationAction{name: name, kind: "moved"})
			case same:
				plan = append(plan, migrationAction{name: name, kind: "already moved", reason: "identical copy removed from the top level"})
			default:
				conflicts = append(conflicts, name)
			}
		case sharedByBoth:
			if files.Exists(name) {
				// The role's copy is there, so the top-level one is the other
				// role's. They differ once either has been renewed, which is
				// the whole point of separating them.
				continue
			}
			if otherIsHere {
				plan = append(plan, migrationAction{name: name, kind: "copied", reason: "the other role on this host still has its own files here"})
			} else {
				plan = append(plan, migrationAction{name: name, kind: "moved"})
			}
		}
	}
	if len(conflicts) > 0 {
		sort.Strings(conflicts)
		return nil, fmt.Errorf("%s holds files of the old layout beside %s, which already has different files of the same names: %s. "+
			"This looks like a migration that was interrupted and then something else wrote the directory, or an older binary was run after the move. "+
			"Nothing was moved. Decide which copy of each file is the one in use, then remove or move the other",
			root, files.Dir, strings.Join(conflicts, ", "))
	}
	if len(plan) == 0 {
		return nil, nil
	}

	if err := ensureRoleDir(root, files); err != nil {
		return nil, err
	}
	var done []migrationAction
	for _, a := range plan {
		if err := apply(root, files, a); err != nil {
			return done, fmt.Errorf("migrating %s into %s: %w", a.name, files.Dir, err)
		}
		done = append(done, a)
	}
	return done, nil
}

// otherRoleHasFilesAt reports whether, in the top level, the role that is not
// starting still has files of its own to find.
func otherRoleHasFilesAt(role Role, top []string) bool {
	for _, name := range top {
		switch {
		case role == RoleHub && whoOwns(name) == ownedByNode:
			return true
		case role == RoleNode && name == CAKeyFile:
			return true
		}
	}
	return false
}

func sameAsInRoleDir(root string, files Files, name string) (same, exists bool, err error) {
	have, err := atomicfile.Read(files.Path(name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	old, err := atomicfile.Read(filepath.Join(root, name))
	if err != nil {
		return false, true, err
	}
	return bytes.Equal(have, old), true, nil
}

// ensureRoleDir makes the directory with the owner of the root it sits in,
// so that what is moved or made there is owned like the rest of pki_dir
// (DIVERGENCE 5.834): a root-run migration must not leave a root-owned
// directory inside one that belongs to the hub's account.
func ensureRoleDir(root string, files Files) error {
	if err := files.Ensure(); err != nil {
		return err
	}
	return fileperm.InheritOwner(files.Dir, root)
}

func apply(root string, files Files, a migrationAction) error {
	from := filepath.Join(root, a.name)
	to := files.Path(a.name)
	switch a.kind {
	case "moved":
		return atomicfile.Rename(from, to)
	case "already moved":
		return os.Remove(from)
	default:
		return copyKeepingOwner(from, to)
	}
}

func copyKeepingOwner(from, to string) error {
	data, err := atomicfile.Read(from)
	if err != nil {
		return err
	}
	info, err := os.Stat(from)
	if err != nil {
		return err
	}
	return atomicfile.WritePrepared(to, data, info.Mode().Perm(), func(tmp *os.File) error {
		return fileperm.InheritOwnerFile(tmp, from)
	})
}
