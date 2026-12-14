//go:build unix

package pki

import (
	"path/filepath"
	"testing"
)

// Run as root, the migration must hand the role directory and the copy it
// makes to the owner of pki_dir, as every other file written here is
// (DIVERGENCE 5.834). A rename needs no chown: it keeps the owner.
func TestARootMigrationHandsTheRoleDirectoryAndTheCopyToThePKIDirectoryOwner(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyHub, legacyNode, legacyShared)
	handed := recordChowns(t)

	files := open(t, root, RoleHub)

	if !handed[filepath.Base(files.Dir)] {
		t.Errorf("the new directory %s was not handed to the owner of %s; handed: %v", files.Dir, root, handed)
	}
	if !handed[CACertFile] {
		t.Errorf("the copy of ca.crt left for the node was not given its original's owner; handed: %v", handed)
	}
	if handed[CAKeyFile] {
		t.Errorf("a renamed key was chowned; a rename keeps its owner")
	}
}
