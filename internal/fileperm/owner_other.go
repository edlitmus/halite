//go:build !unix

package fileperm

import "os"

// InheritOwner does nothing where there is no uid to inherit. Windows
// files take their permissions from the directory's ACL already, which
// is the behaviour this restores elsewhere.
func InheritOwner(path, dir string) error { return nil }

// InheritOwnerFile and InheritOwnerOpen do nothing, as InheritOwner does
// not.
func InheritOwnerFile(f *os.File, dir string) error { return nil }

func InheritOwnerOpen(f *os.File, path, dir string) error { return nil }
