//go:build !unix

package fileperm

// InheritOwner does nothing where there is no uid to inherit. Windows
// files take their permissions from the directory's ACL already, which
// is the behaviour this restores elsewhere.
func InheritOwner(path, dir string) error { return nil }
