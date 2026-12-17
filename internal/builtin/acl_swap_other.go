//go:build !unix

package builtin

// aclTargetUnchanged has nothing to check where getfacl and setfacl do
// not run.
func aclTargetUnchanged(root, target string) error { return nil }
