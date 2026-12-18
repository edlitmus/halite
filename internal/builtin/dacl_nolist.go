//go:build unix && !linux && !freebsd

package builtin

// dirACL reads no access list here. macOS has one, and it is not read:
// on a Mac a directory's mode is still the only thing judged.
func dirACL(path string) ([]daclEntry, bool, error) { return nil, false, nil }
