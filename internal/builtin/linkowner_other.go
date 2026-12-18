//go:build !unix && !windows

package builtin

// linkOwnerUntrusted has no owner to read where there is neither Unix
// ownership nor a Windows security descriptor, and trusts every link.
func linkOwnerUntrusted(path string) (string, error) { return "", nil }
