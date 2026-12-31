package builtin

import "github.com/halostat/halostat/internal/winsec"

// linkOwnerUntrusted names the owner of the link at path when it is not
// one resolveTrusted may follow, and is "" when it is.
func linkOwnerUntrusted(path string) (string, error) { return winsec.LinkOwnerUntrusted(path) }
