//go:build !freebsd && !linux

package builtin

import (
	"os"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// aclStateApplyByDescriptor exists on FreeBSD only so far; elsewhere a
// recursive state still runs getfacl and setfacl on each path's name,
// behind aclTargetUnchanged. #1215.
func aclStateApplyByDescriptor(c *exec.Context, tree *os.Root, root, target string, req aclStateRequest, changes *value.Map) (bool, error) {
	return false, nil
}
