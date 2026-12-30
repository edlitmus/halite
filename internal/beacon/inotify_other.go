//go:build !linux

package beacon

import (
	"fmt"
	"runtime"

	"github.com/halostat/halostat/internal/exec"
)

// The inotify beacon is Linux only; the registry's Platforms refuses it
// elsewhere before this can run.
func inotifyBeacon(*exec.Context, *Instance) ([]Event, error) {
	return nil, fmt.Errorf("the inotify beacon does not run on %s", runtime.GOOS)
}

func closeInotify(any) {}
