//go:build !linux

package beacon

import (
	"fmt"
	"runtime"

	"github.com/halostat/halostat/internal/exec"
)

// The fanotify beacon is Linux only; the registry's Platforms refuses it
// elsewhere before this can run.
func fanotifyBeacon(*exec.Context, *Instance) ([]Event, error) {
	return nil, fmt.Errorf("the fanotify beacon does not run on %s", runtime.GOOS)
}

func closeFanotify(any) {}

func fanotifyUsable() error {
	return fmt.Errorf("the fanotify beacon does not run on %s", runtime.GOOS)
}
