//go:build !freebsd && !darwin

package beacon

import (
	"fmt"
	"runtime"

	"github.com/halostat/halostat/internal/exec"
)

// The kqueue beacon is FreeBSD and macOS only; the registry's Platforms
// refuses it elsewhere before this can run.
func kqueueBeacon(*exec.Context, *Instance) ([]Event, error) {
	return nil, fmt.Errorf("the kqueue beacon does not run on %s", runtime.GOOS)
}

func closeKqueue(any) {}
