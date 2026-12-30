package cli

import (
	"os"
	"strconv"
)

// descriptorCandidates lists the numbers worth asking about. /proc/self/fd
// names only what is open, so a limit of half a million costs nothing.
// The directory's own descriptor is in the list and is closed again before
// it is read, so the F_GETFD that follows finds it gone.
func descriptorCandidates() []int {
	dir, err := os.Open("/proc/self/fd")
	if err != nil {
		// No /proc, as in a bare chroot: ask about every number.
		return descriptorRange()
	}
	names, err := dir.Readdirnames(-1)
	dir.Close()
	if err != nil {
		return descriptorRange()
	}
	var fds []int
	for _, name := range names {
		if fd, err := strconv.Atoi(name); err == nil && fd >= 3 {
			fds = append(fds, fd)
		}
	}
	return fds
}
