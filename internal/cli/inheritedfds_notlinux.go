//go:build unix && !linux

package cli

// descriptorCandidates is the whole range here. macOS has /dev/fd, but its
// soft limit is small enough that the range is cheap, and one path that
// every other platform shares is one path to test.
func descriptorCandidates() []int { return descriptorRange() }
