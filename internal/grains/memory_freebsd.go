package grains

import "golang.org/x/sys/unix"

// freebsdAvailable is psutil's free + inactive + cache pages, read through
// sysctl(3) rather than sysctl(8). The memusage beacon reads this every
// poll, and the five forks it took cost a node about 35 ms of CPU a
// round: forking a process the size of a running node costs several times
// what it costs a test binary (issue 1284). v_cache_count is gone since
// FreeBSD 12 on some builds and reads as zero on others; absent counts as
// zero, which is what psutil adds.
func freebsdAvailable() (int64, bool) {
	pageSize, err := unix.SysctlUint32("vm.stats.vm.v_page_size")
	if err != nil || pageSize == 0 {
		return 0, false
	}
	free, err := unix.SysctlUint32("vm.stats.vm.v_free_count")
	if err != nil {
		return 0, false
	}
	inactive, err := unix.SysctlUint32("vm.stats.vm.v_inactive_count")
	if err != nil {
		return 0, false
	}
	cache, _ := unix.SysctlUint32("vm.stats.vm.v_cache_count")
	pages := int64(free) + int64(inactive) + int64(cache)
	return pages * int64(pageSize) / (1024 * 1024), true
}
