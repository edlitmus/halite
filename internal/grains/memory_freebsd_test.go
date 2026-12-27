package grains

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// The in-process read must agree with sysctl(8), which it replaced and
// which the hand check in ledger 5.988 was made against. Memory moves
// between the two reads, so they are held to 2% of physical memory.
func TestFreeBSDAvailableMemoryAgreesWithSysctlCommand(t *testing.T) {
	read := func(name string) int64 {
		out, err := exec.Command("sysctl", "-n", name).Output()
		if err != nil {
			t.Fatalf("sysctl %s: %v", name, err)
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
		if err != nil {
			t.Fatalf("sysctl %s said %q", name, out)
		}
		return n
	}
	want := (read("vm.stats.vm.v_free_count") + read("vm.stats.vm.v_inactive_count") +
		read("vm.stats.vm.v_cache_count")) * read("vm.stats.vm.v_page_size") / (1024 * 1024)
	physical := read("hw.physmem") / (1024 * 1024)

	got, ok := freebsdAvailable()
	if !ok {
		t.Fatal("no figure from sysctl(3)")
	}
	if diff := got - want; diff > physical/50 || diff < -physical/50 {
		t.Errorf("sysctl(3) says %d MiB available, sysctl(8) %d MiB, of %d MiB", got, want, physical)
	}
}
