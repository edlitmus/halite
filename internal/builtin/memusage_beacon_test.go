package builtin

import (
	osexec "os/exec"
	"runtime"
	"testing"

	"github.com/edlitmus/halite/internal/beacon"
	"github.com/edlitmus/halite/internal/grains"
	"github.com/edlitmus/halite/internal/value"
)

// The memusage beacon, against the real status.meminfo and the real
// grains, through the node's own dispatcher (issue 1267).
//
// It failed on every node for as long as it existed: the beacon read an
// "available" figure that status.meminfo never returned, and nothing held
// the two together, because nothing ran the beacon over the real
// function. This test is that pair. It reads this machine's memory, which
// changes nothing, so it runs everywhere rather than behind
// HALITE_SYSTEM_LIVE.
func TestTheMemusageBeaconMeasuresThisMachinesMemory(t *testing.T) {
	if _, ok := grains.MemoryAvailable(); !ok {
		switch runtime.GOOS {
		case "linux", "freebsd", "darwin", "windows":
			t.Fatalf("status.meminfo has no figure for memory available on %s, a platform it is meant to cover", runtime.GOOS)
		}
		t.Skipf("no formula for memory available is known on %s", runtime.GOOS)
	}
	collected, _ := grains.Collect(grains.Options{NodeID: "memusage-test"})
	c := beaconContext()
	c.Grains = collected
	total, _ := collected.Get("mem_total")
	avail, _ := grains.MemoryAvailable()
	t.Logf("mem_total %v MiB, mem_available %d MiB", total, avail)
	if runtime.GOOS == "darwin" {
		// The first macOS run had more memory available than in total;
		// these are the raw figures behind both, kept in the log.
		sysctl, _ := osexec.Command("sysctl", "hw.physmem", "hw.memsize").CombinedOutput()
		vmStat, _ := osexec.Command("vm_stat").CombinedOutput()
		t.Logf("sysctl:\n%s\nvm_stat:\n%s", sysctl, vmStat)
	}

	mod, ok := beacon.New().Lookup("memusage")
	if !ok || mod.Fn == nil {
		t.Fatal("no memusage beacon is built")
	}
	// A threshold of zero is always crossed, so the beacon has to report
	// the figure it measured.
	events, err := mod.Fn(c, &beacon.Instance{Name: "memusage", Args: value.MapOf("percent", "0%")})
	if err != nil {
		t.Fatalf("the memusage beacon failed on %s: %v", runtime.GOOS, err)
	}
	if len(events) != 1 {
		t.Fatalf("the memusage beacon fired %d times at 0%%, want once: %v", len(events), events)
	}
	used, _ := events[0].Data["percent_used"].(float64)
	if used <= 0 || used >= 100 {
		t.Errorf("the memusage beacon says %.2f%% of memory is in use, which no running machine has", used)
	}
	t.Logf("%s: %.1f%% of memory in use", runtime.GOOS, used)

	// And a threshold above any real figure is not crossed.
	events, err = mod.Fn(c, &beacon.Instance{Name: "memusage", Args: value.MapOf("percent", "100%")})
	if err != nil || len(events) != 0 {
		t.Errorf("at 100%% the memusage beacon fired %v (error %v), want nothing", events, err)
	}
}
