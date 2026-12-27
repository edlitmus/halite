package main

import (
	"strings"
	"testing"
)

// The run that filled beastie's table: 20000 nodes against a local hub,
// with kern.maxfiles at 25000. It must be refused, and the same run must
// be let through once the table is the size loader.conf asks for.
func TestARunThatWouldFillTheHostFileTableIsRefused(t *testing.T) {
	need := 20000 * descriptorsPerConnection("127.0.0.1:4510")
	err := headroomError(need, 25000, 1350)
	if err == nil {
		t.Fatalf("a run needing %d descriptors was let into a table of 25000", need)
	}
	for _, want := range []string{"40000", "kern.maxfiles 25000", "1350 open"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not name %q", err, want)
		}
	}
	if err := headroomError(need, 131072, 1350); err != nil {
		t.Errorf("a run that fits was refused: %v", err)
	}
}

func TestOnlyALocalHubCostsTwoDescriptorsAConnection(t *testing.T) {
	for hub, want := range map[string]int{
		"127.0.0.1:4510":    2,
		"[::1]:4510":        2,
		"localhost:4510":    2,
		"192.168.1.57:4510": 1,
		"hub.example:4510":  1,
	} {
		if got := descriptorsPerConnection(hub); got != want {
			t.Errorf("%s: %d descriptors a connection, want %d", hub, got, want)
		}
	}
}

// The reserve is what keeps the rest of the host alive, so a run that
// fits the table but not the table less the reserve is still refused.
func TestARunMustLeaveTheReserveForTheRestOfTheHost(t *testing.T) {
	if err := headroomError(24000, 25000, 0); err == nil {
		t.Error("a run leaving 1000 of 25000 descriptors was let through")
	}
}
