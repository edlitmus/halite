package main

import (
	"testing"
	"time"
)

// Two rotations begun on one day make CAs with different names (issue 1067).
// The name was the UTC date alone, so a `begin` on the day of an earlier,
// finished rotation made a CA named as the one it replaced, and `status`
// and the trust lists named one CA twice (DIVERGENCE 5.834.1).
func TestTwoRotationsBegunOnOneDayNameTheirCAsApart(t *testing.T) {
	morning := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	afternoon := morning.Add(6*time.Hour + 30*time.Second)

	first, second := rotationCAName(morning), rotationCAName(afternoon)

	if first == second {
		t.Fatalf("two rotations on 2026-12-15 both made a CA named %q", first)
	}
	// The zone is named, so an operator in another one reads the right hour.
	if want := "halostat enrollment CA 2026-12-15 09:00:00 UTC"; first != want {
		t.Errorf("rotationCAName = %q, want %q", first, want)
	}
	// Converted to UTC whatever zone the hub's clock gives.
	if got := rotationCAName(morning.In(time.FixedZone("UTC-8", -8*3600))); got != first {
		t.Errorf("the same instant in UTC-8 named the CA %q, want %q", got, first)
	}
}
