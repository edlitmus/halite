package yaml

import (
	"strings"
	"testing"
	"time"
)

// A long line of tabs inside a flow collection parses in time linear in
// its length. Each tab scanned back to the line's start, so a megabyte of
// them was half a trillion comparisons (finding 116 of the 2026-12-10
// audit, DIVERGENCE 5.944). A quarter of that took seconds before; it
// takes milliseconds now, and the bound leaves room for a slow machine.
func TestALongLineOfTabsInAFlowCollectionParsesQuickly(t *testing.T) {
	doc := "key: [a," + strings.Repeat("\t", 256<<10) + "b]\n"
	start := time.Now()
	_, _, _ = Parse([]byte(doc), Options{})
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("256 KiB of tabs in a flow sequence took %s to parse", took)
	}
}
