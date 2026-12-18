package template

import (
	"strings"
	"testing"
	"time"
)

// groupZeroPaddedByLoop is the algorithm groupZeroPadded replaced, kept to
// hold the new one to the same answers.
func groupZeroPaddedByLoop(digits string, width, every int, sep byte) string {
	for {
		if g := group(digits, every, sep); len(g) >= width {
			return g
		}
		digits = "0" + digits
	}
}

func TestZeroPaddedGroupingMatchesTheLoopItReplaced(t *testing.T) {
	for _, sep := range []byte{',', '_', 0} {
		for _, every := range []int{3, 4} {
			for _, digits := range []string{"0", "7", "1234", "123456789"} {
				for width := 0; width <= 40; width++ {
					want := groupZeroPaddedByLoop(digits, width, every, sep)
					if got := groupZeroPadded(digits, width, every, sep); got != want {
						t.Errorf("%q width %d every %d sep %q: %q, want %q", digits, width, every, sep, got, want)
					}
				}
			}
		}
	}
}

// A width of millions was a quadratic loop (DIVERGENCE 5.898).
func TestAWideZeroPaddedGroupingIsLinear(t *testing.T) {
	start := time.Now()
	g := groupZeroPadded("1234", 2_000_000, 3, ',')
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("a width of two million took %v", took)
	}
	if len(g) < 2_000_000 || !strings.HasSuffix(g, "0,001,234") {
		t.Errorf("got %d bytes ending %q", len(g), g[len(g)-12:])
	}
}
