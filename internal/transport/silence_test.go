package transport

import (
	"testing"
	"time"
)

// A hub that does not say how often it pings -- one older than the
// header -- gives no deadline: the node cannot know what silence means,
// and a guess would drop the healthy streams of a hub that pings rarely.
func TestAStreamFromAHubThatSendsNoIntervalHasNoDeadline(t *testing.T) {
	for _, header := range []string{"", "soon", "0s", "-1s"} {
		if got := silenceLimit(header); got != 0 {
			t.Errorf("header %q gave a limit of %v, want none", header, got)
		}
	}
	if got := silenceLimit("30s"); got != 90*time.Second {
		t.Errorf("a 30 s ping gave a limit of %v, want 90 s", got)
	}
}

// A hub that pings very often still gets MinStreamSilence: three of its
// pings would be a gap a loaded machine misses with nothing wrong.
func TestAFastPingingHubStillGetsTheMinimumSilence(t *testing.T) {
	if got := silenceLimit("20ms"); got != MinStreamSilence {
		t.Errorf("a 20 ms ping gave a limit of %v, want %v", got, MinStreamSilence)
	}
}
