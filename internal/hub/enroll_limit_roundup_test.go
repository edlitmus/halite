package hub

import (
	"testing"
	"time"
)

// Retry-After is rounded up, so a node that returns at the second it was
// told is admitted. At 600 ms into a ten-second drain, 9.4 s remain; to the
// nearest second that is 9, and a node that waited 9 was refused again.
func TestRetryAfterIsRoundedUpNotToTheNearestSecond(t *testing.T) {
	l := newEnrollLimit()
	start := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	for range 3 {
		if wait := l.admit("src", start, 0.1, 3); wait != 0 {
			t.Fatalf("inside the burst: told to wait %s", wait)
		}
	}
	for _, tc := range []struct {
		elapsed time.Duration
		want    time.Duration
	}{
		{0, 10 * time.Second},
		{600 * time.Millisecond, 10 * time.Second},
		{1 * time.Second, 9 * time.Second},
		{1400 * time.Millisecond, 9 * time.Second},
		{9600 * time.Millisecond, time.Second},
	} {
		if got := l.admit("src", start.Add(tc.elapsed), 0.1, 3); got != tc.want {
			t.Errorf("%s in: Retry-After %s, want %s", tc.elapsed, got, tc.want)
		}
	}
}
