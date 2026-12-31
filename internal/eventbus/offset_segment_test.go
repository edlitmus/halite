package eventbus

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// **An offset with a segment below 1 is refused, at once** (audit finding
// 9). parseOffset read the segment with strconv.Atoi and took a negative
// one, and Lag then counted from it up to the oldest segment one step at
// a time: `-9223372036854775808:0`, sent as Last-Event-ID or `from` by
// anyone allowed to follow the bus, held a hub core for about 9.2e18
// iterations, and the request's context could not stop it. Read calls Lag
// before Resolve, so every reader of the bus reached the loop.
// DIVERGENCE 5.859.
func TestAnOffsetBelowTheFirstSegmentIsRefusedAtOnce(t *testing.T) {
	b := newBus(t)
	put(t, b, "halostat/test", nil)
	for _, bad := range []string{"-9223372036854775808:0", "-1:0", "0:0", "00000000:0"} {
		t.Run(bad, func(t *testing.T) {
			done := make(chan error, 2)
			go func() {
				_, _, err := b.Read(bad, nil, 10)
				done <- err
			}()
			go func() {
				_, _, err := b.Resolve(bad)
				done <- err
			}()
			for range 2 {
				select {
				case err := <-done:
					if !errors.Is(err, ErrBadOffset) {
						t.Errorf("%q: %v, want ErrBadOffset", bad, err)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("%q is still being worked on after five seconds", bad)
				}
			}
		})
	}
}

// Lag's count is the difference, not a walk: a subscriber far behind a
// bus that has rotated a long way is answered at once, with the number of
// segments removed from under it, which is what the walk computed.
func TestLagCountsThePrunedSegmentsWithoutWalkingThem(t *testing.T) {
	b := newBus(t)
	b.SegmentBytes = 200
	for i := 0; i < 40; i++ {
		put(t, b, "halostat/test", map[string]any{"i": i, "pad": strings.Repeat("x", 20)})
	}
	b.MaxBytes = 300
	if _, err := b.Prune(); err != nil {
		t.Fatal(err)
	}
	segments, err := b.segments()
	if err != nil {
		t.Fatal(err)
	}
	if segments[0] < 3 {
		t.Fatalf("pruning left segment %d first; the test needs some removed", segments[0])
	}
	var lag *LagError
	if err := b.Lag("00000001:0"); !errors.As(err, &lag) || lag.Segments != segments[0]-1 {
		t.Errorf("Lag from segment 1 with %d first: %v", segments[0], err)
	}
}
