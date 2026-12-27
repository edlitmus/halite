package beacon

import (
	"testing"
	"time"
)

// offeredEvery offers n different events, spaced apart on a clock the test
// moves, and reports how many the rate limit let through.
func offeredEvery(t *testing.T, limit float64, n int, apart time.Duration) int {
	t.Helper()
	in := instance("service")
	in.RateLimit = limit
	e, _ := testEngine(t, in, nothingToPoll)
	e.queue = newCoalescingQueue(n)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	e.Now = func() time.Time { return now }
	seen := newObservations()
	e.Observe = seen.record

	for i := range n {
		e.offer(in, Event{Suffix: "nginx", Data: map[string]any{"n": i}})
		now = now.Add(apart)
	}
	if passed, refused := seen.get("fired"), seen.get("rate_limited"); passed+refused != n {
		t.Fatalf("%d passed and %d were refused, of %d offered", passed, refused, n)
	}
	return seen.get("fired")
}

// The limit is events per second, and the bucket held at most that many
// tokens. Below one it could never hold a whole token, so `rate_limit: 0.5`
// meant never rather than one every two seconds.
func TestARateLimitLetsThroughTheRateItNames(t *testing.T) {
	cases := []struct {
		name  string
		limit float64
		n     int
		apart time.Duration
		want  int
	}{
		{"below one, well under the rate", 0.5, 100, time.Minute, 100},
		{"below one, at twice the rate", 0.5, 100, time.Second, 50},
		{"below one, in an instant", 0.5, 100, 0, 1},
		{"one, in an instant", 1, 100, 0, 1},
		{"above one, in an instant", 5, 100, 0, 5},
		// A token more than two is not a third event.
		{"a fraction above one, in an instant", 2.5, 100, 0, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := offeredEvery(t, c.limit, c.n, c.apart); got != c.want {
				t.Errorf("rate_limit %v let through %d of %d events %v apart, want %d",
					c.limit, got, c.n, c.apart, c.want)
			}
		})
	}
}
