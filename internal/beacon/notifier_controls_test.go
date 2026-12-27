//go:build freebsd || darwin || linux

package beacon

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// The SPEC 16.3 controls against the kernel-notified beacons themselves,
// each case one row of issue 1278. They were written to fail on the
// engine and beacons as they stood, measured by the Windows stand-in in
// #1274's comments and not yet by the real beacons.
//
// notifierCase, from the platform's own file, names a beacon that runs
// here, a directory it may watch, and the configuration that watches it.
type notifierCase struct {
	name string
	// dir is a fresh directory the beacon may watch; it may skip the test.
	dir func(t *testing.T) string
	// config is the beacon's list items, YAML, watching dir.
	config func(dir string) string
}

// notifierEngine is an engine over one configured notifier, on a clock
// the test moves, so the rate limit refills when the test says.
func notifierEngine(t *testing.T, c notifierCase, dir, extra string) (*Engine, *Instance, *time.Time) {
	t.Helper()
	in := parseConfig(t, "beacons:\n  "+c.name+":\n"+c.config(dir)+extra)[0]
	e, _ := testEngine(t, in, nothingToPoll)
	e.Registry = New()
	e.queue = newCoalescingQueue(10000)
	clock := time.Now()
	e.Now = func() time.Time { return clock }
	if err := e.Check(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.release(in) })
	return e, in, &clock
}

// reported polls, a second apart on the engine's clock and 20 ms apart on
// the wall's, for as long as within, and adds up the events about path:
// the queue's count, since identical events may have been folded into
// one that says how many it stands for.
func reported(e *Engine, in *Instance, clock *time.Time, path string, within time.Duration) int {
	total := 0
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		*clock = clock.Add(time.Second)
		e.once(in)
		e.queue.mu.Lock()
		for _, q := range e.queue.items {
			if q.data["path"] == path {
				total += max(q.count, 1)
			}
		}
		e.queue.items = nil
		e.queue.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	return total
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func eachNotifier(t *testing.T, run func(t *testing.T, c notifierCase)) {
	for _, c := range notifierCases() {
		t.Run(c.name, func(t *testing.T) { run(t, c) })
	}
}

// A change made while a state run is in progress is the run's, however
// late the poll that would have collected it.
func TestANotifierForgetsAChangeMadeDuringAStateRunItWasPolledIn(t *testing.T) {
	eachNotifier(t, func(t *testing.T, c notifierCase) {
		dir := c.dir(t)
		e, in, clock := notifierEngine(t, c, dir, "    - disable_during_state_run: True\n")
		var running atomic.Bool
		e.StateRunning = running.Load
		e.once(in)

		running.Store(true)
		file := filepath.Join(dir, "during")
		writeFile(t, file, "x")
		time.Sleep(200 * time.Millisecond)
		e.once(in)
		running.Store(false)
		if n := reported(e, in, clock, file, 500*time.Millisecond); n != 0 {
			t.Errorf("a change made during a state run was reported %d time(s) after it", n)
		}
	})
}

// A run that starts and ends between two polls is no less a run.
func TestANotifierForgetsAChangeMadeDuringAStateRunBetweenPolls(t *testing.T) {
	eachNotifier(t, func(t *testing.T, c notifierCase) {
		dir := c.dir(t)
		e, in, clock := notifierEngine(t, c, dir, "    - disable_during_state_run: True\n")
		var running atomic.Bool
		e.StateRunning = running.Load
		e.once(in)

		running.Store(true)
		file := filepath.Join(dir, "between")
		writeFile(t, file, "x")
		time.Sleep(200 * time.Millisecond)
		running.Store(false)
		if n := reported(e, in, clock, file, 500*time.Millisecond); n != 0 {
			t.Errorf("a change made during a run between two polls was reported %d time(s)", n)
		}
		after := filepath.Join(dir, "after")
		writeFile(t, after, "x")
		if n := reported(e, in, clock, after, time.Second); n == 0 {
			t.Error("a change made after the run was not reported")
		}
	})
}

// `onchangeonly` compares readings; three writes are three changes, not
// one reading taken three times.
func TestANotifierReportsEveryWriteUnderOnchangeonly(t *testing.T) {
	eachNotifier(t, func(t *testing.T, c notifierCase) {
		dir := c.dir(t)
		file := filepath.Join(dir, "thrice")
		writeFile(t, file, "0")
		e, in, clock := notifierEngine(t, c, dir, "    - onchangeonly: True\n")
		e.once(in)
		reported(e, in, clock, file, 200*time.Millisecond)

		for i := 1; i <= 3; i++ {
			writeFile(t, file, fmt.Sprint(i))
			if n := reported(e, in, clock, file, 300*time.Millisecond); n == 0 {
				t.Errorf("write %d of the same file was not reported", i)
			}
		}
	})
}

// `delay` waits for a condition to last, and a change does not last: the
// setting is refused rather than accepted and silently never firing.
func TestANotifierRefusesDelay(t *testing.T) {
	eachNotifier(t, func(t *testing.T, c notifierCase) {
		dir := c.dir(t)
		in := parseConfig(t, "beacons:\n  "+c.name+":\n"+c.config(dir)+"    - delay: 5\n")[0]
		e, _ := testEngine(t, in, nothingToPoll)
		e.Registry = New()
		if err := e.Check(); err == nil {
			t.Error("delay was accepted on a beacon that reports changes")
		}
	})
}

// A burst larger than the rate limit waits for later polls rather than
// being thrown away.
func TestANotifierHoldsABurstTheRateLimitRefusesForLaterPolls(t *testing.T) {
	eachNotifier(t, func(t *testing.T, c notifierCase) {
		dir := c.dir(t)
		e, in, clock := notifierEngine(t, c, dir, "    - rate_limit: 10\n")
		e.once(in)
		const files = 50
		for i := range files {
			writeFile(t, filepath.Join(dir, fmt.Sprintf("f%02d", i)), "x")
		}
		time.Sleep(200 * time.Millisecond)
		seen := 0
		deadline := time.Now().Add(3 * time.Second)
		for seen < files && time.Now().Before(deadline) {
			*clock = clock.Add(time.Second)
			e.once(in)
			e.queue.mu.Lock()
			names := map[string]bool{}
			for _, q := range e.queue.items {
				if p, ok := q.data["path"].(string); ok && filepath.Dir(p) == dir {
					names[p] = true
				}
			}
			e.queue.items = nil
			e.queue.mu.Unlock()
			seen += len(names)
			time.Sleep(20 * time.Millisecond)
		}
		if seen < files {
			t.Errorf("%d of %d new files were reported at rate_limit 10, a second of tokens a poll", seen, files)
		}
	})
}
