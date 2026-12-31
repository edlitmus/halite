package beacon

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// holder counts the resources a holding beacon opened and closed.
type holder struct {
	mu             sync.Mutex
	opened, closed int
}

func (h *holder) counts() (int, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.opened, h.closed
}

// holdingEngine has one beacon that opens a resource on its first poll
// and keeps it, the way the kqueue beacon keeps its queue.
func holdingEngine(t *testing.T, h *holder) *Engine {
	t.Helper()
	reg := NewRegistry()
	reg.Add(Module{
		Name: "held",
		Doc:  "holds a resource between polls",
		Fn: func(_ *exec.Context, in *Instance) ([]Event, error) {
			return nil, in.Hold(func() (any, error) {
				h.mu.Lock()
				defer h.mu.Unlock()
				h.opened++
				return h.opened, nil
			}, func(any) error { return nil })
		},
		Close: func(any) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.closed++
		},
	})
	rec := newRecorder()
	return &Engine{
		Registry: reg,
		Tick:     5 * time.Millisecond,
		Context:  func() *exec.Context { return &exec.Context{Ctx: context.Background()} },
		Send:     rec.Send,
	}
}

func waitOpened(t *testing.T, h *holder, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if opened, _ := h.counts(); opened >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	opened, _ := h.counts()
	t.Fatalf("the beacon opened %d resources, want %d", opened, want)
}

// A beacon that holds a kernel watch between polls must give it back
// whenever its instance goes away, or every `beacons.modify` leaks a
// descriptor until the node runs out (issue 1268). Each way an instance
// goes away is checked: modify, delete, reset, and the engine stopping.
func TestAHeldResourceIsClosedWhenItsBeaconGoesAway(t *testing.T) {
	config := value.MapOf("beacon_data", []any{value.MapOf("interval", int64(1))})
	for _, tc := range []struct {
		name string
		drop func(*Engine, context.CancelFunc) error
	}{
		{"modify", func(e *Engine, _ context.CancelFunc) error { return e.Modify("held", config) }},
		{"delete", func(e *Engine, _ context.CancelFunc) error { return e.Delete("held") }},
		{"reset", func(e *Engine, _ context.CancelFunc) error { return e.Reset() }},
		{"stop", func(_ *Engine, cancel context.CancelFunc) error { cancel(); return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &holder{}
			e := holdingEngine(t, h)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			go func() { _ = e.Run(ctx); close(done) }()
			if err := e.Add("held", config); err != nil {
				t.Fatal(err)
			}
			waitOpened(t, h, 1)

			if err := tc.drop(e, cancel); err != nil {
				t.Fatal(err)
			}
			if tc.name == "stop" {
				<-done
			}
			if _, closed := h.counts(); closed != 1 {
				t.Fatalf("after %s, %d resources were closed, want 1", tc.name, closed)
			}
		})
	}
}

// A released instance refuses to open again, so a poll that was in
// flight when its beacon was replaced cannot leave a watch behind.
func TestAReleasedInstanceDoesNotOpenAgain(t *testing.T) {
	in := &Instance{Name: "held"}
	in.releaseResource(nil)
	opened := false
	err := in.Hold(func() (any, error) { opened = true; return 1, nil }, func(any) error { return nil })
	if err != errClosed || opened {
		t.Fatalf("Hold after release: opened=%v err=%v, want errClosed and nothing opened", opened, err)
	}
}
