package log

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gateWriter holds its first Write until released, so a test can watch
// lines queue behind it.
type gateWriter struct {
	first   sync.Once
	entered chan struct{}
	release chan struct{}
	mu      sync.Mutex
	writes  []string
}

func (w *gateWriter) Write(p []byte) (int, error) {
	w.first.Do(func() {
		close(w.entered)
		<-w.release
	})
	w.mu.Lock()
	w.writes = append(w.writes, string(p))
	w.mu.Unlock()
	return len(p), nil
}

// Lines logged while another is being written go out together, in one
// Write, rather than a line at a time under the lock (DIVERGENCE
// 5.808.19); and a caller still returns only once its own line is out.
func TestLinesThatQueueAreWrittenTogether(t *testing.T) {
	w := &gateWriter{entered: make(chan struct{}), release: make(chan struct{})}
	parent, err := New(Options{Level: Info, Format: Console, Stderr: w})
	if err != nil {
		t.Fatal(err)
	}
	fixed(parent)
	child := parent.With("component", "relay")

	var returned atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); parent.Info("first"); returned.Add(1) }()
	select {
	case <-w.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the first line was never written")
	}

	const queued = 40
	for i := 0; i < queued; i++ {
		l := parent
		if i%2 == 1 {
			l = child
		}
		wg.Add(1)
		go func() { defer wg.Done(); l.Info(fmt.Sprintf("line %d", i)); returned.Add(1) }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		parent.out.mu.Lock()
		n := len(parent.out.queue)
		parent.out.mu.Unlock()
		if n == queued {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d lines queued", n, queued)
		}
		time.Sleep(time.Millisecond)
	}
	if n := returned.Load(); n != 0 {
		t.Fatalf("%d callers returned before their line was written", n)
	}
	close(w.release)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the queued lines were never answered")
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.writes) != 2 {
		t.Fatalf("%d writes, want 2: the first line, then the %d queued behind it", len(w.writes), queued)
	}
	lines := strings.Split(strings.TrimSuffix(w.writes[1], "\n"), "\n")
	if len(lines) != queued {
		t.Fatalf("the second write holds %d lines, want %d:\n%s", len(lines), queued, w.writes[1])
	}
	seen := map[string]bool{}
	for _, l := range lines {
		if seen[l] {
			t.Errorf("written twice: %q", l)
		}
		seen[l] = true
	}
	for i := 0; i < queued; i++ {
		want := fmt.Sprintf("info: line %d", i)
		if !seen[want] {
			t.Errorf("missing %q", want)
		}
	}
}
