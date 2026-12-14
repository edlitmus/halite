package log

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

// slowValue blocks its own encoding until released, and says when it has
// started, so a test can hold one record mid-encoding.
type slowValue struct {
	entered chan struct{}
	release chan struct{}
}

func (v slowValue) MarshalJSON() ([]byte, error) {
	close(v.entered)
	<-v.release
	return []byte(`"slow"`), nil
}

// lockedBuffer is a writer safe for the test to read while the logger writes.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// **One record's encoding does not hold up another's write.** The lock
// covered json.Marshal as well as the write, so every caller waited out
// every other's encoding: on r720 a relay had 551,769 goroutines queued on
// it, its own session among them, while the holder was inside json.Marshal
// (DIVERGENCE 5.808.10). With one record stuck mid-encoding, another is
// written.
func TestOneRecordsEncodingDoesNotHoldUpAnothersWrite(t *testing.T) {
	out := &lockedBuffer{}
	l, err := New(Options{Level: Info, Format: JSON, Stderr: out})
	if err != nil {
		t.Fatal(err)
	}
	slow := slowValue{entered: make(chan struct{}), release: make(chan struct{})}
	stuck := make(chan struct{})
	go func() {
		l.Info("the slow one", "value", slow)
		close(stuck)
	}()
	select {
	case <-slow.entered:
	case <-time.After(5 * time.Second):
		close(slow.release)
		t.Fatal("the slow value was never encoded")
	}
	wrote := make(chan struct{})
	go func() {
		l.Info("the quick one")
		close(wrote)
	}()
	select {
	case <-wrote:
	case <-time.After(2 * time.Second):
		close(slow.release)
		<-stuck
		t.Fatal("a record waited for another record's encoding to finish")
	}
	close(slow.release)
	<-stuck
	out.mu.Lock()
	defer out.mu.Unlock()
	if !bytes.Contains(out.buf.Bytes(), []byte(`"the quick one"`)) || !bytes.Contains(out.buf.Bytes(), []byte(`"slow"`)) {
		t.Errorf("both records should be written; got %q", out.buf.String())
	}
}
