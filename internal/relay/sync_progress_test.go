package relay

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/transport"
)

// logged is the lines a relay logged, kept for a test to read while the
// relay is still logging.
type logged struct {
	mu    sync.Mutex
	lines []string
	seen  chan string
}

func (l *logged) log(_ string, msg string, kv ...any) {
	line := msg
	for i := 0; i+1 < len(kv); i += 2 {
		line += fmt.Sprintf(" %v=%v", kv[i], kv[i+1])
	}
	l.mu.Lock()
	l.lines = append(l.lines, line)
	l.mu.Unlock()
	select {
	case l.seen <- line:
	default:
	}
}

func (l *logged) count(prefix string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, line := range l.lines {
		if len(line) >= len(prefix) && line[:len(prefix)] == prefix {
			n++
		}
	}
	return n
}

const stillTelling = "still telling the upstream the fleet changed"

// **A sync that is slow says so while it runs, and names the part it is
// waiting for.** A relay logged its sync only when the sync finished. In
// RL9 a middle relay reset at a part every 8.3 seconds and logged nothing
// for minutes, while its spool waited behind the sync: it looked dead
// (DIVERGENCE 5.808.13). Here the second of three parts is held until the
// relay has said, at least once, that it is waiting for it.
func TestASlowSyncSaysSoWhileItRuns(t *testing.T) {
	sr := newSyncRelay(t, 2500, 10)
	l := &logged{seen: make(chan string, 64)}
	sr.opts.Log = l.log
	sr.progressEvery = 10 * time.Millisecond
	release := make(chan struct{})
	send := sr.sendFn
	sr.sendFn = func(ctx context.Context, u transport.RelayUpdate) error {
		if len(sr.sent) == 1 {
			<-release
		}
		return send(ctx, u)
	}
	done := make(chan error, 1)
	go func() { done <- sr.sync(context.Background()) }()

	want := stillTelling + "; returns wait until it has been told reset=true parts=1 sent=1000 of=2500 waiting_for_part=2 elapsed="
	deadline := time.After(5 * time.Second)
	for found := false; !found; {
		select {
		case line := <-l.seen:
			found = len(line) >= len(want) && line[:len(want)] == want
		case <-deadline:
			close(release)
			<-done
			l.mu.Lock()
			defer l.mu.Unlock()
			t.Fatalf("a sync held at its second part for 5 s logged no line saying so; it logged %q", l.lines)
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// And nothing after the line saying it finished.
	n := l.count(stillTelling)
	time.Sleep(50 * time.Millisecond)
	if after := l.count(stillTelling); after != n {
		t.Errorf("%d progress line(s) were logged after the sync finished", after-n)
	}
	l.mu.Lock()
	last := l.lines[len(l.lines)-1]
	l.mu.Unlock()
	if prefix := "told the upstream the fleet changed"; len(last) < len(prefix) || last[:len(prefix)] != prefix {
		t.Errorf("the last line is %q, not the one saying the sync finished", last)
	}
}

// **A sync that is quick says nothing more than it did.** 25,000 nodes go
// in 25 parts, which take about a second against a well upstream; at the
// default interval none of that is worth a line.
func TestAQuickSyncLogsOnlyItsEnd(t *testing.T) {
	sr := newSyncRelay(t, 25000, 150)
	l := &logged{seen: make(chan string, 64)}
	sr.opts.Log = l.log
	if err := sr.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := l.count(stillTelling); n != 0 {
		t.Errorf("a quick sync logged %d progress line(s)", n)
	}
	if len(l.lines) != 1 {
		t.Errorf("a quick sync logged %d lines, want the one saying it finished: %q", len(l.lines), l.lines)
	}
}
