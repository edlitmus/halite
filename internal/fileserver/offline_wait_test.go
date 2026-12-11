package fileserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

// backAfter is a hub that does not answer for the first `down` fetches and
// then serves a file with a digest of the right kind.
type backAfter struct {
	stubHub
	down int
}

func (h *backAfter) FetchFile(context.Context, string, string, string) ([]byte, string, bool, error) {
	h.calls++
	if h.calls <= h.down {
		return nil, "", false, errDown
	}
	return []byte("fresh"), "sha256:" + fresh, false, nil
}

var fresh = func() string { sum := sha256.Sum256([]byte("fresh")); return hex.EncodeToString(sum[:]) }()

func quickly(t *testing.T) {
	t.Helper()
	wait, every := uncachedWait, uncachedEvery
	uncachedWait, uncachedEvery = 200*time.Millisecond, time.Millisecond
	t.Cleanup(func() { uncachedWait, uncachedEvery = wait, every })
}

// **A file never held is waited for while the hub restarts** (issue 999,
// DIVERGENCE 5.820).
func TestAFileNeverCachedIsFetchedOnceTheHubIsBack(t *testing.T) {
	quickly(t)
	hub := &backAfter{down: 3}
	r := NewRemote(hub, t.TempDir(), []string{"base"})
	r.Unreachable = offlineRemote(t, &stubHub{}).Unreachable
	got, err := r.Read("base", "new.sls")
	if err != nil || string(got) != "fresh" {
		t.Fatalf("got %q, %v", got, err)
	}
	if hub.calls != 4 {
		t.Errorf("the hub was asked %d times, want 4", hub.calls)
	}
}

// One wait per outage: the second new file does not wait as long again.
func TestAHubThatStaysGoneIsWaitedForOnce(t *testing.T) {
	quickly(t)
	hub := &backAfter{down: 1 << 30}
	r := NewRemote(hub, t.TempDir(), []string{"base"})
	r.Unreachable = offlineRemote(t, &stubHub{}).Unreachable
	if _, err := r.Read("base", "one.sls"); err == nil {
		t.Fatal("a file from a hub that never answered was served")
	}
	asked := hub.calls
	if _, err := r.Read("base", "two.sls"); err == nil {
		t.Fatal("a second file from a hub that never answered was served")
	}
	if hub.calls != asked {
		t.Errorf("the second file asked the hub %d more times", hub.calls-asked)
	}
}
