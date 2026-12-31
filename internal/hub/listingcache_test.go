package hub

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/fileserver"
)

// A listing asked for again inside listingCacheFor is not walked again, the
// same listing asked for at once is walked once, and an error is not kept.
// Each request used to walk the environment (finding 107 of the 2026-12-10
// audit, DIVERGENCE 5.978).
func TestARepeatedListingIsWalkedOnce(t *testing.T) {
	var c listingCache
	var walks atomic.Int32
	key := listingKey{env: "base"}
	list := func() (*fileserver.Manifest, error) {
		walks.Add(1)
		return &fileserver.Manifest{}, nil
	}
	start := time.Unix(1_800_000_000, 0)

	for i := 0; i < 100; i++ {
		if _, err := c.get(start.Add(time.Duration(i)*time.Millisecond), key, list); err != nil {
			t.Fatal(err)
		}
	}
	if n := walks.Load(); n != 1 {
		t.Errorf("100 listings inside the window walked %d times, want 1", n)
	}
	if _, err := c.get(start.Add(listingCacheFor), key, list); err != nil {
		t.Fatal(err)
	}
	if n := walks.Load(); n != 2 {
		t.Errorf("a listing at the end of the window walked %d times in all, want 2", n)
	}

	// At once: twenty requests while the walk is under way share it.
	walks.Store(0)
	release := make(chan struct{})
	slow := func() (*fileserver.Manifest, error) {
		walks.Add(1)
		<-release
		return &fileserver.Manifest{}, nil
	}
	other := listingKey{env: "base", prefix: "web"}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.get(start, other, slow)
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if n := walks.Load(); n != 1 {
		t.Errorf("20 listings at once walked %d times, want 1", n)
	}

	// An error goes to its own request and is not kept.
	walks.Store(0)
	failing := listingKey{env: "base", prefix: "gone"}
	fail := func() (*fileserver.Manifest, error) { walks.Add(1); return nil, errors.New("no") }
	for i := 0; i < 2; i++ {
		if _, err := c.get(start, failing, fail); err == nil {
			t.Fatal("the error was not returned")
		}
	}
	if n := walks.Load(); n != 2 {
		t.Errorf("two failing listings walked %d times, want 2: an error was cached", n)
	}
}

// A caller naming a new prefix each time cannot grow the cache past
// listingCacheMax.
func TestTheListingCacheIsBounded(t *testing.T) {
	var c listingCache
	list := func() (*fileserver.Manifest, error) { return &fileserver.Manifest{}, nil }
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < 3*listingCacheMax; i++ {
		_, _ = c.get(now, listingKey{env: "base", prefix: strconv.Itoa(i)}, list)
	}
	if n := len(c.entries); n > listingCacheMax {
		t.Errorf("the cache holds %d entries, over its bound of %d", n, listingCacheMax)
	}
}

// Through the hub: a file added to the tree is missing from the listing for
// at most listingCacheFor, and listed after it.
func TestAnAddedFileIsListedOnceTheListingExpires(t *testing.T) {
	l := newLab(t).withFiles(t, map[string]string{"web.sls": "x\n"})
	now := time.Unix(1_800_000_000, 0)
	var mu sync.Mutex
	l.server.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	node := l.enrolled(t, "web1.example")
	listed := func() string {
		raw, err := node.FileManifest(context.Background(), "base", "")
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	if strings.Contains(listed(), "new.sls") {
		t.Fatal("new.sls was listed before it existed")
	}
	if err := os.WriteFile(filepath.Join(l.root, "new.sls"), []byte("y\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(listed(), "new.sls") {
		t.Error("a listing inside the window walked the tree again")
	}
	mu.Lock()
	now = now.Add(listingCacheFor)
	mu.Unlock()
	if !strings.Contains(listed(), "new.sls") {
		t.Error("new.sls was not listed once the window had passed")
	}
}
