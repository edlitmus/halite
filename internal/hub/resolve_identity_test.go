//go:build unix && !solaris && !aix

// Not Solaris, illumos (which builds with the solaris tag) or AIX: their
// syscall package has no Mkfifo, and golang.org/x/sys/unix, which does,
// is not vendored. `make build-all` vets those targets.

package hub

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/target"
)

// A target that reads only node IDs is resolved without waiting on any
// node's file.
//
// On a UFS hub with 20,000 nodes connecting for the first time, the
// directory's lookups waited behind its writes, and resolving `*` -- which
// read every node's file though it needs nothing from any -- held the
// first job for about 100 s (DIVERGENCE 5.797). Here every node's file is
// a named pipe with no writer, so anything that opens one to read it
// waits for good: the same stall, made certain. A target that reads
// grains still waits, and is let go by removing the pipes.
func TestAnIDTargetIsResolvedWithoutWaitingOnNodeFiles(t *testing.T) {
	s, cache := memoHub(t, 5)
	for _, id := range []string{"n00.example", "n01.example", "n02.example", "n03.example", "n04.example"} {
		path := filepath.Join(cache.dir, id+".json")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Skipf("cannot make a named pipe here: %v", err)
		}
	}

	for _, tc := range []struct {
		kind target.Kind
		expr string
		want int
	}{
		{target.Glob, "*", 5},
		{target.Compound, "n0* and not L@n03.example", 4},
		{target.List, "n01.example", 1},
	} {
		done := make(chan []string, 1)
		go func() { done <- resolveOn(t, s, tc.kind, tc.expr) }()
		select {
		case got := <-done:
			if len(got) != tc.want {
				t.Fatalf("%q matched %v; want %d nodes", tc.expr, got, tc.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%q, which reads only IDs, waited on the node files", tc.expr)
		}
	}

	// The control: a grain target does read them, so this test's stall is
	// real. Removing the pipes lets it go, as a finished write would.
	waited := make(chan struct{})
	go func() {
		defer close(waited)
		m, err := target.Compile(target.Grain, "role:web", nil)
		if err != nil {
			t.Error(err)
			return
		}
		s.resolve(m, "")
	}()
	select {
	case <-waited:
		t.Fatal("a grain target did not wait on the pipes, so this test shows nothing")
	case <-time.After(500 * time.Millisecond):
	}
	// Let it go by opening each pipe's write end, which releases a reader
	// blocked in open and, once closed, gives it end of file -- over and
	// over until the resolve returns. Doing it once per pipe was a race:
	// a reader that reached a pipe just after its write end had been
	// opened and closed waited for good, and the test failed in CI on
	// FreeBSD, under race on macOS and in fips-test.
	let := make(chan struct{})
	go func() {
		defer close(let)
		for {
			select {
			case <-waited:
				return
			case <-time.After(10 * time.Millisecond):
			}
			for _, id := range []string{"n00.example", "n01.example", "n02.example", "n03.example", "n04.example"} {
				f, err := os.OpenFile(filepath.Join(cache.dir, id+".json"), os.O_WRONLY|syscall.O_NONBLOCK, 0)
				if err == nil {
					f.Close()
				}
			}
		}
	}()
	select {
	case <-waited:
	case <-time.After(10 * time.Second):
		t.Fatal("the grain target was still waiting after its pipes were opened for writing")
	}
	<-let
}
