package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edlitmus/halite/internal/atomicfile"
	"github.com/edlitmus/halite/internal/target"
	"github.com/edlitmus/halite/internal/transport"
)

// holdNodeWrites makes every node file write wait until release is
// called. With after set the write is made first and then waits, which is
// the moment between a report's file landing and the report leaving
// memory. Each held write is announced on the returned channel.
func holdNodeWrites(t *testing.T, after bool) (release func(), held <-chan string) {
	t.Helper()
	gate := make(chan struct{})
	announce := make(chan string, 64)
	was := writeNodeFile
	writeNodeFile = func(path string, data []byte, mode os.FileMode) error {
		if after {
			if err := was(path, data, mode); err != nil {
				return err
			}
		}
		announce <- path
		<-gate
		if after {
			return nil
		}
		return was(path, data, mode)
	}
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(func() { release(); writeNodeFile = was })
	return release, announce
}

func grainsOf(role string) json.RawMessage {
	raw, _ := json.Marshal(map[string]any{"role": role})
	return raw
}

// roleOf is the role in grains, however they are laid out: the cache
// writes them indented, so they are not the bytes that were reported.
func roleOf(t *testing.T, grains json.RawMessage) string {
	t.Helper()
	var g struct{ Role string }
	if err := json.Unmarshal(grains, &g); err != nil {
		t.Fatalf("grains %s: %v", grains, err)
	}
	return g.Role
}

// A node's connection is admitted, and its grains are what a dispatch
// matches, while the write of those grains to its file has not even
// started. Before DIVERGENCE 5.797 the connection wrote the file first,
// so with the disk slow the node was held out of the fleet, and a job
// submitted meanwhile missed it: on UFS with 20,000 nodes connecting for
// the first time, 222 and 240 of them in two runs.
func TestANodeIsAdmittedAndMatchedBeforeItsGrainsAreWritten(t *testing.T) {
	s, cache := memoHub(t, 3)
	release, held := holdNodeWrites(t, false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.subscribe(w, r, r.Header.Get("X-Test-Node"))
	}))
	t.Cleanup(srv.Close)

	// Not openSubscribe: that waits for the response, which the hub sends
	// only once the node is admitted, so a hub that admitted it only after
	// the write would hang this test rather than fail it.
	ctx, stop := context.WithCancel(context.Background())
	body, _ := json.Marshal(transport.SubscribeRequest{Grains: grainsOf("db"), Version: "1.0.0"})
	req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL, bytes.NewReader(body))
	req.Header.Set("X-Test-Node", "n01.example")
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()
	// Released before the stream is waited for, for the same reason.
	defer func() { release(); stop(); <-ended }()
	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("the node's report was never written")
	}
	eventually(t, "n01 to be attached while its write is held", func() bool {
		_, ok := s.fleet().Connected()["n01.example"]
		return ok
	})
	if got := resolveOn(t, s, target.Grain, "role:db"); len(got) != 1 || got[0] != "n01.example" {
		t.Fatalf("while its write was held, role:db matched %v; want n01.example", got)
	}
	if data, err := cache.Get("n01.example"); err != nil || data.Version != "1.0.0" {
		t.Fatalf("while its write was held, Get said %+v, %v", data, err)
	}

	release()
	cache.Flush()
	data, err := cache.getFile("n01.example")
	if err != nil {
		t.Fatal(err)
	}
	if roleOf(t, data.Grains) != "db" {
		t.Fatalf("the file holds %s after the write; want the reported grains", data.Grains)
	}
}

// Two reports for one node are written one after the other, and the file
// ends with the later one; the earlier one's waiter is told when the
// write that covers it is done.
func TestReportsForOneNodeAreWrittenInOrder(t *testing.T) {
	cache := recordCache(t)
	release, held := holdNodeWrites(t, false)
	first := cache.Report(&NodeData{NodeID: "web1.example", Grains: grainsOf("web"), LastSeen: time.Now()})
	<-held // the first write has started, and waits
	second := cache.Report(&NodeData{NodeID: "web1.example", Grains: grainsOf("db"), LastSeen: time.Now()})
	// The second report waits for the first write rather than racing it:
	// two writes of one file at once land in either order, and the older
	// grains can be the ones left. Nothing reaches the disk for it until
	// the first is released.
	select {
	case <-held:
		t.Fatal("a second write of one node's file started while the first was under way")
	case <-time.After(200 * time.Millisecond):
	}
	if data, _ := cache.Get("web1.example"); roleOf(t, data.Grains) != "db" {
		t.Fatalf("after the second report, Get says %s; want the second", data.Grains)
	}
	release()
	for _, done := range []<-chan recordResult{first, second} {
		select {
		case r := <-done:
			if r.err != nil {
				t.Fatal(r.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a report's waiter was never told")
		}
	}
	cache.Flush()
	data, err := cache.getFile("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	if roleOf(t, data.Grains) != "db" {
		t.Fatalf("the file ends with %s; want the later report", data.Grains)
	}
}

// A node deleted while its report is being written stays deleted: the
// write lands after Delete has removed the file, and must not bring the
// node back.
func TestADeleteDuringAWriteIsNotUndoneByIt(t *testing.T) {
	cache := recordCache(t)
	release, held := holdNodeWrites(t, false)
	cache.Report(&NodeData{NodeID: "web1.example", Grains: grainsOf("web"), LastSeen: time.Now()})
	<-held
	known, _ := cache.Known()
	if len(known) != 1 {
		t.Fatalf("while its report was on its way, Known listed %v; want the node", known)
	}
	if err := cache.Delete("web1.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Get("web1.example"); err == nil {
		t.Fatal("a deleted node is still answered while its write is held")
	}
	release()
	cache.Flush()
	if _, err := cache.getFile("web1.example"); err == nil {
		t.Fatal("the held write brought a deleted node's file back")
	}
	if known, _ := cache.Known(); len(known) != 0 {
		t.Fatalf("Known lists %v after the delete", known)
	}
}

// A dispatch that answers a node from memory does not leave the memo
// trusting what it read from the node's file before: between the write
// landing and the report leaving memory, the cache directory has its new
// mtime, and a dispatch that marked the directory trusted then would keep
// the old entry and use it, unchecked, from then on.
func TestAReportAnsweredFromMemoryIsNotHiddenByTheMemoAfterwards(t *testing.T) {
	s, cache := memoHub(t, 3)
	settle()
	if got := resolveOn(t, s, target.Grain, "role:db"); len(got) != 0 {
		t.Fatalf("role:db matched %v before any node was db", got)
	}
	release, held := holdNodeWrites(t, true)
	cache.Report(&NodeData{NodeID: "n01.example", Grains: grainsOf("db"), LastSeen: time.Now()})
	<-held // the file is written; the report is still in memory
	settle()
	if got := resolveOn(t, s, target.Grain, "role:db"); len(got) != 1 {
		t.Fatalf("with the report in memory, role:db matched %v", got)
	}
	release()
	cache.Flush()
	if got := resolveOn(t, s, target.Grain, "role:db"); len(got) != 1 || got[0] != "n01.example" {
		t.Fatalf("once the report left memory, role:db matched %v; want n01.example", got)
	}
}

// Node writes never take every write slot, so a write somebody is waiting
// for -- a job's record, a return -- is not queued behind them.
//
// With 20,000 nodes connecting to a UFS hub for the first time, the first
// job's submit was held in atomicfile.Bounded writing the job record, in
// line behind some 13,000 node writes, for 76 to 105 s (DIVERGENCE
// 5.797). Here more node reports than there are slots are made, each of
// whose writes holds a slot until the test lets it go, and an unrelated
// write must still finish.
func TestNodeWritesLeaveWriteSlotsForOtherWrites(t *testing.T) {
	cache := recordCache(t)
	gate := make(chan struct{})
	var held atomic.Int32
	was := writeNodeFile
	writeNodeFile = func(path string, data []byte, mode os.FileMode) error {
		// A slow disk: the write holds its slot, as a write in fsync does.
		_ = atomicfile.Bounded(func() error {
			held.Add(1)
			<-gate
			return nil
		})
		return was(path, data, mode)
	}
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	t.Cleanup(func() { release(); cache.Flush(); writeNodeFile = was })

	nodes := atomicfile.MaxConcurrentWrites + 44
	for i := range nodes {
		cache.Report(&NodeData{NodeID: fmt.Sprintf("n%03d.example", i), Grains: grainsOf("web"), LastSeen: time.Now()})
	}
	eventually(t, "the node writes to take every slot they may", func() bool {
		return held.Load() >= maxNodeWriters
	})
	time.Sleep(200 * time.Millisecond)
	if n := held.Load(); n > maxNodeWriters {
		t.Fatalf("%d node writes hold write slots at once; at most %d may", n, maxNodeWriters)
	}

	done := make(chan error, 1)
	go func() {
		done <- atomicfile.Write(filepath.Join(t.TempDir(), "job.json"), []byte("{}"), 0o600)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("another write waited behind %d held node writes", held.Load())
	}

	release()
	cache.Flush()
	if known, _ := cache.Known(); len(known) != nodes {
		t.Fatalf("%d of %d nodes were written once released", len(known), nodes)
	}
}
