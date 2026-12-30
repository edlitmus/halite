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

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/target"
	"github.com/halostat/halostat/internal/transport"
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

// holdOneNodeWrite makes the write of one node's file wait until release
// is called, and lets every other write through: the writes as a whole do
// not go quiet while it is held.
func holdOneNodeWrite(t *testing.T, nodeID string) (release func(), held <-chan struct{}) {
	t.Helper()
	gate := make(chan struct{})
	announce := make(chan struct{}, 1)
	was := writeNodeFile
	writeNodeFile = func(path string, data []byte, mode os.FileMode) error {
		if filepath.Base(path) == nodeID+".json" {
			select {
			case announce <- struct{}{}:
			default:
			}
			<-gate
		}
		return was(path, data, mode)
	}
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(func() { release(); writeNodeFile = was })
	return release, announce
}

// waitWritten waits until each node's file holds role.
func waitWritten(t *testing.T, cache *NodeCache, role string, ids ...string) {
	t.Helper()
	eventually(t, "the reports to reach their files", func() bool {
		for _, id := range ids {
			data, err := cache.getFile(id)
			if err != nil || roleOf(t, data.Grains) != role {
				return false
			}
		}
		return true
	})
}

// A dispatch while node writes are still running looks at no node file
// the hub has just written: it answers those nodes from what they
// reported.
//
// Before, a report left memory as soon as its own write was done, and
// every write changes the directory's mtime, which turns the memo's
// shortcut off (NodeView). So while writes ran, a target that reads grains
// stat'ed every node and read every one whose file had changed, in the
// directory the writers were renaming into. On a UFS hub with 20,000
// nodes connecting for the first time, a grain target sent 40 s after the
// first job took 10.5 to 12.7 s, its handler in those stats and opens in
// goroutine dumps (DIVERGENCE 5.797.3, 5.797.5). Here one write is held,
// so the writes never go quiet, and the other nineteen have landed.
func TestADispatchDuringNodeWritesLooksAtNoFileTheHubWrote(t *testing.T) {
	s, cache := memoHub(t, 20)
	settle()
	if got := resolveOn(t, s, target.Grain, "role:db"); len(got) != 0 {
		t.Fatalf("role:db matched %v before any node was db", got)
	}
	release, held := holdOneNodeWrite(t, "n00.example")
	var ids []string
	for i := range 20 {
		id := fmt.Sprintf("n%02d.example", i)
		ids = append(ids, id)
		cache.Report(&NodeData{NodeID: id, Grains: grainsOf("db"), LastSeen: time.Now()})
	}
	<-held
	waitWritten(t, cache, "db", ids[1:]...)

	reads, looks := cache.reads.Load(), cache.looks.Load()
	for i := range 2 {
		if got := resolveOn(t, s, target.Grain, "role:db"); len(got) != 20 {
			t.Fatalf("dispatch %d during the writes matched %d of 20 as role:db", i+1, len(got))
		}
	}
	if r, l := cache.reads.Load()-reads, cache.looks.Load()-looks; r != 0 || l != 0 {
		t.Fatalf("two dispatches while one write was still running stat'ed %d node files and read %d; want none", l, r)
	}

	// Quiet: what the files hold is what a dispatch matches, read from them.
	release()
	cache.Flush()
	reads = cache.reads.Load()
	if got := resolveOn(t, s, target.Grain, "role:db"); len(got) != 20 {
		t.Fatalf("once the writes were done, role:db matched %d of 20", len(got))
	}
	if r := cache.reads.Load() - reads; r != 20 {
		t.Fatalf("the first dispatch once the writes were done read %d node files; want all 20", r)
	}
}

// What that costs, and no more: a node's file changed by hand while the
// hub was writing that node is not seen until the writes go quiet, and is
// seen then.
func TestAFileChangedByHandDuringTheWritesIsSeenWhenTheyStop(t *testing.T) {
	s, cache := memoHub(t, 3)
	settle()
	release, held := holdOneNodeWrite(t, "n00.example")
	cache.Report(&NodeData{NodeID: "n00.example", Grains: grainsOf("db"), LastSeen: time.Now()})
	n01 := cache.Report(&NodeData{NodeID: "n01.example", Grains: grainsOf("db"), LastSeen: time.Now()})
	<-held
	// Wait for the hub's write of n01 to be over, not for its contents to
	// be visible: on Windows those are two moments. The rename is done
	// through a handle with DELETE access (atomicfile.renamePOSIX, and
	// MoveFileEx the same way), the new name is readable as soon as the
	// rename lands, and the handle is closed after that. A reader that
	// shares delete, as atomicfile.Read and so waitWritten do, sees the
	// new file in between; os.WriteFile opens without FILE_SHARE_DELETE
	// and is refused with a sharing violation until the close. Polling the
	// file let this test write into that gap once, on the windows-2022
	// race leg. The result on n01's channel is sent only once record has
	// returned, by which time the handle is closed.
	select {
	case r := <-n01:
		if r.err != nil || !r.wrote {
			t.Fatalf("n01's report: wrote %v, %v", r.wrote, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("n01's report was never written")
	}
	waitWritten(t, cache, "db", "n01.example")
	byHand, _ := json.Marshal(NodeData{NodeID: "n01.example", Grains: grainsOf("cache"), LastSeen: time.Now()})
	if err := os.WriteFile(filepath.Join(cache.dir, "n01.example.json"), byHand, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resolveOn(t, s, target.Grain, "role:db"); len(got) != 2 {
		t.Fatalf("during the writes role:db matched %v; want n00 and n01, from what they reported", got)
	}
	release()
	cache.Flush()
	if got := resolveOn(t, s, target.Grain, "role:cache"); len(got) != 1 || got[0] != "n01.example" {
		t.Fatalf("once the writes stopped, role:cache matched %v; want n01.example, changed by hand", got)
	}
}

// A node forgotten while its written report is still held matches on its
// ID alone at once, and a report it makes afterwards is written.
func TestADeleteOfAHeldReportIsSeenAndALaterReportWritten(t *testing.T) {
	s, cache := memoHub(t, 3)
	release, held := holdOneNodeWrite(t, "n00.example")
	cache.Report(&NodeData{NodeID: "n00.example", Grains: grainsOf("db"), LastSeen: time.Now()})
	cache.Report(&NodeData{NodeID: "n01.example", Grains: grainsOf("db"), LastSeen: time.Now()})
	<-held
	waitWritten(t, cache, "db", "n01.example")
	if err := cache.Delete("n01.example"); err != nil {
		t.Fatal(err)
	}
	if got := resolveOn(t, s, target.Grain, "role:db"); len(got) != 1 || got[0] != "n00.example" {
		t.Fatalf("after n01 was forgotten, role:db matched %v; want n00.example alone", got)
	}
	if _, err := cache.Get("n01.example"); err == nil {
		t.Fatal("Get found n01 after it was forgotten")
	}
	done := cache.Report(&NodeData{NodeID: "n01.example", Grains: grainsOf("web"), LastSeen: time.Now()})
	select {
	case r := <-done:
		if r.err != nil || !r.wrote {
			t.Fatalf("n01's report after the delete: wrote %v, %v", r.wrote, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("n01's report after the delete was never written")
	}
	release()
	cache.Flush()
	data, err := cache.getFile("n01.example")
	if err != nil || roleOf(t, data.Grains) != "web" {
		t.Fatalf("n01's file after the delete and a new report: %+v, %v", data, err)
	}
}
