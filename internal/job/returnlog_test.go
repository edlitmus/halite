package job

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A return is appended to the job's log, read back by Returns, and costs
// the job no directory and no change to its record: the record keeps the
// schema an older build can write (TestOnlyASignedRecordCarriesTheSignedSchema
// has the same rule).
func TestAReturnIsAppendedToTheJobsLog(t *testing.T) {
	c := newCache(t)
	j := dispatched(t, c, time.Now(), "web1.example", "web2.example")
	if fresh, err := c.AddReturn(ret(j, "web2.example")); err != nil || !fresh {
		t.Fatalf("AddReturn = %v, %v", fresh, err)
	}
	dir, err := c.jobDir(j.JID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, returnLogName))
	if err != nil {
		t.Fatalf("the log was not written: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 1 || !strings.HasSuffix(string(raw), "\n") {
		t.Fatalf("the log holds %q, want one line ending in a newline", raw)
	}
	var r Return
	if err := json.Unmarshal([]byte(lines[0]), &r); err != nil || r.NodeID != "web2.example" {
		t.Errorf("the line decodes to %+v, %v", r, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "returns")); !os.IsNotExist(err) {
		t.Errorf("a job filed in its log has a returns/ directory (%v)", err)
	}
	back, err := c.Get(j.JID)
	if err != nil {
		t.Fatal(err)
	}
	if back.ReturnsSharded || back.Schema != JobSchema {
		t.Errorf("the record says sharded=%v schema=%q, want false and %q", back.ReturnsSharded, back.Schema, JobSchema)
	}
	got, err := c.Returns(j.JID)
	if err != nil || len(got) != 1 || got[0].NodeID != "web2.example" {
		t.Fatalf("Returns = %v, %v", got, err)
	}
	if missing, err := c.Missing(j.JID); err != nil || len(missing) != 1 || missing[0] != "web1.example" {
		t.Errorf("Missing = %v, %v; want web1", missing, err)
	}
}

// A return carries the node's output as raw JSON, which may arrive
// indented. The record is still one line: a newline inside it would make
// one return two lines, and the second would not decode.
func TestAReturnWithIndentedOutputIsOneLine(t *testing.T) {
	r := &Return{JID: "20260101T000000000000", NodeID: "web1.example",
		Return: json.RawMessage("{\n  \"a\": [\n    1,\n    2\n  ],\n  \"s\": \"x\\ny\"\n}"), Schema: ReturnSchema}
	rec, err := encodeReturnRecord(r)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(rec), "\n"); n != 1 || rec[len(rec)-1] != '\n' {
		t.Fatalf("the record has %d newlines: %q", n, rec)
	}
	var back Return
	if err := json.Unmarshal(rec, &back); err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(back.Return, &v); err != nil || v["s"] != "x\ny" {
		t.Errorf("the output came back as %s (%v)", back.Return, err)
	}
}

// legacyReturn writes a return as a file in returns/, at rel, the way the
// builds before the log did.
func legacyReturn(t *testing.T, c *Cache, j *Job, node, rel string) {
	t.Helper()
	dir, err := c.jobDir(j.JID)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "returns", rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(ret(j, node))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// upgrade:cache-format
//
// A job in flight across the upgrade has returns an earlier build filed:
// flat in returns/ (before 5.660, and for a job to few nodes, 5.763), or in
// a shard with the marker beside them (5.660 to 5.768). A hub with the log
// must count those when it builds its index, file a retry of one as a
// retry, put the rest in the log, and read all of them back -- or an
// upgrade would show those nodes as missing and file their retries twice.
func TestReturnsAnEarlierBuildFiledStillCount(t *testing.T) {
	root := t.TempDir()
	c, err := OpenCache(root)
	if err != nil {
		t.Fatal(err)
	}
	j := dispatched(t, c, time.Now(), "web1.example", "sim-00001.simfleet", "web3.example")
	legacyReturn(t, c, j, "web1.example", "web1.example.json")
	legacyReturn(t, c, j, "sim-00001.simfleet", filepath.Join("19", "sim-00001.simfleet.json"))
	dir, err := c.jobDir(j.JID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "returns", shardMarker), []byte(`"marker"`), 0o600); err != nil {
		t.Fatal(err)
	}

	// A fresh cache, as after the upgrade's restart.
	after, err := OpenCache(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"web1.example", "sim-00001.simfleet"} {
		if f := file(t, after, ret(j, node)); f.Fresh || f.Remaining != 1 {
			t.Errorf("a retry from %s, filed before the upgrade: fresh %v, remaining %d; want stale, 1 owed", node, f.Fresh, f.Remaining)
		}
	}
	if f := file(t, after, ret(j, "web3.example")); !f.Fresh || f.Remaining != 0 {
		t.Errorf("the last return: fresh %v, remaining %d; want fresh, 0 owed", f.Fresh, f.Remaining)
	}
	got, err := after.Returns(j.JID)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range got {
		names = append(names, r.NodeID)
	}
	if strings.Join(names, " ") != "sim-00001.simfleet web1.example web3.example" {
		t.Errorf("Returns read %v across the three layouts", names)
	}
	if missing, err := after.Missing(j.JID); err != nil || len(missing) != 0 {
		t.Errorf("Missing = %v, %v; want none", missing, err)
	}
	logged, _, _, err := readReturnLog(filepath.Join(dir, returnLogName))
	if err != nil || len(logged) != 1 || logged[0].NodeID != "web3.example" {
		t.Errorf("the log holds %d records (%v); want only web3's: the retries were not appended", len(logged), err)
	}
}

// heldSync makes the first sync of the log wait until release is closed,
// counting every sync; it restores the real one when the test ends.
func heldSync(t *testing.T) (syncs *atomic.Int64, entered, release chan struct{}) {
	t.Helper()
	syncs = new(atomic.Int64)
	entered, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	old := syncReturnLog
	t.Cleanup(func() { syncReturnLog = old })
	syncReturnLog = func(f *os.File) error {
		syncs.Add(1)
		once.Do(func() {
			close(entered)
			<-release
		})
		return old(f)
	}
	return syncs, entered, release
}

// queued is how many returns wait behind the batch being written, for the
// job's log.
func queued(t *testing.T, c *Cache, id ID) int {
	t.Helper()
	c.idxMu.Lock()
	e := c.idx[id]
	c.idxMu.Unlock()
	if e == nil {
		return 0
	}
	e.mu.Lock()
	l := e.log
	e.mu.Unlock()
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.queue)
}

// **Group commit.** Every return that arrives while a sync is in progress
// is made durable by the next one sync, however many there are: here the
// first return's sync is held until the other 499 have queued, and the
// whole job is two syncs. It was a sync of the return and a sync of its
// directory, each, which at 20,000 nodes is 40,000 a job (DIVERGENCE 5.769).
func TestReturnsThatQueueBehindASyncShareTheNext(t *testing.T) {
	const n = 500
	syncs, entered, release := heldSync(t)
	c := newCache(t)
	nodes := make([]string, n)
	for i := range nodes {
		nodes[i] = fmt.Sprintf("n%03d.example", i)
	}
	j := dispatched(t, c, time.Now(), nodes...)

	var wg sync.WaitGroup
	errs := make(chan error, n)
	wg.Go(func() {
		if _, err := c.File(ret(j, nodes[0])); err != nil {
			errs <- err
		}
	})
	<-entered
	for _, node := range nodes[1:] {
		wg.Go(func() {
			if _, err := c.File(ret(j, node)); err != nil {
				errs <- err
			}
		})
	}
	deadline := time.Now().Add(10 * time.Second)
	for queued(t, c, j.JID) < n-1 {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d returns queued behind the held sync", queued(t, c, j.JID), n-1)
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if got := syncs.Load(); got != 2 {
		t.Errorf("%d returns took %d syncs of the log, want 2: the first's, and one for the %d queued behind it", n, got, n-1)
	}
	got, err := c.Returns(j.JID)
	if err != nil || len(got) != n {
		t.Fatalf("Returns = %d, %v; want %d", len(got), err, n)
	}
}

// **A return is acknowledged only once it is durable.** A node forgets a
// return once the hub has it (nodelink.PostReturn), so an acknowledgement
// before the sync is a return a crash loses with every node told it was
// filed.
//
// Two syncs are held, because the first proves little: its batch is the
// leader's own return, and the leader is the goroutine waiting in the
// sync. The second batch is two returns queued behind the first, written
// by one of them; the other is acknowledged by whoever leads, and that is
// the acknowledgement that could come early.
func TestAReturnIsNotAcknowledgedBeforeItsSync(t *testing.T) {
	var syncs atomic.Int64
	entered := []chan struct{}{make(chan struct{}), make(chan struct{})}
	release := []chan struct{}{make(chan struct{}), make(chan struct{})}
	old := syncReturnLog
	t.Cleanup(func() { syncReturnLog = old })
	syncReturnLog = func(f *os.File) error {
		if i := syncs.Add(1) - 1; i < 2 {
			close(entered[i])
			<-release[i]
		}
		return old(f)
	}
	c := newCache(t)
	j := dispatched(t, c, time.Now(), "a.example", "b.example", "c.example")

	done := make(chan string, 3)
	errs := make(chan error, 3)
	post := func(node string) {
		if _, err := c.File(ret(j, node)); err != nil {
			errs <- err
		}
		done <- node
	}
	early := func(stage string) {
		t.Helper()
		select {
		case node := <-done:
			t.Fatalf("%s: the return from %s was acknowledged while its sync was held", stage, node)
		case <-time.After(100 * time.Millisecond):
		}
	}
	go post("a.example")
	<-entered[0]
	for _, node := range []string{"b.example", "c.example"} {
		go post(node)
	}
	for queued(t, c, j.JID) < 2 {
		time.Sleep(time.Millisecond)
	}
	early("the first sync")
	close(release[0])
	if node := <-done; node != "a.example" {
		t.Fatalf("%s was acknowledged by the first sync, which held only a.example's return", node)
	}
	<-entered[1]
	early("the second sync")
	close(release[1])
	for range 2 {
		<-done
	}
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// A failed sync fails every return in its batch, leaves none of them in
// the log or counted, and the nodes' retries are filed as fresh returns.
// A batch that was acknowledged as failed and left in the log would be
// read back later as returns the hub had refused.
func TestAFailedSyncFailsItsBatchAndLeavesNothing(t *testing.T) {
	c := newCache(t)
	j := dispatched(t, c, time.Now(), "a.example", "b.example")
	file(t, c, ret(j, "a.example"))

	old := syncReturnLog
	syncReturnLog = func(*os.File) error { return errors.New("injected: the disk went away") }
	_, err := c.File(ret(j, "b.example"))
	syncReturnLog = old
	if err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("filing through a failed sync = %v, want the sync's error", err)
	}
	got, err := c.Returns(j.JID)
	if err != nil || len(got) != 1 || got[0].NodeID != "a.example" {
		t.Fatalf("after the failed sync Returns = %v, %v; want only a.example", got, err)
	}
	if f := file(t, c, ret(j, "b.example")); !f.Fresh || f.Remaining != 0 {
		t.Errorf("the retry after a failed sync: fresh %v, remaining %d; want fresh, 0 owed", f.Fresh, f.Remaining)
	}
	if got, err := c.Returns(j.JID); err != nil || len(got) != 2 {
		t.Errorf("Returns = %d, %v; want 2", len(got), err)
	}
}

// A crash in the middle of a batch leaves a torn last line. It was never
// acknowledged, so it is not a return: a restarted hub counts the whole
// lines, cuts the tail away, and appends after the last whole line, so the
// next return is not glued onto the torn one.
func TestATornTailIsCutAndNotCounted(t *testing.T) {
	root := t.TempDir()
	c, err := OpenCache(root)
	if err != nil {
		t.Fatal(err)
	}
	j := dispatched(t, c, time.Now(), "a.example", "b.example", "c.example")
	file(t, c, ret(j, "a.example"))
	dir, err := c.jobDir(j.JID)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, returnLogName)
	// Longer than the record written after it, so that a tail left in
	// place is not simply overwritten by the next write.
	long := ret(j, "b.example")
	long.Return = json.RawMessage(`"` + strings.Repeat("x", 4096) + `"`)
	torn, err := encodeReturnRecord(long)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(torn[:len(torn)/2]); err != nil {
		t.Fatal(err)
	}
	f.Close()

	after, err := OpenCache(root)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := after.Returns(j.JID); err != nil || len(got) != 1 {
		t.Fatalf("Returns with a torn tail = %d, %v; want only the whole one", len(got), err)
	}
	if f := file(t, after, ret(j, "b.example")); !f.Fresh || f.Remaining != 1 {
		t.Errorf("b's retry after the crash: fresh %v, remaining %d; want fresh, 1 owed", f.Fresh, f.Remaining)
	}
	file(t, after, ret(j, "c.example"))
	recs, end, size, err := readReturnLog(path)
	if err != nil || len(recs) != 3 || end != size {
		t.Errorf("the log after the restart holds %d whole records, ends at %d of %d (%v); want 3, and nothing after them", len(recs), end, size, err)
	}
}

// A whole line that does not decode is not a crash's leftovers, which
// have no newline. It is reported, naming the log and the offset, rather
// than taken for the tail -- which would have the index cut away every
// acknowledged return after it.
func TestACorruptLineIsReportedNotCut(t *testing.T) {
	c := newCache(t)
	j := dispatched(t, c, time.Now(), "a.example", "b.example")
	file(t, c, ret(j, "a.example"))
	dir, err := c.jobDir(j.JID)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, returnLogName)
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	good, err := encodeReturnRecord(ret(j, "b.example"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(append(append([]byte(nil), whole...), "not json\n"...), good...), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = c.Returns(j.JID)
	if err == nil || !strings.Contains(err.Error(), returnLogName) || !strings.Contains(err.Error(), fmt.Sprintf("offset %d", len(whole))) {
		t.Errorf("Returns on a corrupt line = %v, want an error naming the log and offset %d", err, len(whole))
	}
	after, err := OpenCache(filepath.Dir(filepath.Dir(dir)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := after.File(ret(j, "b.example")); err == nil {
		t.Error("an index was built over a corrupt line")
	}
	if raw, _ := os.ReadFile(path); len(raw) != len(whole)+len("not json\n")+len(good) {
		t.Errorf("the log was cut from %d to %d bytes", len(whole)+len("not json\n")+len(good), len(raw))
	}
}
