package job

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// **EachQueued gives the jobs that queue and still have nodes queued, and no
// other.** It replaced List in filling the hub's queue index (DIVERGENCE
// 5.808.16), and the index is a hint the delivery then checks, so a job it
// leaves out is a job a returning node never gets: the cases here are the
// ones List's caller used to sort out for itself.
func TestEachQueuedGivesOnlyTheJobsThatStillQueue(t *testing.T) {
	c := newCache(t)
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	put := func(sec int, offline Offline, queued ...string) ID {
		j := &Job{JID: NewID(at.Add(time.Duration(sec) * time.Second)), Fun: "test.ping", Nonce: mustNonce(t),
			Created: at, Expires: at.Add(queuedTTLForTest), Nodes: []string{"a.example", "b.example", "c.example"},
			State: Dispatched, Offline: offline, Queued: queued}
		if err := c.Put(j); err != nil {
			t.Fatal(err)
		}
		return j.JID
	}
	waiting := put(1, Queue, "a.example", "b.example")
	put(2, Queue) // every node reached: nothing queued
	put(3, "", "c.example")
	other := put(4, Queue, "c.example")
	// A job whose directory has no record yet is skipped, as List skips it.
	dir, err := c.jobDir(NewID(at.Add(5 * time.Second)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	got := map[ID]string{}
	if err := c.EachQueued(func(id ID, queued []string) {
		q := append([]string(nil), queued...)
		sort.Strings(q)
		got[id] = strings.Join(q, ",")
	}); err != nil {
		t.Fatal(err)
	}
	want := map[ID]string{waiting: "a.example,b.example", other: "c.example"}
	if len(got) != len(want) || got[waiting] != want[waiting] || got[other] != want[other] {
		t.Errorf("EachQueued gave %v, want %v", got, want)
	}

	// And a record that cannot be read fails the walk, as it fails List, so
	// that the hub tries again rather than filling an index short of a job.
	if err := os.WriteFile(filepath.Join(dir, "job.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.EachQueued(func(ID, []string) {}); err == nil {
		t.Error("an unreadable record was passed over")
	}
	if _, err := c.List(0); err == nil {
		t.Error("List passed over the unreadable record too; the test no longer says they agree")
	}
}

// queuedTTLForTest is a queued job's lifetime here; the hub's own is
// hub.QueuedTTL, which this package cannot import.
const queuedTTLForTest = time.Hour

// **A summary is the job's own fields.** Summary decodes a record with its
// own struct, so a field whose JSON name drifts from Job's reads as empty
// and every scan that uses it is wrong without a sound: the runner calls a
// restart orphaned would stay open, and a batch left batching would not be
// reported. Each of Summary's fields must be Job's, by name, type and tag.
func TestASummaryIsTheJobsOwnFields(t *testing.T) {
	st, jt := reflect.TypeOf(Summary{}), reflect.TypeOf(Job{})
	for i := 0; i < st.NumField(); i++ {
		f := st.Field(i)
		g, ok := jt.FieldByName(f.Name)
		if !ok {
			t.Errorf("Summary.%s is not a field of Job", f.Name)
			continue
		}
		if f.Type != g.Type || f.Tag.Get("json") != g.Tag.Get("json") {
			t.Errorf("Summary.%s is %s `json:%q`, Job's is %s `json:%q`", f.Name, f.Type, f.Tag.Get("json"), g.Type, g.Tag.Get("json"))
		}
	}
}

// **Summaries finds what List finds, in its order and within its limit.**
// Both walk the store the same way (walk); this holds that a summary carries
// the values, not only the names.
func TestSummariesFindWhatListFinds(t *testing.T) {
	c := newCache(t)
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		j := &Job{JID: NewID(at.Add(time.Duration(i) * time.Second)), Fun: "test.ping", Nonce: mustNonce(t),
			Created: at, Expires: at.Add(time.Duration(i) * time.Minute), Nodes: []string{"a.example"},
			Target: fmt.Sprintf("t%d", i), Submitter: "cert:CN=ed", State: Dispatched, Offline: Queue, Queued: []string{"a.example"}}
		if i == 3 {
			j.State, j.Offline, j.Queued = Batching, "", nil
		}
		if err := c.Put(j); err != nil {
			t.Fatal(err)
		}
	}
	for _, limit := range []int{0, 2} {
		all, err := c.List(limit)
		if err != nil {
			t.Fatal(err)
		}
		var got []Summary
		if err := c.Summaries(limit, func(s *Summary) bool { got = append(got, *s); return false }); err != nil {
			t.Fatal(err)
		}
		if len(got) != len(all) {
			t.Fatalf("limit %d: Summaries gave %d jobs, List %d", limit, len(got), len(all))
		}
		for i, j := range all {
			want := Summary{JID: j.JID, Fun: j.Fun, Target: j.Target, Submitter: j.Submitter, State: j.State, Offline: j.Offline, Expires: j.Expires}
			if !reflect.DeepEqual(got[i], want) {
				t.Errorf("limit %d, job %d: summary %+v, List's job says %+v", limit, i, got[i], want)
			}
		}
	}
}
