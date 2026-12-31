package beacon

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/value"
)

// The buffers below were captured from ReadDirectoryChangesW on Windows
// 11 Pro 10.0.26320.10270 (NTFS, 2026-12-26), one directory, one handle, in the
// order the comments give. They are not written from the structure's
// documentation.
const (
	// a.txt renamed to b.txt.
	capturedRename = "GAAAAAQAAAAKAAAAYQAuAHQAeAB0AAAAAAAAAAUAAAAKAAAAYgAuAHQAeAB0AA=="
	// c.txt renamed over an existing b.txt.
	capturedReplace = "GAAAAAIAAAAKAAAAYgAuAHQAeAB0AAAAGAAAAAQAAAAKAAAAYwAuAHQAeAB0AAAAGAAAAAUAAAAKAAAAYgAuAHQAeAB0AAAAAAAAAAMAAAAKAAAAYgAuAHQAeAB0AA=="
	// b.txt moved to another directory, then back.
	capturedMoveOut = "AAAAAAIAAAAKAAAAYgAuAHQAeAB0AA=="
	capturedMoveIn  = "AAAAAAEAAAAKAAAAYgAuAHQAeAB0AA=="
)

func captured(t *testing.T, encoded string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func watchdirsInstance(t *testing.T, src string) *Instance {
	t.Helper()
	return parseConfig(t, "beacons:\n  watchdirs:\n"+src)[0]
}

func TestWatchdirsReadsSaltsWatchdogSchema(t *testing.T) {
	in := watchdirsInstance(t, `
    - directories:
        C:\conf:
          mask:
            - create
            - move
        D:/logs/:
          recurse: True
        \\srv\share\drop: {}
        'E:\':
`)
	got, err := parseWatchDirs(in)
	if err != nil {
		t.Fatal(err)
	}
	all := changeMask{create: true, modify: true, remove: true, move: true}
	want := []watchedDir{
		{path: `C:\conf`, mask: changeMask{create: true, move: true}},
		{path: `D:\logs`, mask: all, recurse: true},
		{path: `\\srv\share\drop`, mask: all},
		{path: `E:\`, mask: all},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parsed as\n%+v\nwant\n%+v", got, want)
	}
}

// Each of these would otherwise be a watcher that is configured and
// says nothing.
func TestAWatchdirsConfigurationThatCannotWorkIsRefused(t *testing.T) {
	cases := map[string]struct{ src, says string }{
		"no directories":      {"    - interval: 5\n", "directories"},
		"an empty mapping":    {"    - directories: {}\n", "directories"},
		"a list":              {"    - directories: ['C:\\x']\n", "mapping"},
		"a relative path":     {"    - directories:\n        logs: {}\n", "absolute"},
		"an unknown mask":     {"    - directories:\n        C:\\x: {mask: [created]}\n", "created"},
		"a mask not a list":   {"    - directories:\n        C:\\x: {mask: create}\n", "list"},
		"a misspelled option": {"    - directories:\n        C:\\x: {recursive: true}\n", "recursive"},
		"recurse not a bool":  {"    - directories:\n        C:\\x: {recurse: 'no'}\n", "recurse"},
		"an option too high":  {"    - directories:\n        C:\\x: {}\n    - recurse: true\n", "recurse"},
		"one twice":           {"    - directories:\n        C:\\x: {}\n        c:/X/: {}\n", "twice"},
		"a delay":             {"    - directories:\n        C:\\x: {}\n    - delay: 5\n", "delay"},
	}
	defer func(was func() string) { runtimeGOOS = was }(runtimeGOOS)
	runtimeGOOS = func() string { return "windows" }
	for name, tc := range cases {
		in := watchdirsInstance(t, tc.src)
		e := &Engine{Registry: New(), Instances: []*Instance{in}}
		err := e.Check()
		if err == nil {
			t.Errorf("%s was accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: the refusal does not name %q: %v", name, tc.says, err)
		}
	}
}

func TestBeaconsAddRefusesABadWatchdirsMask(t *testing.T) {
	defer func(was func() string) { runtimeGOOS = was }(runtimeGOOS)
	runtimeGOOS = func() string { return "windows" }
	e := &Engine{Registry: New()}
	err := e.Add("watchdirs", value.MapOf("directories",
		value.MapOf(`C:\x`, value.MapOf("mask", []any{"creat"}))))
	if err == nil || !strings.Contains(err.Error(), "creat") {
		t.Errorf("beacons.add answered %v", err)
	}
}

func TestCapturedNotificationsDecode(t *testing.T) {
	got, err := decodeNotifications(captured(t, capturedReplace))
	if err != nil {
		t.Fatal(err)
	}
	want := []notification{
		{actionRemoved, "b.txt"}, {actionRenamedOld, "c.txt"},
		{actionRenamedNew, "b.txt"}, {actionModified, "b.txt"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("decoded %+v, want %+v", got, want)
	}
}

// A captured buffer cut short, or with its links damaged, must be
// refused rather than read past.
func TestADamagedNotificationBufferIsRefused(t *testing.T) {
	whole := captured(t, capturedRename)
	for n := 1; n < len(whole); n++ {
		if got, err := decodeNotifications(whole[:n]); err == nil {
			t.Fatalf("%d of %d bytes decoded as %+v", n, len(whole), got)
		}
	}
	for name, damage := range map[string]func([]byte){
		"a link into its own record": func(b []byte) { b[0] = 4 },
		"a link past the end":        func(b []byte) { b[1] = 0xff },
		"a name past the end":        func(b []byte) { b[9] = 0xff },
		"an odd name length":         func(b []byte) { b[8] = 9 },
	} {
		b := append([]byte(nil), whole...)
		damage(b)
		if got, err := decodeNotifications(b); err == nil {
			t.Errorf("%s decoded as %+v", name, got)
		}
	}
}

// fakeDirs stands in for the kernel: it hands the test each feed the
// source opened, so the test plays the part of the notifications.
type fakeDirs struct {
	mu     sync.Mutex
	refuse error
	feeds  []*dirFeed
	opened []*fakeWatch
}

type fakeWatch struct {
	closed atomic.Int32
	stale  atomic.Pointer[error]
}

func (w *fakeWatch) changed() error {
	if p := w.stale.Load(); p != nil {
		return *p
	}
	return nil
}
func (w *fakeWatch) close() { w.closed.Add(1) }

func (f *fakeDirs) open(_ watchedDir, feed *dirFeed) (dirWatch, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse != nil {
		return nil, f.refuse
	}
	w := &fakeWatch{}
	f.feeds, f.opened = append(f.feeds, feed), append(f.opened, w)
	return w, nil
}

func sourceOver(f *fakeDirs, limit int, dirs ...watchedDir) *dirSource {
	return newDirSource(dirs, limit, func() bool { return false }, func() uint64 { return 0 }, f.open)
}

func everyChange(path string) watchedDir {
	return watchedDir{path: path, mask: changeMask{create: true, modify: true, remove: true, move: true}}
}

// said renders events as short lines, so an expectation can be read.
func said(events []Event) []string {
	out := []string{}
	for _, ev := range events {
		line := fmt.Sprint(ev.Data["change"], " ", ev.Data["path"])
		if ev.Data["dest"] != nil {
			line += fmt.Sprint(" -> ", ev.Data["dest"])
		}
		if ev.Suffix == gapSuffix || ev.Suffix == "error" {
			line = fmt.Sprint(ev.Suffix, " ", ev.Data["directory"])
		}
		if ev.Count > 1 {
			line += fmt.Sprint(" x", ev.Count)
		}
		out = append(out, line)
	}
	return out
}

func expectSaid(t *testing.T, events []Event, want ...string) {
	t.Helper()
	if got := said(events); !reflect.DeepEqual(got, append([]string{}, want...)) {
		t.Errorf("said %q, want %q", got, want)
	}
}

func deliver(t *testing.T, feed *dirFeed, encoded string) {
	t.Helper()
	records, err := decodeNotifications(captured(t, encoded))
	if err != nil {
		t.Fatal(err)
	}
	feed.deliver(records)
}

func TestCapturedChangesAreSaidInSaltsWords(t *testing.T) {
	f := &fakeDirs{}
	s := sourceOver(f, 100, everyChange(`C:\conf`))
	expectSaid(t, s.poll(10))
	deliver(t, f.feeds[0], capturedReplace)
	deliver(t, f.feeds[0], capturedMoveOut)
	deliver(t, f.feeds[0], capturedMoveIn)
	events := s.poll(10)
	expectSaid(t, events, `deleted C:\conf\b.txt`, `moved C:\conf\c.txt -> C:\conf\b.txt`,
		`modified C:\conf\b.txt`, `deleted C:\conf\b.txt`, `created C:\conf\b.txt`)
	if events[1].Suffix != "C:/conf/c.txt" {
		t.Errorf("the tag ends %q", events[1].Suffix)
	}
}

// The kernel fills a buffer record by record, so the two halves of one
// rename can be the last of one read and the first of the next.
func TestARenameSplitAcrossTwoReadsIsOneMove(t *testing.T) {
	f := &fakeDirs{}
	s := sourceOver(f, 100, everyChange(`C:\conf`))
	s.poll(10)
	records, err := decodeNotifications(captured(t, capturedRename))
	if err != nil {
		t.Fatal(err)
	}
	f.feeds[0].deliver(records[:1])
	expectSaid(t, s.poll(10))
	f.feeds[0].deliver(records[1:])
	expectSaid(t, s.poll(10), `moved C:\conf\a.txt -> C:\conf\b.txt`)

	// The other half never comes: the name is gone all the same.
	f.feeds[0].deliver(records[:1])
	expectSaid(t, s.poll(10))
	expectSaid(t, s.poll(10), `deleted C:\conf\a.txt`)
	// And a new name with no old one is a name that appeared.
	f.feeds[0].deliver(records[1:])
	expectSaid(t, s.poll(10), `created C:\conf\b.txt`)
}

func TestTheMaskSelectsWhatIsSaid(t *testing.T) {
	f := &fakeDirs{}
	s := sourceOver(f, 100, watchedDir{path: `C:\conf`, mask: changeMask{move: true}})
	s.poll(10)
	deliver(t, f.feeds[0], capturedReplace)
	expectSaid(t, s.poll(10), `moved C:\conf\c.txt -> C:\conf\b.txt`)
}

func TestLostNotificationsAreAGap(t *testing.T) {
	f := &fakeDirs{}
	s := sourceOver(f, 100, everyChange(`C:\conf`))
	s.poll(10)
	f.feeds[0].lost("the kernel discarded notifications")
	events := s.poll(10)
	expectSaid(t, events, `gap C:\conf`)
	if events[0].Data["reason"] != "the kernel discarded notifications" {
		t.Errorf("the gap says %v", events[0].Data)
	}
}

// Only as many as the rate limit will pass: the engine drops what it
// refuses, and a dropped change is one nobody hears about.
func TestAPollTakesNoMoreThanItsBudgetAndKeepsTheRest(t *testing.T) {
	f := &fakeDirs{}
	s := sourceOver(f, 100, everyChange(`C:\conf`))
	s.poll(10)
	deliver(t, f.feeds[0], capturedReplace)
	expectSaid(t, s.poll(0))
	expectSaid(t, s.poll(2), `deleted C:\conf\b.txt`, `moved C:\conf\c.txt -> C:\conf\b.txt`)
	expectSaid(t, s.poll(2), `modified C:\conf\b.txt`)
}

func TestAFullBacklogDropsTheOldestAndCountsThem(t *testing.T) {
	f := &fakeDirs{}
	s := sourceOver(f, 2, everyChange(`C:\conf`))
	s.poll(10)
	for i := range 5 {
		f.feeds[0].deliver([]notification{{actionAdded, fmt.Sprintf("f%d", i)}})
	}
	events := s.poll(10)
	expectSaid(t, events, `gap C:\conf`, `created C:\conf\f3`, `created C:\conf\f4`)
	if events[0].Data["dropped"] != int64(3) || events[0].dropped != 3 {
		t.Errorf("the gap counts %v (%d for the metric)", events[0].Data["dropped"], events[0].dropped)
	}
	expectSaid(t, s.poll(10))
}

// A log written a thousand times a second would otherwise push every
// other change out of the backlog.
func TestRepeatsOfOneChangeTakeOnePlaceInTheBacklog(t *testing.T) {
	f := &fakeDirs{}
	s := sourceOver(f, 3, everyChange(`C:\logs`))
	s.poll(10)
	for range 50 {
		f.feeds[0].deliver([]notification{{actionModified, "busy"}})
	}
	f.feeds[0].deliver([]notification{{actionRemoved, "busy"}, {actionModified, "busy"}})
	expectSaid(t, s.poll(10), `modified C:\logs\busy x50`, `deleted C:\logs\busy`, `modified C:\logs\busy`)
	f.feeds[0].deliver([]notification{{actionModified, "busy"}})
	expectSaid(t, s.poll(10), `modified C:\logs\busy`)
}

func TestAnUnwatchableDirectorySaysSoOnceAndTheRestStillWork(t *testing.T) {
	bad := errors.New("no such directory")
	f := &fakeDirs{}
	refuseMissing := true
	s := newDirSource([]watchedDir{everyChange(`C:\missing`), everyChange(`C:\here`)}, 100,
		func() bool { return false }, func() uint64 { return 0 },
		func(d watchedDir, feed *dirFeed) (dirWatch, error) {
			if refuseMissing && d.path == `C:\missing` {
				return nil, bad
			}
			return f.open(d, feed)
		})
	expectSaid(t, s.poll(10), `error C:\missing`)
	expectSaid(t, s.poll(10))
	deliver(t, f.feeds[0], capturedMoveIn)
	expectSaid(t, s.poll(10), `created C:\here\b.txt`)

	bad = errors.New("access denied")
	expectSaid(t, s.poll(10), `error C:\missing`)

	refuseMissing = false
	expectSaid(t, s.poll(10), `gap C:\missing`)
	expectSaid(t, s.poll(10))
}

func TestALostWatchIsReopenedAndTheGapIsSaid(t *testing.T) {
	f := &fakeDirs{}
	s := sourceOver(f, 100, everyChange(`C:\conf`))
	s.poll(10)
	f.feeds[0].failed(errors.New("the directory was deleted"))
	expectSaid(t, s.poll(10), `gap C:\conf`)
	if len(f.feeds) != 2 || f.opened[0].closed.Load() == 0 {
		t.Fatalf("%d watches opened, the first closed %d times", len(f.feeds), f.opened[0].closed.Load())
	}

	// The handle still works and the path no longer names what it holds.
	stale := errors.New("another directory is there now")
	f.opened[1].stale.Store(&stale)
	expectSaid(t, s.poll(10), `gap C:\conf`)
	// What the abandoned watch says after that is about another place.
	deliver(t, f.feeds[1], capturedMoveIn)
	expectSaid(t, s.poll(10))
	deliver(t, f.feeds[2], capturedMoveIn)
	expectSaid(t, s.poll(10), `created C:\conf\b.txt`)
}

// The bus refuses a tag with `..` or a control character or one over
// 512 bytes, and an event refused is a change lost.
func TestATagSuffixIsOneTheBusTakes(t *testing.T) {
	deep := `C:\` + strings.Repeat(`directoryé\`, 60) + "f"
	for path, want := range map[string]string{
		`C:\Program Files\x.ini`: "C:/Program Files/x.ini",
		`\\srv\share\a`:          "srv/share/a",
		`C:\v1..2\a`:             "C:/v1__2/a",
		`C:\v1...2`:              "C:/v1___2",
		"C:\\a\x01b":             "C:/a_b",
		deep:                     "",
	} {
		got := windowsPathSuffix(path)
		if want != "" && got != want {
			t.Errorf("%q became %q, want %q", path, got, want)
		}
		if len(got) > maxSuffix || strings.Contains(got, "..") || !strings.HasPrefix("C:/srv/", got[:3]) && got[:3] != "srv" {
			t.Errorf("%q became %q", path, got)
		}
	}
	if got := windowsPathSuffix(deep); strings.HasSuffix(got, "/") || !strings.HasSuffix(got, "é") {
		t.Errorf("a long path was cut inside a segment: %q", got)
	}
}

// ---- the engine's half ----

// watchdirsEngine runs the real beacon over a fake kernel, polled by
// hand so that nothing here waits on a clock.
func watchdirsEngine(t *testing.T, in *Instance) (*Engine, *fakeDirs) {
	t.Helper()
	wasGOOS, wasOpen := runtimeGOOS, openDirWatch
	t.Cleanup(func() { runtimeGOOS, openDirWatch = wasGOOS, wasOpen })
	f := &fakeDirs{}
	runtimeGOOS, openDirWatch = func() string { return "windows" }, f.open

	e, _ := testEngine(t, in, nothingToPoll)
	e.Registry = New()
	e.queue = newCoalescingQueue(1000)
	if err := e.Check(); err != nil {
		t.Fatal(err)
	}
	return e, f
}

const oneDirectory = "    - directories:\n        C:\\conf: {}\n"

func queuedTags(e *Engine) []string {
	e.queue.mu.Lock()
	defer e.queue.mu.Unlock()
	out := []string{}
	for _, q := range e.queue.items {
		out = append(out, q.tag)
	}
	e.queue.items = nil
	return out
}

func expectQueued(t *testing.T, e *Engine, want ...string) {
	t.Helper()
	if got := queuedTags(e); !reflect.DeepEqual(got, append([]string{}, want...)) {
		t.Errorf("queued %q, want %q", got, want)
	}
}

func TestWatchdirsPollsEverySecondUnlessTold(t *testing.T) {
	in := watchdirsInstance(t, oneDirectory)
	watchdirsEngine(t, in)
	if got := in.interval(); got != time.Second {
		t.Errorf("the default interval is %s", got)
	}
	in = watchdirsInstance(t, oneDirectory+"    - interval: 7\n")
	watchdirsEngine(t, in)
	if got := in.interval(); got != 7*time.Second {
		t.Errorf("a stated interval of 7 became %s", got)
	}
}

// The same file written twice is two changes with one payload, which is
// what `onchangeonly` exists to suppress for a beacon that reads a
// condition.
func TestOnChangeOnlyDoesNotSwallowASecondChange(t *testing.T) {
	in := watchdirsInstance(t, oneDirectory+"    - onchangeonly: True\n")
	e, f := watchdirsEngine(t, in)
	e.once(in)
	for range 2 {
		f.feeds[0].deliver([]notification{{actionModified, "a"}})
		e.once(in)
		expectQueued(t, e, "beacon/watchdirs/C:/conf/a")
	}
}

func TestChangesOverTheRateLimitWaitRatherThanBeingDropped(t *testing.T) {
	in := watchdirsInstance(t, oneDirectory+"    - rate_limit: 2\n")
	e, f := watchdirsEngine(t, in)
	now := time.Unix(1_800_000_000, 0)
	e.Now = func() time.Time { return now }
	seen := newObservations()
	e.Observe = seen.record
	e.once(in)
	for i := range 5 {
		f.feeds[0].deliver([]notification{{actionAdded, fmt.Sprint(i)}})
	}
	total := 0
	for _, want := range []int{2, 2, 1} {
		e.once(in)
		got := len(queuedTags(e))
		if got != want {
			t.Errorf("a poll with 2 tokens queued %d, want %d", got, want)
		}
		total += got
		now = now.Add(time.Second)
	}
	if total != 5 || seen.get("rate_limited") != 0 {
		t.Errorf("%d of 5 changes were queued and %d refused", total, seen.get("rate_limited"))
	}
}

// A poll takes no more than the limit will pass, so a bucket that could
// never hold a whole token would leave every change waiting for ever.
func TestARateLimitBelowOneDelaysChangesAndKeepsThem(t *testing.T) {
	in := watchdirsInstance(t, oneDirectory+"    - rate_limit: 0.5\n")
	e, f := watchdirsEngine(t, in)
	now := time.Unix(1_800_000_000, 0)
	e.Now = func() time.Time { return now }
	e.once(in)
	f.feeds[0].deliver([]notification{{actionAdded, "a"}, {actionAdded, "b"}})
	for second, want := range []int{1, 0, 1, 0} {
		e.once(in)
		if got := len(queuedTags(e)); got != want {
			t.Errorf("%d s in, a poll queued %d changes, want %d", second, got, want)
		}
		now = now.Add(time.Second)
	}
}

// Folding the second `created` into the first, as a repeated reading is
// folded, would leave `deleted` last for a file that is there.
func TestChangesReachTheBusInTheOrderTheyHappened(t *testing.T) {
	in := watchdirsInstance(t, oneDirectory)
	e, f := watchdirsEngine(t, in)
	e.once(in)
	f.feeds[0].deliver([]notification{{actionAdded, "a"}, {actionRemoved, "a"}, {actionAdded, "a"}})
	e.once(in)
	var got []any
	for _, q := range e.queue.items {
		got = append(got, q.data["change"])
	}
	if fmt.Sprint(got) != "[created deleted created]" {
		t.Errorf("the bus would be told %v", got)
	}
}

// The two counts an operator reads: how many writes one event stands
// for, and how many changes were lost before it.
func TestTheEngineCarriesTheFoldedAndTheDroppedCounts(t *testing.T) {
	in := watchdirsInstance(t, oneDirectory+"    - queue_depth: 1\n")
	e, f := watchdirsEngine(t, in)
	seen := newObservations()
	e.Observe = seen.record
	e.once(in)
	f.feeds[0].deliver([]notification{{actionAdded, "a"}, {actionAdded, "b"}})
	for range 4 {
		f.feeds[0].deliver([]notification{{actionModified, "busy"}})
	}
	e.once(in)
	if got := seen.get("dropped"); got != 2 {
		t.Errorf("%d changes were counted as dropped, want 2", got)
	}
	last := e.queue.items[len(e.queue.items)-1]
	if last.tag != "beacon/watchdirs/C:/conf/busy" || last.count != 4 {
		t.Errorf("%s stands for %d, want 4", last.tag, last.count)
	}
}

// The node tells the engine when a run starts and ends, and a beacon that
// settles is then read again in silence. This one must not be: what it
// holds happened outside the run, and a silent poll would lose it.
func TestWatchdirsIsNotSilencedByTheReadingsAroundAStateRun(t *testing.T) {
	in := watchdirsInstance(t, oneDirectory+"    - disable_during_state_run: True\n    - onchangeonly: True\n")
	e, f := watchdirsEngine(t, in)
	var running atomic.Bool
	e.StateRunning = running.Load
	e.once(in)

	f.feeds[0].deliver([]notification{{actionAdded, "before"}})
	running.Store(true)
	e.StateRunStarting()
	f.feeds[0].deliver([]notification{{actionAdded, "during"}})
	running.Store(false)
	e.StateRunEnded()
	f.feeds[0].deliver([]notification{{actionAdded, "after"}})
	e.once(in)
	expectQueued(t, e, "beacon/watchdirs/C:/conf/before", "beacon/watchdirs/C:/conf/after")
}

// What decides is whether a run was going on when the change happened.
// Asking at the poll instead reports the run's own changes at the first
// poll after it, which starts the loop the setting is there to prevent.
func TestAStateRunsOwnChangesAreDiscardedAndEarlierOnesAreNot(t *testing.T) {
	in := watchdirsInstance(t, oneDirectory+"    - disable_during_state_run: True\n")
	e, f := watchdirsEngine(t, in)
	var running atomic.Bool
	e.StateRunning = running.Load
	e.once(in)

	f.feeds[0].deliver([]notification{{actionAdded, "before"}})
	running.Store(true)
	f.feeds[0].deliver([]notification{{actionAdded, "during"}})
	f.feeds[0].lost("the run overflowed it")
	e.once(in)
	expectQueued(t, e, "beacon/watchdirs/C:/conf/before")
	running.Store(false)
	e.once(in)
	expectQueued(t, e)
	f.feeds[0].deliver([]notification{{actionAdded, "after"}})
	e.once(in)
	expectQueued(t, e, "beacon/watchdirs/C:/conf/after")
}

func TestADisabledWatchdirsForgetsWhatHappensMeanwhile(t *testing.T) {
	for name, target := range map[string]string{"this beacon": "watchdirs", "every beacon": ""} {
		in := watchdirsInstance(t, oneDirectory)
		e, f := watchdirsEngine(t, in)
		e.once(in)
		f.feeds[0].deliver([]notification{{actionAdded, "waiting"}})
		if err := e.SetEnabled(target, false); err != nil {
			t.Fatal(err)
		}
		f.feeds[0].deliver([]notification{{actionAdded, "meanwhile"}})
		if err := e.SetEnabled(target, true); err != nil {
			t.Fatal(err)
		}
		f.feeds[0].deliver([]notification{{actionAdded, "since"}})
		e.once(in)
		if got := queuedTags(e); !reflect.DeepEqual(got, []string{"beacon/watchdirs/C:/conf/since"}) {
			t.Errorf("disabling %s: queued %q", name, got)
		}
	}
}

func TestTheWatchIsReleasedWhenTheBeaconGoes(t *testing.T) {
	config := value.MapOf("directories", value.MapOf(`C:\conf`, nil))
	for name, end := range map[string]func(e *Engine) error{
		"modify": func(e *Engine) error { return e.Modify("watchdirs", config) },
		"delete": func(e *Engine) error { return e.Delete("watchdirs") },
		"reset":  func(e *Engine) error { return e.Reset() },
		"shutdown": func(e *Engine) error {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return e.Run(ctx)
		},
	} {
		in := watchdirsInstance(t, oneDirectory)
		// Nothing due, so Run itself polls nothing.
		in.Interval = time.Hour
		e, f := watchdirsEngine(t, in)
		e.once(in)
		if err := end(e); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if f.opened[0].closed.Load() == 0 {
			t.Errorf("%s left the directory's handle open", name)
		}
		// A poll already past the engine's checks must not open another.
		e.once(in)
		if len(f.opened) != 1 {
			t.Errorf("a poll after %s opened the directory again", name)
		}
		// Nor call its own removal a failure of the beacon.
		expectQueued(t, e)
	}
}

// stuckOpen makes the next open wait to be told, as one on a dead network
// path does for the best part of a minute.
func stuckOpen(w dirWatch) (opening, proceed chan struct{}) {
	opening, proceed = make(chan struct{}), make(chan struct{})
	openDirWatch = func(watchedDir, *dirFeed) (dirWatch, error) {
		close(opening)
		<-proceed
		return w, nil
	}
	return opening, proceed
}

// promptly fails rather than hanging the suite when do waits for a lock.
func promptly(t *testing.T, what string, do func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); do() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s waited for a poll in flight", what)
	}
}

// The awkward moment: the beacon is deleted while a poll is inside the
// open. The delete waits for that poll, so the handle cannot outlive the
// beacon, and nothing else in the engine waits with it.
func TestAWatchOpenedWhileTheBeaconIsDeletedIsReleased(t *testing.T) {
	in := watchdirsInstance(t, oneDirectory)
	e, _ := watchdirsEngine(t, in)
	w := &fakeWatch{}
	opening, proceed := stuckOpen(w)
	polled, deleted := make(chan struct{}), make(chan error, 1)
	go func() { defer close(polled); e.once(in) }()
	<-opening
	go func() { deleted <- e.Delete("watchdirs") }()
	promptly(t, "beacons.list", func() {
		for e.List().Len() != 0 {
			runtime.Gosched()
		}
	})
	close(proceed)
	<-polled
	if err := <-deleted; err != nil {
		t.Fatal(err)
	}
	if w.closed.Load() == 0 {
		t.Error("the handle outlived the beacon")
	}
}

// Turning a beacon off is what an operator does during an incident, and
// an unreachable server may be the incident.
func TestDisablingDoesNotWaitForAPollInFlight(t *testing.T) {
	in := watchdirsInstance(t, oneDirectory)
	e, _ := watchdirsEngine(t, in)
	opening, proceed := stuckOpen(&fakeWatch{})
	polled := make(chan struct{})
	go func() { defer close(polled); e.once(in) }()
	<-opening
	promptly(t, "beacons.disable", func() {
		if err := e.SetEnabled("", false); err != nil {
			t.Error(err)
		}
	})
	close(proceed)
	<-polled
}

// Half of a rename from before the beacon was disabled must not be
// finished, or given up on, by what comes after.
func TestDisablingForgetsHalfARename(t *testing.T) {
	in := watchdirsInstance(t, oneDirectory)
	e, f := watchdirsEngine(t, in)
	e.once(in)
	f.feeds[0].deliver([]notification{{actionRenamedOld, "old"}})
	for _, on := range []bool{false, true} {
		if err := e.SetEnabled("watchdirs", on); err != nil {
			t.Fatal(err)
		}
	}
	f.feeds[0].deliver([]notification{{actionAdded, "new"}})
	e.once(in)
	expectQueued(t, e, "beacon/watchdirs/C:/conf/new")
}
