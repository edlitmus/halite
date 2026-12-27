package beacon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// These drive the real kernel. They are not TestLive tests because they
// need nothing but a temporary directory, so the ordinary suite runs
// them on every Windows machine.

// kernelSource opens a real watch. The caller's first poll has already
// happened when it returns, so every change after it must be reported.
func kernelSource(t *testing.T, dirs ...watchedDir) *dirSource {
	t.Helper()
	s := newDirSource(dirs, 100_000, func() bool { return false }, func() uint64 { return 0 }, openDirWatch)
	t.Cleanup(s.close)
	expectSaid(t, s.poll(1000))
	return s
}

// collect polls until done answers true about everything said so far.
func collect(t *testing.T, s *dirSource, done func([]string) bool) []Event {
	t.Helper()
	var events []Event
	deadline := time.Now().Add(20 * time.Second)
	for !done(said(events)) {
		if time.Now().After(deadline) {
			t.Fatalf("still waiting; so far: %q", said(events))
		}
		events = append(events, s.poll(1000)...)
		time.Sleep(5 * time.Millisecond)
	}
	return events
}

func hasPrefix(want string) func([]string) bool {
	return func(lines []string) bool {
		for _, l := range lines {
			if strings.HasPrefix(l, want) {
				return true
			}
		}
		return false
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// longTemp is a temporary directory under its long name: a CI runner's
// TEMP can hold an 8.3 component.
func longTemp(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	return dir
}

func TestTheKernelsChangesArriveInOrder(t *testing.T) {
	dir := longTemp(t)
	outside := longTemp(t)
	s := kernelSource(t, everyChange(dir))
	a, b := filepath.Join(dir, "a b.txt"), filepath.Join(dir, "é.txt")

	must(t, os.WriteFile(a, []byte("one"), 0o644))
	must(t, os.Rename(a, b))
	must(t, os.Rename(b, filepath.Join(outside, "x")))
	must(t, os.Rename(filepath.Join(outside, "x"), b))
	must(t, os.Remove(b))
	last := filepath.Join(dir, "last")
	must(t, os.Mkdir(last, 0o755))

	events := collect(t, s, hasPrefix("created "+last))
	var got []string
	for _, line := range said(events) {
		// How many `modified` come with a write is the filesystem's
		// business; that each arrives in its place is checked below.
		if !strings.HasPrefix(line, "modified") {
			got = append(got, line)
		}
	}
	want := []string{"created " + a, "moved " + a + " -> " + b, "deleted " + b,
		"created " + b, "deleted " + b, "created " + last}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("said\n%q\nwant\n%q", got, want)
	}
	if !hasPrefix("modified " + a)(said(events)) {
		t.Errorf("the write was not reported: %q", said(events))
	}
}

func TestOnlyRecurseLooksBelowTheDirectory(t *testing.T) {
	flat, deep := longTemp(t), longTemp(t)
	for _, d := range []string{flat, deep} {
		must(t, os.Mkdir(filepath.Join(d, "sub"), 0o755))
	}
	tree := everyChange(deep)
	tree.recurse = true
	s := kernelSource(t, everyChange(flat), tree)

	must(t, os.WriteFile(filepath.Join(flat, "sub", "hidden"), nil, 0o644))
	must(t, os.WriteFile(filepath.Join(deep, "sub", "seen"), nil, 0o644))
	must(t, os.WriteFile(filepath.Join(flat, "marker"), nil, 0o644))

	marker, seen := hasPrefix("created "+filepath.Join(flat, "marker")), hasPrefix("created "+filepath.Join(deep, "sub", "seen"))
	events := collect(t, s, func(l []string) bool { return marker(l) && seen(l) })
	if strings.Contains(fmt.Sprint(said(events)), "hidden") {
		t.Errorf("a watch that does not recurse said %q", said(events))
	}
}

// The reader is held off by a feed whose lock the test holds, so the
// kernel's 64 KiB fills and it discards the lot. Without the gap the
// beacon would go on as though nothing had happened.
func TestAKernelOverflowIsAGapAndTheWatchGoesOn(t *testing.T) {
	dir := longTemp(t)
	s := kernelSource(t, everyChange(dir))

	s.mu.Lock()
	for i := range 1500 {
		name := fmt.Sprintf("%s-%04d", strings.Repeat("n", 60), i)
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
			s.mu.Unlock()
			t.Fatal(err)
		}
	}
	s.mu.Unlock()
	events := collect(t, s, hasPrefix("gap "+dir))
	for _, ev := range events {
		if ev.Suffix == gapSuffix && !strings.Contains(fmt.Sprint(ev.Data["reason"]), "buffer holds") {
			t.Errorf("an overflow was put down to %q", ev.Data["reason"])
		}
	}

	after := filepath.Join(dir, "after")
	must(t, os.WriteFile(after, nil, 0o644))
	collect(t, s, hasPrefix("created "+after))
}

func TestADeletedDirectoryIsWatchedAgainWhenItReturns(t *testing.T) {
	dir := filepath.Join(longTemp(t), "w")
	must(t, os.Mkdir(dir, 0o755))
	s := kernelSource(t, everyChange(dir))

	// An open watch must not stop the directory being removed.
	must(t, os.Remove(dir))
	collect(t, s, hasPrefix("error "+dir))
	must(t, os.Mkdir(dir, 0o755))
	collect(t, s, hasPrefix("gap "+dir))
	f := filepath.Join(dir, "f")
	must(t, os.WriteFile(f, nil, 0o644))
	collect(t, s, hasPrefix("created "+f))
}

// A handle follows its directory through a rename and goes on reporting
// it, under the old path. A log directory rotated by renaming it would be
// watched for ever in the wrong place, with nothing to show for it.
func TestADirectoryReplacedByARenameIsNoticed(t *testing.T) {
	dir := filepath.Join(longTemp(t), "w")
	must(t, os.Mkdir(dir, 0o755))
	s := kernelSource(t, everyChange(dir))
	must(t, os.Rename(dir, dir+".old"))
	must(t, os.Mkdir(dir, 0o755))
	collect(t, s, hasPrefix("gap "+dir))
	f := filepath.Join(dir, "f")
	must(t, os.WriteFile(f, nil, 0o644))
	collect(t, s, hasPrefix("created "+f))
}

func TestAFileOrAMissingPathIsAnError(t *testing.T) {
	dir := longTemp(t)
	file := filepath.Join(dir, "plain")
	must(t, os.WriteFile(file, nil, 0o644))
	s := newDirSource([]watchedDir{everyChange(file), everyChange(filepath.Join(dir, "missing"))},
		10, func() bool { return false }, func() uint64 { return 0 }, openDirWatch)
	defer s.close()
	events := s.poll(10)
	expectSaid(t, events, "error "+file, "error "+filepath.Join(dir, "missing"))
	if msg := fmt.Sprint(events[0].Data["error"]); !strings.Contains(msg, "not a directory") {
		t.Errorf("a file was refused with %q", msg)
	}
}

// A program that opens a file by its 8.3 name is reported by that name.
func TestAShortNameIsReportedAsTheLongOne(t *testing.T) {
	dir := longTemp(t)
	long := filepath.Join(dir, "a very long filename.text")
	must(t, os.WriteFile(long, nil, 0o644))
	from, err := windows.UTF16PtrFromString(long)
	must(t, err)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	_, err = windows.GetShortPathName(from, &buf[0], uint32(len(buf)))
	must(t, err)
	short := windows.UTF16ToString(buf)
	if filepath.Base(short) == filepath.Base(long) {
		t.Skipf("this volume keeps no 8.3 names, so none can be reported: %s", short)
	}
	s := kernelSource(t, everyChange(dir))
	must(t, os.WriteFile(filepath.Join(dir, filepath.Base(short)), []byte("x"), 0o644))
	collect(t, s, hasPrefix("modified "+long))
}

func TestADirectoryPastMaxPathIsWatched(t *testing.T) {
	dir := longTemp(t)
	for len(dir) < 300 {
		dir = filepath.Join(dir, strings.Repeat("d", 50))
	}
	must(t, os.MkdirAll(dir, 0o755))
	s := kernelSource(t, everyChange(dir))
	f := filepath.Join(dir, "f")
	must(t, os.WriteFile(f, nil, 0o644))
	collect(t, s, hasPrefix("created "+f))
}

// Opening the directory with no sharing at all succeeds only when
// nobody else holds it, so it is the kernel saying the handle is gone.
func TestClosingTheSourceClosesTheHandle(t *testing.T) {
	dir := longTemp(t)
	path, err := windows.UTF16PtrFromString(dir)
	must(t, err)
	exclusive := func() error {
		h, err := windows.CreateFile(path, windows.FILE_LIST_DIRECTORY, 0, nil,
			windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err == nil {
			windows.CloseHandle(h)
		}
		return err
	}
	s := kernelSource(t, everyChange(dir))
	if err := exclusive(); err == nil {
		t.Fatal("the directory opened exclusively while it was watched; this test proves nothing")
	}
	s.close()
	deadline := time.Now().Add(20 * time.Second)
	for err := exclusive(); err != nil; err = exclusive() {
		if time.Now().After(deadline) {
			t.Fatalf("the handle is still open: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
