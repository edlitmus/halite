//go:build freebsd || darwin

package beacon

import (
	"context"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// These drive the kqueue beacon against the real kernel in a temporary
// directory. They need no root and change nothing outside it, so they
// run in the plain suite on FreeBSD and macOS (issue 1268).

// kqueueInstance is one configured kqueue beacon over the given files.
func kqueueInstance(files *value.Map) *Instance {
	return &Instance{Name: "kqueue", Args: value.MapOf("files", files)}
}

// seen polls the beacon and renders each event as "change path @tag".
func seen(t *testing.T, in *Instance) []string {
	t.Helper()
	events, err := kqueueBeacon(nil, in)
	if err != nil {
		t.Fatalf("kqueue beacon: %v", err)
	}
	var out []string
	for _, ev := range events {
		out = append(out, fmt.Sprintf("%s %s @%s", ev.Data["change"], ev.Data["path"], ev.Suffix))
	}
	return out
}

// expect polls until every wanted line has been seen, for up to two
// seconds, and fails naming what was seen. Vnode notes are posted as the
// operation happens, so this normally returns on the first poll.
func expect(t *testing.T, in *Instance, want ...string) []string {
	t.Helper()
	var all []string
	deadline := time.Now().Add(2 * time.Second)
	for {
		all = append(all, seen(t, in)...)
		missing := []string{}
		for _, w := range want {
			if !hasLine(all, w) {
				missing = append(missing, w)
			}
		}
		if len(missing) == 0 {
			return all
		}
		if time.Now().After(deadline) {
			t.Fatalf("missing %q; the beacon said %q", missing, all)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func hasLine(list []string, s string) bool {
	for _, l := range list {
		if l == s {
			return true
		}
	}
	return false
}

// tag renders a path as the event suffix does.
func tag(path string) string { return strings.TrimPrefix(path, "/") }

func tempDir(t *testing.T) string {
	t.Helper()
	// EvalSymlinks: macOS's temporary directory is under /var, a link to
	// /private/var, and the beacon reports the path it was given.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func appendTo(t *testing.T, path, body string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(body); err != nil {
		t.Fatal(err)
	}
}

func release(t *testing.T, in *Instance) {
	t.Cleanup(func() { in.releaseResource(closeKqueue) })
}

// A watched directory reports its entries arriving and leaving, and the
// files in it being written, which is what Salt's inotify beacon reports
// for a directory watch with its default mask.
func TestTheKqueueBeaconReportsADirectorysFilesComingChangingAndGoing(t *testing.T) {
	dir := tempDir(t)
	write(t, filepath.Join(dir, "before"), "x")
	in := kqueueInstance(value.MapOf(dir, nil))
	release(t, in)
	if got := seen(t, in); len(got) != 0 {
		t.Fatalf("the first poll reported what was already there: %q", got)
	}

	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	write(t, a, "1")
	expect(t, in, "create "+a+" @"+tag(dir))

	appendTo(t, a, "2")
	expect(t, in, "write "+a+" @"+tag(dir))

	appendTo(t, filepath.Join(dir, "before"), "y")
	expect(t, in, "write "+filepath.Join(dir, "before")+" @"+tag(dir))

	if err := os.Rename(a, b); err != nil {
		t.Fatal(err)
	}
	expect(t, in, "delete "+a+" @"+tag(dir), "create "+b+" @"+tag(dir))

	if err := os.Remove(b); err != nil {
		t.Fatal(err)
	}
	got := expect(t, in, "delete "+b+" @"+tag(dir))
	// Once, from the directory: the file's own note is not a second one.
	n := 0
	for _, g := range got {
		if g == "delete "+b+" @"+tag(dir) {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the deletion of %s was reported %d times: %q", b, n, got)
	}
}

// A child's deletion is reported once whichever note is read first. On
// beastie the directory's note came first, its rescan closed the file's
// watch, and the file's own note was never read; the kernel promises no
// order, so this hands the two notes over file first.
func TestTheKqueueBeaconReportsAChildsDeletionOnceWhicheverNoteComesFirst(t *testing.T) {
	dir := tempDir(t)
	f := filepath.Join(dir, "gone")
	write(t, f, "x")
	in := kqueueInstance(value.MapOf(dir, nil))
	release(t, in)
	seen(t, in)
	var got []string
	_ = in.Hold(nil, func(r any) error {
		w := r.(*kqueueWatcher)
		// Held over the removal, so the reader (issue 1278) drains the
		// real notes only after these, when the watch is gone.
		w.arrivals.feed.mu.Lock()
		defer w.arrivals.feed.mu.Unlock()
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
		w.handle(w.byPath[f].fd, syscall.NOTE_DELETE)
		w.handle(w.byPath[dir].fd, syscall.NOTE_WRITE)
		for _, ev := range w.events {
			got = append(got, fmt.Sprintf("%s %s", ev.Data["change"], ev.Data["path"]))
		}
		w.events = nil
		return nil
	})
	if len(got) != 1 || got[0] != "delete "+f {
		t.Fatalf("the deletion was reported as %q, want once", got)
	}
}

// A file whose content is changed and put back between two polls is
// still reported as written: the kernel kept the note. A polling watcher
// such as `filechanges` compares digests and sees nothing. A file
// created and removed between polls is found by rescanning the directory,
// and whether the rescan happens between the two depends on when the
// reader wakes (issue 1278). So it is reported as created and deleted, or
// not at all, and never as one without the other. A rescan that falls
// between os.WriteFile's create and its write watches the file in time
// for the write's own note, so a reported pair may carry a write too: it
// happened, and under load it did in 141 of 300 runs (issue 1288).
func TestTheKqueueBeaconSeesAChangeUndoneBetweenPolls(t *testing.T) {
	dir := tempDir(t)
	f := filepath.Join(dir, "conf")
	write(t, f, "original")
	in := kqueueInstance(value.MapOf(dir, nil))
	release(t, in)
	seen(t, in)
	write(t, f, "changed")
	write(t, f, "original")
	expect(t, in, "write "+f+" @"+tag(dir))

	brief := filepath.Join(dir, "brief")
	write(t, brief, "x")
	if err := os.Remove(brief); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	got := seen(t, in)
	created := hasLine(got, "create "+brief+" @"+tag(dir))
	deleted := hasLine(got, "delete "+brief+" @"+tag(dir))
	want := map[bool]int{true: 2, false: 0}[created]
	if created && hasLine(got, "write "+brief+" @"+tag(dir)) {
		want++
	}
	if created != deleted || len(got) != want {
		t.Errorf("a file created and removed between polls was reported as %q, not as both halves or neither", got)
	}
}

// With recurse and auto_add, a directory created under the watched one
// is watched in turn, and so are the files that appear in it.
func TestTheKqueueBeaconFollowsANewSubdirectoryWithAutoAdd(t *testing.T) {
	dir := tempDir(t)
	in := kqueueInstance(value.MapOf(dir, value.MapOf("recurse", true, "auto_add", true)))
	release(t, in)
	seen(t, in)

	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	expect(t, in, "create "+sub+" @"+tag(dir))

	f := filepath.Join(sub, "inner")
	write(t, f, "1")
	expect(t, in, "create "+f+" @"+tag(sub))
	appendTo(t, f, "2")
	expect(t, in, "write "+f+" @"+tag(sub))
}

// Without auto_add, a new subdirectory is reported but not watched, as
// with Salt's inotify beacon.
func TestTheKqueueBeaconDoesNotFollowANewSubdirectoryWithoutAutoAdd(t *testing.T) {
	dir := tempDir(t)
	in := kqueueInstance(value.MapOf(dir, value.MapOf("recurse", true)))
	release(t, in)
	seen(t, in)
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	expect(t, in, "create "+sub+" @"+tag(dir))
	write(t, filepath.Join(sub, "inner"), "1")
	time.Sleep(50 * time.Millisecond)
	if got := seen(t, in); len(got) != 0 {
		t.Errorf("a file in an unwatched subdirectory was reported: %q", got)
	}
}

// A watched file that is deleted is reported, and watched again when it
// comes back: the configuration names a path, not a descriptor.
func TestTheKqueueBeaconWatchesAFileAgainWhenItComesBack(t *testing.T) {
	dir := tempDir(t)
	f := filepath.Join(dir, "conf")
	write(t, f, "1")
	in := kqueueInstance(value.MapOf(f, value.MapOf("mask", []any{"create", "delete", "write", "attrib"})))
	release(t, in)
	seen(t, in)

	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	expect(t, in, "delete "+f+" @"+tag(f))

	write(t, f, "2")
	expect(t, in, "create "+f+" @"+tag(f))

	appendTo(t, f, "3")
	expect(t, in, "write "+f+" @"+tag(f))
	if err := os.Chmod(f, 0o600); err != nil {
		t.Fatal(err)
	}
	expect(t, in, "attrib "+f+" @"+tag(f))
}

// A path configured before it exists is watched once it appears.
func TestTheKqueueBeaconWaitsForAPathThatDoesNotExistYet(t *testing.T) {
	dir := tempDir(t)
	later := filepath.Join(dir, "later")
	in := kqueueInstance(value.MapOf(later, nil))
	release(t, in)
	seen(t, in)
	if err := os.Mkdir(later, 0o755); err != nil {
		t.Fatal(err)
	}
	expect(t, in, "create "+later+" @"+tag(later))
	f := filepath.Join(later, "x")
	write(t, f, "1")
	expect(t, in, "create "+f+" @"+tag(later))
}

// `exclude` takes a prefix, a glob whose `*` crosses directories, and a
// regular expression, as Salt's does.
func TestTheKqueueBeaconExcludesWhatItIsTold(t *testing.T) {
	dir := tempDir(t)
	in := kqueueInstance(value.MapOf(dir, value.MapOf("exclude", []any{
		filepath.Join(dir, "skip"),
		"*.swp",
		value.MapOf(`\.tmp[0-9]+$`, value.MapOf("regex", true)),
	})))
	release(t, in)
	seen(t, in)
	for _, name := range []string{"skipme", "x.swp", "y.tmp42", "kept"} {
		write(t, filepath.Join(dir, name), "1")
	}
	kept := filepath.Join(dir, "kept")
	got := expect(t, in, "create "+kept+" @"+tag(dir))
	// kept may also be reported as written, when the reader watched it
	// between its create and its write (issue 1288): that one is not
	// excluded, and it happened. Anything else is.
	others := slices.DeleteFunc(slices.Clone(got), func(line string) bool {
		return line == "create "+kept+" @"+tag(dir) || line == "write "+kept+" @"+tag(dir)
	})
	if len(others) != 0 {
		t.Errorf("excluded files were reported: %q", got)
	}
}

func TestTheKqueueBeaconRefusesAConfigurationItCannotRead(t *testing.T) {
	for name, files := range map[string]*value.Map{
		"relative path": value.MapOf("etc/hosts", nil),
		"unknown mask":  value.MapOf("/etc", value.MapOf("mask", []any{"modify"})),
		"unknown key":   value.MapOf("/etc", value.MapOf("recursive", true)),
		"bad regex":     value.MapOf("/etc", value.MapOf("exclude", []any{value.MapOf(`(a)\1`, value.MapOf("regex", true))})),
	} {
		in := kqueueInstance(files)
		if _, err := kqueueBeacon(nil, in); err == nil {
			t.Errorf("%s: accepted", name)
		}
		in.releaseResource(closeKqueue)
	}
}

// Releasing the instance closes the queue and every watch, which is the
// point of the engine's Close: a node that modifies a beacon a thousand
// times must not hold a thousand queues.
func TestReleasingAKqueueBeaconClosesEveryDescriptor(t *testing.T) {
	dir := tempDir(t)
	for i := 0; i < 5; i++ {
		write(t, filepath.Join(dir, fmt.Sprint(i)), "x")
	}
	in := kqueueInstance(value.MapOf(dir, nil))
	seen(t, in)
	var fds []int
	_ = in.Hold(nil, func(r any) error {
		w := r.(*kqueueWatcher)
		fds = append(fds, w.kq)
		for fd := range w.byFD {
			fds = append(fds, fd)
		}
		return nil
	})
	if len(fds) != 7 {
		t.Fatalf("%d descriptors open for a directory of 5 files, want 7 (queue, directory, files)", len(fds))
	}
	in.releaseResource(closeKqueue)
	sort.Ints(fds)
	for _, fd := range fds {
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); !errors.Is(err, syscall.EBADF) {
			t.Errorf("descriptor %d is still open after release (fstat: %v)", fd, err)
		}
	}
}

// Out of descriptors, a watch that cannot be opened is reported as
// `watch_limit`, naming the path, rather than silently not watched.
// The limit is lowered in a child process, so this test's own process
// keeps its descriptors.
func TestAKqueueWatchThatCannotBeOpenedIsReported(t *testing.T) {
	if dir := os.Getenv("HALOSTAT_KQUEUE_LIMIT_DIR"); dir != "" {
		kqueueLimitChild(dir)
		return
	}
	dir := tempDir(t)
	for i := 0; i < 20; i++ {
		write(t, filepath.Join(dir, fmt.Sprintf("f%02d", i)), "x")
	}
	cmd := osexec.Command(os.Args[0], "-test.run=^TestAKqueueWatchThatCannotBeOpenedIsReported$")
	cmd.Env = append(os.Environ(), "HALOSTAT_KQUEUE_LIMIT_DIR="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	// A few descriptors past what the reader's pipe, the queue and the
	// directory take, so most of the twenty are refused; each is reported
	// once.
	reported := map[string]int{}
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "WATCH_LIMIT" {
			reported[f[1]]++
		}
	}
	if len(reported) < 10 {
		t.Fatalf("%d watch_limit events for 20 files under a lowered descriptor limit:\n%s", len(reported), out)
	}
	for path, n := range reported {
		if !strings.HasPrefix(path, dir+"/f") || n != 1 {
			t.Errorf("%s: reported %d times, want once and inside %s", path, n, dir)
		}
	}
	t.Logf("%d of 20 files reported as watch_limit", len(reported))
}

// kqueueLimitChild lowers its own descriptor limit to a few above what
// it has open, watches dir, and prints the watch_limit events.
func kqueueLimitChild(dir string) {
	probe, err := os.Open(os.DevNull)
	if err != nil {
		fmt.Println("probe:", err)
		os.Exit(1)
	}
	next := int(probe.Fd())
	probe.Close()
	// As before the reader's pipe (issue 1278), and two more for it: with
	// too few, the directory's own listing is refused and no file is tried.
	var lim syscall.Rlimit
	setLimit(&lim.Cur, next+7)
	setLimit(&lim.Max, next+7)
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		fmt.Println("setrlimit:", err)
		os.Exit(1)
	}
	in := kqueueInstance(value.MapOf(dir, nil))
	// Enough tokens to hand every refusal over in the one poll.
	in.RateLimit = 100
	events, err := kqueueBeacon(nil, in)
	if err != nil {
		fmt.Println("beacon:", err)
		os.Exit(1)
	}
	for _, ev := range events {
		if ev.Data["change"] == "watch_limit" {
			fmt.Printf("WATCH_LIMIT %s %v\n", ev.Data["path"], ev.Data["error"])
		}
	}
	in.releaseResource(closeKqueue)
}

// setLimit sets an rlimit field, which is int64 on FreeBSD and uint64 on
// macOS.
func setLimit[T int64 | uint64](field *T, n int) { *field = T(n) }

// Through the engine and the registry this build ships, as the node runs
// it: a change becomes an event on the bus, and deleting the beacon gives
// its descriptors back. The registry's Close is what the second half
// proves is wired; a kqueue beacon registered without one would leak a
// queue per `beacons.modify`.
func TestTheKqueueBeaconRunsUnderTheEngineAndDeletingItClosesItsQueue(t *testing.T) {
	dir := tempDir(t)
	rec := newRecorder()
	e := &Engine{
		Registry: New(),
		Tick:     5 * time.Millisecond,
		Context:  func() *exec.Context { return nil },
		Send:     rec.Send,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = e.Run(ctx) }()
	config := value.MapOf("beacon_data", []any{
		value.MapOf("files", value.MapOf(dir, nil)),
		value.MapOf("interval", int64(1)),
	})
	if err := e.Add("kqueue", config); err != nil {
		t.Fatal(err)
	}
	var kq int
	deadline := time.Now().Add(5 * time.Second)
	for kq == 0 {
		e.mu.Lock()
		in := e.Instances[0]
		e.mu.Unlock()
		in.resMu.Lock()
		if w, ok := in.res.(*kqueueWatcher); ok {
			kq = w.kq
		}
		in.resMu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("the engine never polled the kqueue beacon")
		}
		time.Sleep(10 * time.Millisecond)
	}

	write(t, filepath.Join(dir, "new"), "x")
	for !strings.Contains(strings.Join(rec.tags(), " "), "kqueue/"+tag(dir)) {
		if time.Now().After(deadline) {
			t.Fatalf("no kqueue event reached the bus; sent %q", rec.tags())
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := e.Delete("kqueue"); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(kq, &st); !errors.Is(err, syscall.EBADF) {
		t.Errorf("the queue's descriptor %d is still open after beacons.delete (fstat: %v)", kq, err)
	}
}
