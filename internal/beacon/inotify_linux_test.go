package beacon

import (
	"context"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// These drive the inotify beacon against the real kernel in a temporary
// directory. They need no root and change nothing outside it, so they
// run in the plain suite on Linux (issue 1269).

func inotifyInstance(files *value.Map) *Instance {
	in := &Instance{Name: "inotify", Args: value.MapOf("files", files)}
	return in
}

func inotifyRelease(t *testing.T, in *Instance) {
	t.Cleanup(func() { in.releaseResource(closeInotify) })
}

// inotifySeen polls once and renders each event as "change path @tag".
func inotifySeen(t *testing.T, in *Instance) []string {
	t.Helper()
	events, err := inotifyBeacon(nil, in)
	if err != nil {
		t.Fatalf("inotify beacon: %v", err)
	}
	var out []string
	for _, ev := range events {
		out = append(out, fmt.Sprintf("%s %s @%s", ev.Data["change"], ev.Data["path"], ev.Suffix))
	}
	return out
}

// inotifyExpect polls until every wanted line has been seen, for up to
// two seconds, and returns everything seen.
func inotifyExpect(t *testing.T, in *Instance, want ...string) []string {
	t.Helper()
	var all []string
	deadline := time.Now().Add(2 * time.Second)
	for {
		all = append(all, inotifySeen(t, in)...)
		var missing []string
		for _, w := range want {
			if !inotifyHas(all, w) {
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

func inotifyHas(list []string, s string) bool {
	for _, l := range list {
		if l == s {
			return true
		}
	}
	return false
}

func inotifyTag(path string) string { return strings.TrimPrefix(path, "/") }

func inotifyWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The default mask is Salt's: create, delete and modify, reported for a
// directory's entries under the directory's tag, with pyinotify's names.
func TestTheInotifyBeaconReportsADirectorysFilesComingChangingAndGoing(t *testing.T) {
	dir := t.TempDir()
	in := inotifyInstance(value.MapOf(dir, nil))
	inotifyRelease(t, in)
	if got := inotifySeen(t, in); len(got) != 0 {
		t.Fatalf("the first poll reported %q; what is there at setup is the baseline", got)
	}
	f := filepath.Join(dir, "a")
	inotifyWrite(t, f, "one")
	inotifyExpect(t, in, "IN_CREATE "+f+" @"+inotifyTag(dir), "IN_MODIFY "+f+" @"+inotifyTag(dir))
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	inotifyExpect(t, in, "IN_DELETE "+f+" @"+inotifyTag(dir))
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	inotifyExpect(t, in, "IN_CREATE|IN_ISDIR "+sub+" @"+inotifyTag(dir))
}

// A mask that asks for moves reports both halves of a rename.
func TestTheInotifyBeaconReportsARenameWhenAskedFor(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "from"), filepath.Join(dir, "to")
	inotifyWrite(t, from, "x")
	in := inotifyInstance(value.MapOf(dir, value.MapOf("mask", []any{"moved_from", "moved_to"})))
	inotifyRelease(t, in)
	inotifySeen(t, in)
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
	got := inotifyExpect(t, in, "IN_MOVED_FROM "+from+" @"+inotifyTag(dir), "IN_MOVED_TO "+to+" @"+inotifyTag(dir))
	for _, line := range got {
		if strings.HasPrefix(line, "IN_CREATE") || strings.HasPrefix(line, "IN_DELETE") {
			t.Errorf("reported %q, which the mask did not ask for", line)
		}
	}
}

// Every watch asks the kernel for creations and moves, to keep its
// watches right, whatever the mask says. Those are not reported unless
// the mask asks for them.
func TestTheInotifyBeaconReportsOnlyWhatItsMaskAsksFor(t *testing.T) {
	dir := t.TempDir()
	in := inotifyInstance(value.MapOf(dir, value.MapOf("mask", []any{"modify"})))
	inotifyRelease(t, in)
	inotifySeen(t, in)
	f := filepath.Join(dir, "new")
	inotifyWrite(t, f, "x")
	got := inotifyExpect(t, in, "IN_MODIFY "+f+" @"+inotifyTag(dir))
	for _, line := range got {
		if !strings.HasPrefix(line, "IN_MODIFY ") {
			t.Errorf("reported %q, which the mask did not ask for", line)
		}
	}
}

// With recurse and auto_add, a directory made later is watched, and what
// is made in it is reported under its own tag.
func TestTheInotifyBeaconFollowsANewSubdirectoryWithAutoAdd(t *testing.T) {
	dir := t.TempDir()
	in := inotifyInstance(value.MapOf(dir, value.MapOf("recurse", true, "auto_add", true)))
	inotifyRelease(t, in)
	inotifySeen(t, in)
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	inotifyExpect(t, in, "IN_CREATE|IN_ISDIR "+sub+" @"+inotifyTag(dir))
	f := filepath.Join(sub, "f")
	inotifyWrite(t, f, "x")
	inotifyExpect(t, in, "IN_CREATE "+f+" @"+inotifyTag(sub))
}

// `mkdir -p a/b && touch a/b/f` between two polls reports all three,
// with auto_add alone, as pyinotify's auto_add does: a new directory is
// listed when it is watched, because everything in it is new too. Found
// by running the same steps through pyinotify 0.9.6 and this beacon.
func TestTheInotifyBeaconReportsWhatWasMadeInANewDirectoryBeforeItWasWatched(t *testing.T) {
	dir := t.TempDir()
	in := inotifyInstance(value.MapOf(dir, value.MapOf("auto_add", true)))
	inotifyRelease(t, in)
	inotifySeen(t, in)
	a := filepath.Join(dir, "a")
	b := filepath.Join(a, "b")
	if err := os.MkdirAll(b, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(b, "f")
	inotifyWrite(t, f, "x")
	inotifyExpect(t, in,
		"IN_CREATE|IN_ISDIR "+a+" @"+inotifyTag(dir),
		"IN_CREATE|IN_ISDIR "+b+" @"+inotifyTag(a),
		"IN_CREATE "+f+" @"+inotifyTag(b))
	g := filepath.Join(b, "g")
	inotifyWrite(t, g, "x")
	inotifyExpect(t, in, "IN_CREATE "+g+" @"+inotifyTag(b))
}

// Without auto_add a new directory is reported and not watched.
func TestTheInotifyBeaconDoesNotFollowANewSubdirectoryWithoutAutoAdd(t *testing.T) {
	dir := t.TempDir()
	in := inotifyInstance(value.MapOf(dir, value.MapOf("recurse", true)))
	inotifyRelease(t, in)
	inotifySeen(t, in)
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	inotifyExpect(t, in, "IN_CREATE|IN_ISDIR "+sub+" @"+inotifyTag(dir))
	inotifyWrite(t, filepath.Join(sub, "f"), "x")
	time.Sleep(100 * time.Millisecond)
	if got := inotifySeen(t, in); len(got) != 0 {
		t.Errorf("a file in an unwatched new directory was reported: %q", got)
	}
}

// recurse watches the subdirectories that are there at setup.
func TestTheInotifyBeaconRecursesIntoExistingSubdirectories(t *testing.T) {
	dir := t.TempDir()
	deep := filepath.Join(dir, "a", "b")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	in := inotifyInstance(value.MapOf(dir, value.MapOf("recurse", true)))
	inotifyRelease(t, in)
	inotifySeen(t, in)
	f := filepath.Join(deep, "f")
	inotifyWrite(t, f, "x")
	inotifyExpect(t, in, "IN_CREATE "+f+" @"+inotifyTag(deep))
}

// A watched file that is deleted is watched again when it comes back,
// and the kernel's dropped watch is not left behind.
func TestTheInotifyBeaconWatchesAFileAgainWhenItComesBack(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "watched")
	inotifyWrite(t, f, "one")
	in := inotifyInstance(value.MapOf(f, nil))
	inotifyRelease(t, in)
	inotifySeen(t, in)
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	inotifySeen(t, in) // takes the kernel's IN_IGNORED
	inotifyWrite(t, f, "two")
	inotifyExpect(t, in, "IN_CREATE "+f+" @"+inotifyTag(f))
	inotifyWrite(t, f, "three")
	inotifyExpect(t, in, "IN_MODIFY "+f+" @"+inotifyTag(f))
}

// A path that does not exist yet is looked for on every poll.
func TestTheInotifyBeaconWaitsForAPathThatDoesNotExistYet(t *testing.T) {
	dir := t.TempDir()
	later := filepath.Join(dir, "later")
	in := inotifyInstance(value.MapOf(later, nil))
	inotifyRelease(t, in)
	inotifySeen(t, in)
	if err := os.Mkdir(later, 0o755); err != nil {
		t.Fatal(err)
	}
	inotifyExpect(t, in, "IN_CREATE "+later+" @"+inotifyTag(later))
	f := filepath.Join(later, "f")
	inotifyWrite(t, f, "x")
	inotifyExpect(t, in, "IN_CREATE "+f+" @"+inotifyTag(later))
}

// exclude takes a prefix, a glob and a regular expression, as Salt's.
func TestTheInotifyBeaconExcludesWhatItIsTold(t *testing.T) {
	dir := t.TempDir()
	in := inotifyInstance(value.MapOf(dir, value.MapOf("exclude", []any{
		filepath.Join(dir, "skip"),
		"*.swp",
		value.MapOf(`\.tmp$`, value.MapOf("regex", true)),
	})))
	inotifyRelease(t, in)
	inotifySeen(t, in)
	for _, name := range []string{"skipped", "file.swp", "file.tmp"} {
		inotifyWrite(t, filepath.Join(dir, name), "x")
	}
	kept := filepath.Join(dir, "kept")
	inotifyWrite(t, kept, "x")
	got := inotifyExpect(t, in, "IN_CREATE "+kept+" @"+inotifyTag(dir))
	for _, line := range got {
		if !strings.Contains(line, kept) {
			t.Errorf("an excluded path was reported: %q", line)
		}
	}
}

func TestTheInotifyBeaconRefusesAConfigurationItCannotRead(t *testing.T) {
	for name, files := range map[string]*value.Map{
		"relative path": value.MapOf("etc/hosts", nil),
		"kqueue mask":   value.MapOf("/etc", value.MapOf("mask", []any{"write"})),
		"unknown key":   value.MapOf("/etc", value.MapOf("recursive", true)),
		"bad regex":     value.MapOf("/etc", value.MapOf("exclude", []any{value.MapOf(`(a)\1`, value.MapOf("regex", true))})),
	} {
		in := inotifyInstance(files)
		if _, err := inotifyBeacon(nil, in); err == nil {
			t.Errorf("%s: accepted", name)
		}
		in.releaseResource(closeInotify)
	}
	// Salt's top-level `coalesce`, and a typo beside `files`, are refused
	// rather than taken and ignored.
	for _, key := range []string{"coalesce", "file"} {
		in := &Instance{Name: "inotify", Args: value.MapOf("files", value.MapOf(t.TempDir(), nil), key, true)}
		if _, err := inotifyBeacon(nil, in); err == nil {
			t.Errorf("a top-level %q was accepted", key)
		}
		in.releaseResource(closeInotify)
	}
}

// Releasing the instance closes its inotify descriptor, which drops
// every watch on it.
func TestReleasingAnInotifyBeaconClosesItsDescriptor(t *testing.T) {
	dir := t.TempDir()
	in := inotifyInstance(value.MapOf(dir, nil))
	inotifySeen(t, in)
	fd := -1
	_ = in.Hold(nil, func(r any) error { fd = r.(*inotifyWatcher).fd; return nil })
	if _, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd)); err != nil {
		t.Fatalf("descriptor %d is not open before release: %v", fd, err)
	}
	in.releaseResource(closeInotify)
	if target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd)); err == nil && strings.Contains(target, "inotify") {
		t.Errorf("descriptor %d is still open after release: %s", fd, target)
	}
}

// More events than the kernel queues between two polls are reported as
// a gap, never silently lost (SPEC 16.2).
func TestAnInotifyQueueOverflowIsReportedAsAGap(t *testing.T) {
	raw, err := os.ReadFile("/proc/sys/fs/inotify/max_queued_events")
	if err != nil {
		t.Skipf("cannot read the queue limit: %v", err)
	}
	limit, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || limit > 200000 {
		t.Skipf("max_queued_events is %q; too many files to make one per event", raw)
	}
	dir := t.TempDir()
	in := inotifyInstance(value.MapOf(dir, value.MapOf("mask", []any{"create"})))
	// Room to hand everything over in one poll.
	in.QueueDepth, in.RateLimit = limit+1000, float64(limit+1000)
	inotifyRelease(t, in)
	inotifySeen(t, in)
	// The reader drains the queue as it fills (issue 1278), so it is held
	// off while the files are made, or the kernel's queue never fills.
	_ = in.Hold(nil, func(r any) error {
		feed := r.(*inotifyWatcher).arrivals.feed
		feed.mu.Lock()
		defer feed.mu.Unlock()
		for i := 0; i < limit+100; i++ {
			f, err := os.Create(filepath.Join(dir, strconv.Itoa(i)))
			if err != nil {
				t.Fatal(err)
			}
			f.Close()
		}
		return nil
	})
	events, err := inotifyBeacon(nil, in)
	if err != nil {
		t.Fatal(err)
	}
	gaps := 0
	for _, ev := range events {
		if ev.Data["change"] == "IN_Q_OVERFLOW" && ev.Data["gap"] == true && ev.Suffix == "overflow" {
			gaps++
		}
	}
	if gaps != 1 {
		t.Fatalf("%d gap events after %d creates against a %d-event queue (%d events in all), want 1", gaps, limit+100, limit, len(events))
	}
	t.Logf("%d events and one gap after %d creates against a %d-event queue", len(events), limit+100, limit)
}

// The kernel refusing a watch is reported as `watch_limit`, naming the
// path. The limit is lowered in a child process in its own user
// namespace, where /proc/sys/user/max_inotify_watches is its own and
// nothing outside it is affected; no root is needed.
func TestAnInotifyWatchTheKernelRefusesIsReported(t *testing.T) {
	if dir := os.Getenv("HALOSTAT_INOTIFY_LIMIT_DIR"); dir != "" {
		inotifyLimitChild(dir)
		return
	}
	dir := t.TempDir()
	for i := 0; i < 10; i++ {
		if err := os.Mkdir(filepath.Join(dir, fmt.Sprintf("d%02d", i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := osexec.Command(os.Args[0], "-test.run=^TestAnInotifyWatchTheKernelRefusesIsReported$")
	cmd.Env = append(os.Environ(), "HALOSTAT_INOTIFY_LIMIT_DIR="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EINVAL) {
			t.Skipf("this machine does not allow an unprivileged user namespace (%v), so the limit cannot be lowered without root", err)
		}
		t.Fatalf("child: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "SKIP-LIMIT") {
		t.Skipf("the child could not lower its watch limit:\n%s", out)
	}
	reported := map[string]int{}
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "WATCH_LIMIT" {
			reported[f[1]]++
		}
	}
	// Three watches: the root and two of the ten subdirectories.
	if len(reported) < 7 {
		t.Fatalf("%d watch_limit events for 10 subdirectories under a 3-watch limit:\n%s", len(reported), out)
	}
	for path, n := range reported {
		if !strings.HasPrefix(path, dir+"/d") || n != 1 {
			t.Errorf("%s: reported %d times, want once and inside %s", path, n, dir)
		}
	}
	t.Logf("%d of 10 subdirectories reported as watch_limit", len(reported))
}

func inotifyLimitChild(dir string) {
	if err := os.WriteFile("/proc/sys/user/max_inotify_watches", []byte("3"), 0); err != nil {
		fmt.Println("SKIP-LIMIT", err)
		return
	}
	in := inotifyInstance(value.MapOf(dir, value.MapOf("recurse", true)))
	events, err := inotifyBeacon(nil, in)
	if err != nil {
		fmt.Println("beacon:", err)
		os.Exit(1)
	}
	for _, ev := range events {
		if ev.Data["change"] == "watch_limit" {
			fmt.Printf("WATCH_LIMIT %s %v %v\n", ev.Data["path"], ev.Data["error"], ev.Data["max_user_watches"])
		}
	}
	in.releaseResource(closeInotify)
}

// Through the engine and the registry this build ships, as the node runs
// it: a change becomes an event on the bus, and deleting the beacon
// closes its descriptor.
func TestTheInotifyBeaconRunsUnderTheEngineAndDeletingItClosesItsDescriptor(t *testing.T) {
	dir := t.TempDir()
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
	if err := e.Add("inotify", config); err != nil {
		t.Fatal(err)
	}
	fd := -1
	deadline := time.Now().Add(5 * time.Second)
	for fd < 0 {
		e.mu.Lock()
		in := e.Instances[0]
		e.mu.Unlock()
		in.resMu.Lock()
		if w, ok := in.res.(*inotifyWatcher); ok {
			fd = w.fd
		}
		in.resMu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("the engine never polled the inotify beacon")
		}
		time.Sleep(10 * time.Millisecond)
	}
	inotifyWrite(t, filepath.Join(dir, "new"), "x")
	for !strings.Contains(strings.Join(rec.tags(), " "), "inotify/"+inotifyTag(dir)) {
		if time.Now().After(deadline) {
			t.Fatalf("no inotify event reached the bus; sent %q", rec.tags())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := e.Delete("inotify"); err != nil {
		t.Fatal(err)
	}
	if target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd)); err == nil && strings.Contains(target, "inotify") {
		t.Errorf("the inotify descriptor %d is still open after beacons.delete: %s", fd, target)
	}
}
