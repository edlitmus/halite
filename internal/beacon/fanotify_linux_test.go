//go:build linux

package beacon

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/halostat/halostat/internal/value"
)

// The fanotify beacon against the real kernel (issue 1270).
//
// The live tests need root, for CAP_SYS_ADMIN, and each marks only a
// tmpfs it mounts for itself in a fresh directory and unmounts after: a
// filesystem mark on / would report every write on the machine, and a
// failed test would leave it to somebody else's test. The rest need
// neither and run in the plain suite.

func fanotifyInstance(mounts *value.Map) *Instance {
	return &Instance{Name: "fanotify", Args: value.MapOf("mounts", mounts)}
}

// liveTmpfs mounts a tmpfs for one test, and releases the instance
// before unmounting it.
func liveTmpfs(t *testing.T) string {
	t.Helper()
	if os.Getenv("HALOSTAT_SYSTEM_LIVE") != "1" {
		t.Skip("set HALOSTAT_SYSTEM_LIVE=1 to mark a real filesystem with fanotify")
	}
	if os.Geteuid() != 0 {
		t.Skip("fanotify needs CAP_SYS_ADMIN; run as root")
	}
	dir := t.TempDir()
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "size=256m"); err != nil {
		t.Fatalf("mounting a tmpfs at %s: %v", dir, err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(dir, 0); err != nil && err != unix.EINVAL {
			t.Errorf("unmounting %s: %v", dir, err)
		}
	})
	return dir
}

func fanotifyLines(t *testing.T, in *Instance) []string {
	t.Helper()
	events, err := fanotifyBeacon(nil, in)
	if err != nil {
		t.Fatalf("fanotify beacon: %v", err)
	}
	var out []string
	for _, ev := range events {
		line := fmt.Sprintf("%s %s @%s", ev.Data["change"], ev.Data["path"], ev.Suffix)
		if _, ok := ev.Data["unresolved"]; ok {
			line += " unresolved"
		}
		out = append(out, line)
	}
	return out
}

// fanotifyExpect polls until every wanted line is seen, for two seconds.
func fanotifyExpect(t *testing.T, in *Instance, want ...string) []string {
	t.Helper()
	var all []string
	deadline := time.Now().Add(2 * time.Second)
	for {
		all = append(all, fanotifyLines(t, in)...)
		var missing []string
		for _, w := range want {
			if !containsLine(all, w) {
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

func containsLine(list []string, s string) bool {
	for _, l := range list {
		if l == s {
			return true
		}
	}
	return false
}

func suffixOf(path string) string { return strings.TrimPrefix(path, "/") }

func released(t *testing.T, in *Instance) {
	t.Cleanup(func() { in.releaseResource(closeFanotify) })
}

func mustRun(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestLiveFanotifyReportsCreateModifyDeleteAndMoves(t *testing.T) {
	dir := liveTmpfs(t)
	in := fanotifyInstance(value.MapOf(dir, value.MapOf("mask",
		[]any{"create", "modify", "delete", "moved_from", "moved_to"})))
	released(t, in)
	if got := fanotifyLines(t, in); len(got) != 0 {
		t.Fatalf("a new watch reported %q before anything changed", got)
	}
	a, b, sub := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "sub")
	mustRun(t, os.WriteFile(a, []byte("one"), 0o644))
	mustRun(t, os.Rename(a, b))
	mustRun(t, os.Remove(b))
	mustRun(t, os.Mkdir(sub, 0o755))
	tag := suffixOf(dir)
	fanotifyExpect(t, in,
		"create "+a+" @"+tag,
		"modify "+a+" @"+tag,
		"moved_from "+a+" @"+tag,
		"moved_to "+b+" @"+tag,
		"delete "+b+" @"+tag,
		"create "+sub+" @"+tag,
	)
}

// One mark covers the filesystem, and a root reports only under itself.
func TestLiveFanotifyReportsOnlyUnderItsPath(t *testing.T) {
	dir := liveTmpfs(t)
	watched, other := filepath.Join(dir, "watched"), filepath.Join(dir, "other")
	mustRun(t, os.Mkdir(watched, 0o755))
	mustRun(t, os.Mkdir(other, 0o755))
	in := fanotifyInstance(value.MapOf(watched, nil))
	released(t, in)
	fanotifyLines(t, in)
	mustRun(t, os.WriteFile(filepath.Join(other, "x"), nil, 0o644))
	mustRun(t, os.WriteFile(filepath.Join(watched, "y"), nil, 0o644))
	got := fanotifyExpect(t, in, "create "+filepath.Join(watched, "y")+" @"+suffixOf(watched))
	for _, line := range got {
		if strings.Contains(line, other) {
			t.Errorf("a change outside the watched path was reported: %q", line)
		}
	}
}

func TestLiveFanotifyExcludes(t *testing.T) {
	dir := liveTmpfs(t)
	skip := filepath.Join(dir, "skip")
	mustRun(t, os.Mkdir(skip, 0o755))
	in := fanotifyInstance(value.MapOf(dir, value.MapOf("exclude", []any{
		skip, "*.tmp", value.MapOf(`\.swp$`, value.MapOf("regex", true)),
	})))
	released(t, in)
	fanotifyLines(t, in)
	for _, name := range []string{"skip/x", "a.tmp", "b.swp", "kept"} {
		mustRun(t, os.WriteFile(filepath.Join(dir, name), nil, 0o644))
	}
	got := fanotifyExpect(t, in, "create "+filepath.Join(dir, "kept")+" @"+suffixOf(dir))
	for _, line := range got {
		if !strings.Contains(line, "/kept ") {
			t.Errorf("an excluded change was reported: %q", line)
		}
	}
}

func openDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func TestLiveFanotifyReleaseClosesItsDescriptor(t *testing.T) {
	dir := liveTmpfs(t)
	before := openDescriptors(t)
	in := fanotifyInstance(value.MapOf(dir, nil))
	fanotifyLines(t, in)
	if during := openDescriptors(t); during != before+3 {
		t.Fatalf("a watch holds %d descriptors between polls, want 3 (its queue, and its reader's pipe)", during-before)
	}
	in.releaseResource(closeFanotify)
	if after := openDescriptors(t); after != before {
		t.Fatalf("%d descriptors are still open after release", after-before)
	}
}

// A descriptor held on the filesystem between polls would make umount
// fail with EBUSY.
func TestLiveFanotifyDoesNotKeepItsFilesystemFromUnmounting(t *testing.T) {
	dir := liveTmpfs(t)
	in := fanotifyInstance(value.MapOf(dir, nil))
	released(t, in)
	fanotifyLines(t, in)
	mustRun(t, os.WriteFile(filepath.Join(dir, "a"), nil, 0o644))
	fanotifyExpect(t, in, "create "+filepath.Join(dir, "a")+" @"+suffixOf(dir))
	if err := unix.Unmount(dir, 0); err != nil {
		t.Fatalf("the watched tmpfs did not unmount: %v", err)
	}
}

// An event whose directory is gone before the poll is still reported.
func TestLiveFanotifyReportsAChangeInADirectoryRemovedBeforeThePoll(t *testing.T) {
	dir := liveTmpfs(t)
	in := fanotifyInstance(value.MapOf(dir, nil))
	released(t, in)
	fanotifyLines(t, in)
	sub := filepath.Join(dir, "sub")
	mustRun(t, os.Mkdir(sub, 0o755))
	mustRun(t, os.WriteFile(filepath.Join(sub, "f"), nil, 0o644))
	mustRun(t, os.Remove(filepath.Join(sub, "f")))
	mustRun(t, os.Remove(sub))
	fanotifyExpect(t, in, "create f @"+suffixOf(dir)+" unresolved")
}

// The kernel's queue holds max_queued_events; past it, events are
// dropped and one FAN_Q_OVERFLOW stands for them.
func TestLiveFanotifyReportsAnOverflowAsAGap(t *testing.T) {
	dir := liveTmpfs(t)
	limit := 16384
	if raw, err := os.ReadFile("/proc/sys/fs/fanotify/max_queued_events"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil {
			limit = n
		}
	}
	in := fanotifyInstance(value.MapOf(dir, value.MapOf("mask", []any{"create"})))
	// Room to hand everything over in one poll.
	in.QueueDepth, in.RateLimit = limit+2000, float64(limit+2000)
	released(t, in)
	fanotifyLines(t, in)
	// The reader drains the queue as it fills (issue 1278), so it is held
	// off while the files are made, or the kernel's queue never fills.
	_ = in.Hold(nil, func(r any) error {
		feed := r.(*fanotifyWatcher).arrivals.feed
		feed.mu.Lock()
		defer feed.mu.Unlock()
		for i := 0; i < limit+1000; i++ {
			f, err := os.Create(filepath.Join(dir, "f"+strconv.Itoa(i)))
			mustRun(t, err)
			f.Close()
		}
		return nil
	})
	got := fanotifyLines(t, in)
	if !containsLine(got, "overflow "+dir+" @"+suffixOf(dir)) {
		t.Fatalf("%d creates past a %d-event queue were reported without an overflow (%d events)", limit+1000, limit, len(got))
	}
	t.Logf("queue %d: %d events, then the overflow", limit, len(got)-1)
}

// Without root, the beacon and `beacons.list available=True` both say
// what is missing.
func TestTheFanotifyBeaconSaysItNeedsCapSysAdmin(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("run as a user without CAP_SYS_ADMIN to see the refusal")
	}
	err := fanotifyUsable()
	if err == nil || !strings.Contains(err.Error(), "CAP_SYS_ADMIN") {
		t.Fatalf("fanotifyUsable() = %v, want a refusal naming CAP_SYS_ADMIN", err)
	}
	in := fanotifyInstance(value.MapOf(t.TempDir(), nil))
	if _, err := fanotifyBeacon(nil, in); err == nil || !strings.Contains(err.Error(), "CAP_SYS_ADMIN") {
		t.Fatalf("the beacon said %v, want a refusal naming CAP_SYS_ADMIN", err)
	}
}

func TestTheFanotifyBeaconRefusesABadConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name string
		args *value.Map
		want string
	}{
		{"no mounts", value.NewMap(0), "needs `mounts`"},
		{"relative", value.MapOf("mounts", value.MapOf("srv", nil)), "absolute paths"},
		{"unknown mask", value.MapOf("mounts", value.MapOf("/srv", value.MapOf("mask", []any{"open_perm"}))), "not a fanotify mask"},
		{"unknown setting", value.MapOf("mounts", value.MapOf("/srv", value.MapOf("recurse", true))), "not a fanotify setting"},
	} {
		_, err := fanotifyConfig(&Instance{Name: "fanotify", Args: tc.args})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error saying %q", tc.name, err, tc.want)
		}
	}
}
