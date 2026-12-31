package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/fileserver"
)

// A run against a real hub fetches the tree, checks every body, and
// counts the same bytes the hub says it served: the agreement is what
// shows that the harness counts payload and that the hub's series it
// reads is the one the file route writes.
func TestFilesFetchesTheTreeAndTheHubAgrees(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a hub and the harness")
	}
	sf, root, addr := startHub(t, 4, func(sf, root string) {
		if out, err := exec.Command(sf, "setup-files", "-root", root, "-profile", "tree").CombinedOutput(); err != nil {
			t.Fatalf("setup-files: %v\n%s", err, out)
		}
	})
	dir := t.TempDir()
	out := filepath.Join(dir, "files.jsonl")
	timeline, traced := filepath.Join(dir, "timeline.txt"), filepath.Join(dir, "driver.trace")
	began := time.Now()
	text, err := exec.Command(sf, "files", "-root", root, "-hub", addr,
		"-n", "4", "-duration", "2s", "-link-gbps", "1000", "-json", out,
		"-timeline", timeline, "-trace", traced).CombinedOutput()
	ended := time.Now()
	if err != nil {
		t.Fatalf("files: %v\n%s", err, text)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var r filesResult
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	if r.Files != 400 || r.Fetches == 0 || r.Failed != 0 {
		t.Fatalf("%d files, %d fetches, %d failed; want the tree's 400, some fetches and no failure\n%s", r.Files, r.Fetches, r.Failed, text)
	}
	// The hub also counts what it wrote of a fetch cut off at the end, so
	// it may be ahead by up to one body a cut fetch; never behind.
	if r.HubBytes < float64(r.Bytes) || r.HubBytes > float64(r.Bytes+r.Cut*(512<<10)) {
		t.Fatalf("the hub counted %.0f bytes served and the harness %d with %d cut; they count the same payload\n%s",
			r.HubBytes, r.Bytes, r.Cut, text)
	}
	if r.Seconds != 2 {
		t.Fatalf("the run lasted %.3f s; a run is exactly its -duration\n%s", r.Seconds, text)
	}
	// 1,000 Gbit/s is beyond anything a test machine's loopback does, so
	// the verdict must say the row was not met, and say it as a share.
	if r.LinkGbps != 1000 || r.OfLink <= 0 || r.OfLink >= fileRowShare ||
		!strings.Contains(string(text), "SPEC 30 file server throughput: NOT MET") {
		t.Fatalf("link %.0f, share %.4f; want the verdict NOT MET as a share of 1000\n%s", r.LinkGbps, r.OfLink, text)
	}
	checkTimeline(t, timeline, r, began, ended)
	// A Go execution trace begins "go 1.N trace"; that it parses is go
	// tool trace's business, and that it is there and is one is this one's.
	if head, err := os.ReadFile(traced); err != nil || !strings.HasPrefix(string(head), "go 1.") ||
		!strings.Contains(string(head[:min(len(head), 16)]), " trace") {
		t.Fatalf("-trace wrote %q (%v); want a Go execution trace", head[:min(len(head), 16)], err)
	}
	// Where ownCPU can read the process's CPU (Unix) the result must carry
	// it; where it cannot (Windows) the figure must be left out, not
	// reported as a zero nobody measured.
	if _, measurable := ownCPU(); measurable && (r.DriverCPU == nil || *r.DriverCPU <= 0) {
		t.Fatalf("the driver's CPU was %v; want a reading on this platform\n%s", r.DriverCPU, text)
	} else if !measurable && r.DriverCPU != nil {
		t.Fatalf("the driver's CPU was %v where ownCPU has no reading; want it left out\n%s", *r.DriverCPU, text)
	}
}

// A body that is not the file asked for is a failed fetch, whatever the
// hub said: the wrong length, the wrong digest, no digest, or a 304 to a
// fetch that named none. Each would otherwise be counted as payload.
func TestCheckFetchRefusesAWrongBody(t *testing.T) {
	e := fileserver.Entry{Path: "d000/f00000.bin", Hash: "abc123", Size: 4}
	if err := checkFetch(e, []byte("four"), "sha256:abc123", false); err != nil {
		t.Fatalf("the right body was refused: %v", err)
	}
	for name, c := range map[string]struct {
		body        string
		digest      string
		notModified bool
	}{
		"short":         {"fou", "sha256:abc123", false},
		"long":          {"fourr", "sha256:abc123", false},
		"wrong digest":  {"four", "sha256:abc124", false},
		"no algorithm":  {"four", "abc123", false},
		"no digest":     {"four", "", false},
		"not modified":  {"", "sha256:abc123", true},
		"another entry": {"four", "sha256:", false},
	} {
		if err := checkFetch(e, []byte(c.body), c.digest, c.notModified); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The profiles are what they say, and the same seed gives the same tree,
// so that two runs compare like with like.
func TestFileSizesAreBoundedAndRepeatable(t *testing.T) {
	for name, p := range fileProfiles {
		a, err := fileSizes(name, 7)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := fileSizes(name, 7)
		if len(a) != p.count {
			t.Fatalf("%s: %d sizes, want %d", name, len(a), p.count)
		}
		var spread bool
		for i := range a {
			if a[i] != b[i] {
				t.Fatalf("%s: size %d differs between two calls with one seed", name, i)
			}
			if a[i] < p.min || a[i] > p.max {
				t.Fatalf("%s: size %d is %d, outside %d to %d", name, i, a[i], p.min, p.max)
			}
			spread = spread || a[i] != a[0]
		}
		if p.min != p.max && !spread {
			t.Fatalf("%s: every size is %d; want them spread from %d to %d", name, a[0], p.min, p.max)
		}
	}
	if _, err := fileSizes("huge", 1); err == nil {
		t.Fatal("an unknown profile was accepted")
	}
}

// setup-files writes the tree it reports and adds file_roots once; a
// second call is refused rather than adding a second file_roots key,
// which would leave the hub to pick one.
func TestSetupFilesWritesTheTreeOnce(t *testing.T) {
	root := t.TempDir()
	hubYAML := filepath.Join(root, "hub.yaml")
	if err := os.WriteFile(hubYAML, []byte("log_level: warn"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := setupFilesCmd([]string{"-root", root, "-profile", "large", "-env", "prod"}); err != nil {
		t.Fatal(err)
	}
	cfg, _ := os.ReadFile(hubYAML)
	dir := filepath.Join(root, "files", "prod")
	if want := "log_level: warn\nfile_roots:\n  prod:\n    - " + dir + "\n"; string(cfg) != want {
		t.Fatalf("hub.yaml is\n%s\nwant\n%s", cfg, want)
	}
	sizes, err := sizesFrom(dir)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := fileSizes("large", 1)
	if len(sizes) != len(want) {
		t.Fatalf("%d files written, want %d", len(sizes), len(want))
	}
	for _, s := range sizes {
		if s != want[0] {
			t.Fatalf("a file of %d bytes; want each of %d", s, want[0])
		}
	}
	if err := setupFilesCmd([]string{"-root", root, "-profile", "tree"}); err == nil {
		t.Fatal("a second tree was accepted")
	}
	if again, _ := os.ReadFile(hubYAML); string(again) != string(cfg) {
		t.Fatalf("the refused call changed hub.yaml to\n%s", again)
	}
}

// The first and last seconds of a run hold fetches that began or ended
// outside them, so they are left out of the slowest and the median.
func TestSecondRatesLeaveOutTheEdges(t *testing.T) {
	r := &fetching{}
	r.perSecond = make([]atomic.Int64, 5)
	for i, b := range []int64{1, 1_000_000_000, 1_250_000_000, 1_125_000_000, 1} {
		r.perSecond[i].Store(b)
	}
	slowest, median := r.secondRates()
	if slowest != 8 || median != 9 {
		t.Fatalf("slowest %.2f, median %.2f Gbit/s; want 8 and 9, from the three middle seconds", slowest, median)
	}
}

// The verdict is a share of the measured link, and a failed fetch is a
// miss whatever the rate.
func TestFilesVerdict(t *testing.T) {
	for _, c := range []struct {
		r    filesResult
		want string
	}{
		{filesResult{Gbps: 9.0, LinkGbps: 9.8, OfLink: 9.0 / 9.8}, "MET ("},
		{filesResult{Gbps: 8.5, LinkGbps: 9.8, OfLink: 8.5 / 9.8}, "NOT MET"},
		{filesResult{Gbps: 9.5, LinkGbps: 9.8, OfLink: 9.5 / 9.8, Failed: 1}, "NOT MET"},
		{filesResult{Gbps: 9.5}, "no verdict"},
	} {
		if got := c.r.verdict(); !strings.HasPrefix(got, c.want) {
			t.Errorf("%+v: %q, want it to begin %q", c.r, got, c.want)
		}
	}
}

// tickRate is what a timeline line must say for b bytes in a tick: the
// rate written to the three places writeTimeline writes it to. The check
// compared the parsed figure with the exact rate within 0.0005, which is
// the rounding itself, so a tick whose rate fell exactly half-way failed:
// 25,581,250 bytes is 2.0465 Gbit/s, written 2.046, and the difference in
// floating point is a hair over 0.0005. It did, in CI.
func tickRate(b int64) string { return fmt.Sprintf("%.3f", gbps(b, tick)) }

func TestATimelineRateThatFallsHalfWayStillAgreesWithItsBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "timeline")
	start := time.UnixMilli(1_000_000)
	r := &fetching{start: start}
	r.tickBytes = make([]atomic.Int64, 1)
	r.tickFetches = make([]atomic.Int64, 1)
	r.tickBytes[0].Store(25_581_250)
	r.tickFetches[0].Store(1)

	if err := r.writeTimeline(path); err != nil {
		t.Fatal(err)
	}

	checkTimeline(t, path, filesResult{Seconds: tick.Seconds(), Fetches: 1, Bytes: 25_581_250}, start, start.Add(tick))
}

// checkTimeline holds -timeline to the run it was written for: one line a
// tick of the run and none past it, stamped with the wall-clock times the
// run had, and adding up to exactly the fetches and payload the result
// counted. A timeline that did not add up could not be trusted to say
// which tick was slow.
func checkTimeline(t *testing.T, path string, r filesResult, began, ended time.Time) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if want := int(r.Seconds * float64(time.Second/tick)); len(lines) != want {
		t.Fatalf("-timeline has %d lines; a %.0f s run has %d ticks\n%s", len(lines), r.Seconds, want, raw)
	}
	var fetches, bytes, prev int64
	for i, l := range lines {
		var ms, n, b int64
		var rate string
		if _, err := fmt.Sscanf(l, "%d %s %d %d", &ms, &rate, &n, &b); err != nil {
			t.Fatalf("line %d %q: %v", i+1, l, err)
		}
		at := time.UnixMilli(ms)
		if at.Before(began) || at.After(ended) {
			t.Fatalf("line %d is stamped %s, outside the run (%s to %s)", i+1, at, began, ended)
		}
		if i > 0 && ms-prev != tick.Milliseconds() {
			t.Fatalf("line %d is %d ms after the one before; want %d", i+1, ms-prev, tick.Milliseconds())
		}
		if want := tickRate(b); rate != want {
			t.Fatalf("line %d says %s Gbit/s for %d bytes in a tick; want %s", i+1, rate, b, want)
		}
		prev = ms
		fetches += n
		bytes += b
	}
	if fetches != r.Fetches || bytes != r.Bytes {
		t.Fatalf("-timeline adds up to %d fetches and %d bytes; the result counted %d and %d", fetches, bytes, r.Fetches, r.Bytes)
	}
}

// A fetch that finishes after the deadline, before its context is
// cancelled, is payload in the result, so it is in the timeline too: in
// the last tick, not dropped. CI's slower machines finish one or two that
// way in most runs.
func TestTimelineCountsAFetchThatFinishedAtTheDeadline(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	r := &fetching{start: start, tickBytes: make([]atomic.Int64, 10), tickFetches: make([]atomic.Int64, 10)}
	r.addTick(start.Add(50*time.Millisecond), 100)
	r.addTick(start.Add(time.Second), 200)                     // exactly at a 1 s deadline
	r.addTick(start.Add(time.Second+30*time.Millisecond), 300) // just past it
	if got := r.tickBytes[0].Load(); got != 100 {
		t.Fatalf("the first tick holds %d bytes, want 100", got)
	}
	if b, n := r.tickBytes[9].Load(), r.tickFetches[9].Load(); b != 500 || n != 2 {
		t.Fatalf("the last tick holds %d bytes in %d fetches; want both late fetches, 500 in 2", b, n)
	}
}
