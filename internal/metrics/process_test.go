package metrics

import (
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// scrape writes a registry and returns each series line's value by its
// name and labels, as written.
func scrape(t *testing.T, r *Registry) map[string]float64 {
	t.Helper()
	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, line := range strings.Split(b.String(), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.LastIndexByte(line, ' ')
		v, err := strconv.ParseFloat(line[i+1:], 64)
		if err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		out[line[:i]] = v
	}
	return out
}

// residentOnThisPlatform and fdsOnThisPlatform are the table in
// Process's comment. A platform that gains a reader has to change both.
func residentOnThisPlatform() bool {
	return runtime.GOOS == "linux" ||
		(runtime.GOOS == "freebsd" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"))
}

func fdsOnThisPlatform() bool { return residentOnThisPlatform() || runtime.GOOS == "darwin" }

// **The resident set is the one `ps` prints** (DIVERGENCE 5.675). The
// scale runs read the hub's memory with `ps -o rss=`, and SPEC 30's row
// is that figure, so the metric that replaces the sampler is held to it.
// 64 MiB is touched first so that the figure is mostly something this
// test put there, and the two reads, a few milliseconds apart, can be
// compared within 10%. On FreeBSD this is also what checks the
// kinfo_proc offsets: a wrong one either fails the layout checks, and
// the family is missing, or reads another field, and disagrees with ps.
func TestResidentMemoryIsWhatPSReports(t *testing.T) {
	r := NewRegistry()
	r.Process("t")
	got, present := scrape(t, r)[`process_resident_memory_bytes{component="t"}`]
	if !residentOnThisPlatform() {
		if present {
			t.Fatalf("process_resident_memory_bytes is exported on %s/%s, which has no reader", runtime.GOOS, runtime.GOARCH)
		}
		t.Skipf("no resident-set reader on %s/%s, and the family is correctly absent", runtime.GOOS, runtime.GOARCH)
	}
	if !present {
		t.Fatalf("process_resident_memory_bytes is missing on %s/%s", runtime.GOOS, runtime.GOARCH)
	}

	ballast := make([]byte, 64<<20)
	for i := range ballast {
		ballast[i] = byte(i)
	}
	ours := scrape(t, r)[`process_resident_memory_bytes{component="t"}`]
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(os.Getpid())).Output()
	runtime.KeepAlive(ballast)
	if err != nil {
		t.Skipf("ps -o rss= is not available here to compare with: %v", err)
	}
	kib, err := strconv.ParseFloat(strings.TrimSpace(string(out)), 64)
	if err != nil {
		t.Fatalf("ps -o rss= printed %q", out)
	}
	theirs := kib * 1024
	if ours < 64<<20 || math.Abs(ours-theirs) > 0.1*theirs {
		t.Fatalf("process_resident_memory_bytes = %.0f, ps -o rss= says %.0f (before the ballast: %.0f)", ours, theirs, got)
	}
}

// **process_open_fds moves by exactly what this process opens.** The
// count is read, sixteen files are opened, and it is read again; the
// difference must be sixteen. Then the files are closed and it must
// come back. Unlike a comparison with lsof or procstat, this does not
// depend on what those tools count (the cwd, the executable) or on the
// pipes exec.Command opens to run them.
func TestOpenDescriptorsCountWhatIsOpened(t *testing.T) {
	r := NewRegistry()
	r.Process("t")
	key := `process_open_fds{component="t"}`
	before, present := scrape(t, r)[key]
	if !fdsOnThisPlatform() {
		if present {
			t.Fatalf("process_open_fds is exported on %s/%s, which has no reader", runtime.GOOS, runtime.GOARCH)
		}
		t.Skipf("no descriptor reader on %s/%s, and the family is correctly absent", runtime.GOOS, runtime.GOARCH)
	}
	if !present {
		t.Fatalf("process_open_fds is missing on %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	var files []*os.File
	for i := 0; i < 16; i++ {
		f, err := os.Create(filepath.Join(t.TempDir(), "f"+strconv.Itoa(i)))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	during := scrape(t, r)[key]
	for _, f := range files {
		f.Close()
	}
	after := scrape(t, r)[key]
	if during-before != 16 || after != before {
		t.Fatalf("process_open_fds went %.0f, then %.0f with 16 more open, then %.0f with them closed", before, during, after)
	}
}

// **process_max_fds is this process's own soft limit**, read by
// something outside the reader: /proc/self/limits on Linux, procstat -l
// on FreeBSD.
//
// Not `ulimit -n` in a child, which is what this test first did and
// which is wrong: the Go runtime changes its own soft limit at start
// and gives a child the original back. On this project's Mac (macOS 26,
// arm64) the shell's limit was 1048576, the runtime clamped its own to
// kern.maxfilesperproc, 184320, and a child printed 1048576 -- a
// different number from the right one. macOS has no tool that reads
// another process's limit, so there the test checks only that the
// family is present.
func TestMaxDescriptorsIsTheSoftLimit(t *testing.T) {
	r := NewRegistry()
	r.Process("t")
	got, present := scrape(t, r)[`process_max_fds{component="t"}`]
	if !fdsOnThisPlatform() {
		if present {
			t.Fatalf("process_max_fds is exported on %s/%s, which has no reader", runtime.GOOS, runtime.GOARCH)
		}
		t.Skipf("no limit reader on %s/%s, and the family is correctly absent", runtime.GOOS, runtime.GOARCH)
	}
	if !present || !(got > 0) {
		t.Fatalf("process_max_fds = %v, present %v", got, present)
	}
	var want string
	switch runtime.GOOS {
	case "linux":
		raw, err := os.ReadFile("/proc/self/limits")
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "Max open files") {
				want = strings.Fields(strings.TrimPrefix(line, "Max open files"))[0]
			}
		}
	case "freebsd":
		out, err := exec.Command("procstat", "-l", strconv.Itoa(os.Getpid())).Output()
		if err != nil {
			t.Fatalf("procstat -l: %v", err)
		}
		// `PID COMM RLIMIT SOFT HARD`; the soft limit follows the
		// resource's name, wherever the command name puts it.
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.Fields(line)
			for i := 0; i+1 < len(f); i++ {
				if f[i] == "openfiles" {
					want = f[i+1]
				}
			}
		}
	default:
		t.Skipf("nothing on %s reads another process's descriptor limit to compare %.0f with", runtime.GOOS, got)
	}
	if want == "" {
		t.Fatalf("found no open-files limit to compare process_max_fds = %.0f with", got)
	}
	if strconv.FormatFloat(got, 'f', -1, 64) != want {
		t.Fatalf("process_max_fds = %.0f, but this process's limit is %s", got, want)
	}
}

// cpuOnThisPlatform and startOnThisPlatform are the last two rows of the
// table in Process's comment.
func cpuOnThisPlatform() bool {
	switch runtime.GOOS {
	case "plan9", "js", "wasip1":
		return false
	}
	return true
}

func startOnThisPlatform() bool {
	return runtime.GOOS == "windows" || runtime.GOOS == "darwin" || residentOnThisPlatform()
}

// **process_cpu_seconds_total is a counter that follows the CPU this
// process burns.** It is read, 200 ms of CPU is spent, and it is read
// again: it must not go down, and it must rise by most of what was spent.
// The spend is a loop of system calls (getppid), so it is mostly system
// time: a reader that returned only the user half would see it barely
// move, which is the defect this is here to catch.
//
// 200 ms of CPU, not of wall clock. The spin used to stop at 200 ms of
// wall time and expect 150 ms of CPU, which is three quarters of a core:
// a shared macOS runner under -race gave the process 69 ms of it (PR
// 1327's race leg, 2027-01-02). The test's own getrusage or
// GetProcessTimes decides when enough is spent, adding the two halves
// itself, so a reader that drops one still falls short.
func TestCPUSecondsFollowTheCPUBurned(t *testing.T) {
	r := NewRegistry()
	r.Process("t")
	key := `process_cpu_seconds_total{component="t"}`
	before, present := scrape(t, r)[key]
	if !cpuOnThisPlatform() {
		if present {
			t.Fatalf("process_cpu_seconds_total is exported on %s/%s, which has no reader", runtime.GOOS, runtime.GOARCH)
		}
		t.Skipf("no CPU reader on %s/%s, and the family is correctly absent", runtime.GOOS, runtime.GOARCH)
	}
	if !present {
		t.Fatalf("process_cpu_seconds_total is missing on %s/%s", runtime.GOOS, runtime.GOARCH)
	}

	var text strings.Builder
	if err := r.Write(&text); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "# TYPE process_cpu_seconds_total counter\n") {
		t.Errorf("process_cpu_seconds_total is not exposed as a counter:\n%s", text.String())
	}

	start, began := spentCPU(t), time.Now()
	for spentCPU(t)-start < 0.2 {
		if time.Since(began) > 30*time.Second {
			t.Fatalf("200 ms of CPU could not be spent in 30 s of spinning")
		}
		for i := 0; i < 1000; i++ {
			os.Getppid()
		}
	}
	t.Logf("200 ms of CPU took %s of wall time", time.Since(began).Round(time.Millisecond))

	after := scrape(t, r)[key]
	if after < before {
		t.Fatalf("process_cpu_seconds_total went down, from %v to %v", before, after)
	}
	if after-before < 0.15 {
		t.Fatalf("process_cpu_seconds_total rose by %v after 200 ms of CPU was spent", after-before)
	}
}

// elapsedByPS is how long ps says this process has been running, from
// `ps -o etime=`, whose [[dd-]hh:]mm:ss form every ps this project runs
// on prints (etimes, in seconds, is missing from macOS).
func elapsedByPS(t *testing.T) time.Duration {
	t.Helper()
	out, err := exec.Command("ps", "-o", "etime=", "-p", strconv.Itoa(os.Getpid())).Output()
	if err != nil {
		t.Skipf("ps -o etime= is not available here to compare with: %v", err)
	}
	text := strings.TrimSpace(string(out))
	var days int
	if d, rest, ok := strings.Cut(text, "-"); ok {
		days, _ = strconv.Atoi(d)
		text = rest
	}
	seconds := 0
	for _, part := range strings.Split(text, ":") {
		n, err := strconv.Atoi(part)
		if err != nil {
			t.Fatalf("ps -o etime= printed %q", out)
		}
		seconds = seconds*60 + n
	}
	return time.Duration(days)*24*time.Hour + time.Duration(seconds)*time.Second
}

// **process_start_time_seconds is when the kernel says this process
// began.** The test binary was started moments ago, so the value must be
// in the past and within a minute of now, which a zero, a boot time, or a
// field read from the wrong offset is not. Then it is held to ps, which
// asks the kernel the same question by another route: the start time and
// the elapsed time ps prints must agree within two seconds (ps rounds
// down to whole seconds, and the two reads are not simultaneous).
func TestStartTimeIsWhenTheKernelStartedThisProcess(t *testing.T) {
	r := NewRegistry()
	r.Process("t")
	key := `process_start_time_seconds{component="t"}`
	start, present := scrape(t, r)[key]
	if !startOnThisPlatform() {
		if present {
			t.Fatalf("process_start_time_seconds is exported on %s/%s, which has no reader", runtime.GOOS, runtime.GOARCH)
		}
		t.Skipf("no start-time reader on %s/%s, and the family is correctly absent", runtime.GOOS, runtime.GOARCH)
	}
	if !present {
		t.Fatalf("process_start_time_seconds is missing on %s/%s", runtime.GOOS, runtime.GOARCH)
	}

	age := time.Since(time.Unix(0, int64(start*1e9)))
	if age < 0 || age > time.Minute {
		t.Fatalf("process_start_time_seconds = %v is %v ago; this process started moments ago", start, age)
	}
	if runtime.GOOS == "windows" {
		return
	}
	elapsed := elapsedByPS(t)
	if diff := age - elapsed; diff < -2*time.Second || diff > 2*time.Second {
		t.Fatalf("process_start_time_seconds says this process is %v old, ps -o etime= says %v", age, elapsed)
	}
}

// **The Go families are present everywhere and say something.** A
// goroutine count below the one this test is running on, or a heap with
// nothing in it, would be a reader that returns zero.
func TestTheGoFamiliesAreReadEverywhere(t *testing.T) {
	r := NewRegistry()
	r.Process("t")
	got := scrape(t, r)
	for _, name := range []string{"go_goroutines", "go_threads", "go_memstats_sys_bytes", "go_memstats_heap_inuse_bytes"} {
		if v := got[name+`{component="t"}`]; !(v >= 1) {
			t.Errorf("%s = %v", name, v)
		}
	}
	if v, ok := got[`go_memstats_heap_released_bytes{component="t"}`]; !ok || v < 0 {
		t.Errorf("go_memstats_heap_released_bytes = %v, %v", v, ok)
	}
	if got[`go_memstats_heap_inuse_bytes{component="t"}`] > got[`go_memstats_sys_bytes{component="t"}`] {
		t.Errorf("the heap in use is more than everything the runtime has obtained: %v", got)
	}
}

// **The API's merged exposition stays valid.** halostat-api merges the
// hub's metrics into its own, and both register these families. Without
// the component label that would be the same unlabelled series twice,
// which a scraper rejects as a whole body.
func TestProcessFamiliesMergeWithoutDuplicateSeries(t *testing.T) {
	var hub, api strings.Builder
	for c, b := range map[string]*strings.Builder{"hub": &hub, "api": &api} {
		r := NewRegistry()
		r.Process(c)
		if err := r.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(Merge(api.String(), hub.String()), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		series := line[:strings.LastIndexByte(line, ' ')]
		if seen[series] {
			t.Fatalf("the merged exposition has %s twice", series)
		}
		seen[series] = true
	}
	if !seen[`go_goroutines{component="hub"}`] || !seen[`go_goroutines{component="api"}`] {
		t.Fatalf("a component's series is missing from the merge: %v", seen)
	}
}

// **Every process family is documented, in docs/metrics.md and in SPEC
// 26.2.** TestEveryRegisteredMetricIsDocumented and specaudit's 26.2
// check read `halostat_` names out of the source, and these keep the
// names the Prometheus client libraries use, so neither would notice
// one of them arriving undocumented. This reads the families out of
// what Process actually exposes on this platform.
func TestProcessFamiliesAreDocumented(t *testing.T) {
	r := NewRegistry()
	r.Process("t")
	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	read := func(path ...string) string {
		raw, err := os.ReadFile(filepath.Join(append([]string{"..", ".."}, path...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	docs := read("docs", "metrics.md")
	spec := read("SPEC.md")
	spec = spec[strings.Index(spec, "### 26.2 Metrics"):]
	spec = spec[:strings.Index(spec, "### 26.3")]
	n := 0
	for _, line := range strings.Split(b.String(), "\n") {
		name, ok := strings.CutPrefix(line, "# TYPE ")
		if !ok {
			continue
		}
		name = strings.Fields(name)[0]
		n++
		if !strings.Contains(docs, "`"+name+"`") {
			t.Errorf("docs/metrics.md never names %s", name)
		}
		if !strings.Contains(spec, "`"+name+"{component}`") {
			t.Errorf("SPEC 26.2 does not list %s{component}", name)
		}
	}
	if n < 5 {
		t.Fatalf("Process exposed %d families; this check has stopped checking", n)
	}
}

// **Every process family has a panel, the hub's and API's under their
// scrape job and the node's under the nodes' own.**
// TestEveryRegisteredFamilyIsOnTheDashboard reads `halostat_` names out of
// the source and cannot see these, so 5.675 shipped them with no panel
// at all. This reads the families out of what Process exposes and
// requires each to be queried once under `job="$job"` and once under
// `job="$node_job"`, because a node with metrics_listen exports them
// too, on its own scrape.
func TestProcessFamiliesAreOnTheDashboard(t *testing.T) {
	r := NewRegistry()
	r.Process("t")
	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	var queries []string
	for _, p := range allPanels(readDashboard(t).Panels) {
		for _, target := range p.Targets {
			queries = append(queries, target.Expr)
		}
	}
	queried := func(name, job string) bool {
		for _, q := range queries {
			if strings.Contains(q, name+"{") && strings.Contains(q, `job="`+job+`"`) {
				return true
			}
		}
		return false
	}
	// The process_ families are named as well as read from the
	// exposition: a platform without a reader for one (macOS has no
	// resident set) does not register it, and the dashboard still has
	// to show it for the hosts that do.
	names := map[string]bool{
		"process_resident_memory_bytes": true, "process_open_fds": true, "process_max_fds": true,
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if name, ok := strings.CutPrefix(line, "# TYPE "); ok {
			names[strings.Fields(name)[0]] = true
		}
	}
	n := 0
	for name := range names {
		n++
		for _, job := range []string{"$job", "$node_job"} {
			if !queried(name, job) {
				t.Errorf("no panel on the example dashboard queries %s under job=%q", name, job)
			}
		}
	}
	if n < 5 {
		t.Fatalf("Process exposed %d families; this check has stopped checking", n)
	}
}
