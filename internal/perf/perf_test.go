// Package perf is SPEC section 30: the performance targets, what measures
// each one, and the two that can be measured with a benchmark alone.
//
// SPEC 30 opens by saying the targets are given "with the measurement
// method, so they can be tested rather than asserted". Until this package
// existed, `grep "func Benchmark"` over the tree returned nothing, so all
// thirteen rows were asserted and none was tested.
//
// Two of the thirteen name a benchmark as their own method: the highstate
// compile and the pillar compile. Those two need no simulated fleet, no
// second machine and no clock discipline beyond `go test -bench`, so they
// are built here. The other eleven need the scale harness, a soak, or an
// integration matrix, and the table below carries each one with what it
// waits on, held to SPEC's own table by a guard so that a row cannot be
// forgotten or quietly reworded.
//
// # What a number from here means
//
// It means one machine compiled one generated tree. It is not a claim
// about a fleet, and the compile is not the whole of `state.apply` -- it
// is the parse, the render, the requisite resolution and the ordering,
// which is what SPEC's row names and what a node does before it touches
// anything.
//
//	make perf
//
// runs the benchmarks and checks the two measured rows against their
// targets. It is deliberately not part of `make check`: a wall clock on a
// shared CI runner measures the runner, and a gate that fails for that
// reason gets ignored, which is worse than not having it.
package perf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/builtin"
	"github.com/halostat/halostat/internal/pillar"
	"github.com/halostat/halostat/internal/state"
	"github.com/halostat/halostat/internal/value"
)

// method is how a target is measured, in SPEC 30's own words.
type method string

const (
	// byBenchmark is the method this package implements.
	byBenchmark method = "benchmark"
	// byHarness needs the simulated node harness of SPEC 30,
	// tools/simfleet, which runs on hosts raised for it (contrib/tofu/
	// aws-simfleet), not under `make perf`. What it has measured is in
	// DIVERGENCE 5.279, and each row below says where it stands.
	byHarness method = "harness"
	// bySoak needs a node left running and watched.
	bySoak method = "soak"
	// byIntegration needs a hub and a node on real machines.
	byIntegration method = "integration test"
)

// target is one row of SPEC section 30.
type target struct {
	// Metric is the row's first column, verbatim, which is what the
	// guard matches on.
	Metric string
	Method method
	// Measured names the benchmark that measures it, or is empty.
	Measured string
	// Limit is the number SPEC states, for the rows a benchmark
	// measures. `make perf` fails when a measurement is over it.
	Limit time.Duration
	// Waiting says what the row needs before it can be measured. Every
	// row without a benchmark has one, and a row with both is a mistake
	// the guard catches.
	Waiting string
}

// targets is SPEC section 30's table, with what measures each row.
//
// The Metric strings are copied from SPEC.md and `TestTheTableIsSpecsOwn`
// holds them to it in both directions, so a row renamed there fails here
// rather than silently ceasing to be tracked.
var targets = []target{
	{Metric: "Highstate compile, 500 states, 50 SLS files, heavy Jinja",
		Method: byBenchmark, Measured: "BenchmarkHighstateCompile", Limit: 2 * time.Second},
	{Metric: "Pillar compile, 200 pillar SLS",
		Method: byBenchmark, Measured: "BenchmarkPillarCompile", Limit: 500 * time.Millisecond,
		// The row names two numbers and only one of them has something
		// behind it. There is no compiled-pillar cache on the hub -- the
		// node's `pillar_cache_disk` is an outage copy and speeds nothing
		// up, and `halostat_pillar_cache_hits_total` is one of the two metric
		// families of SPEC 26.2 that nothing registers -- so the cold
		// number is measured and the cached one has nothing to measure.
		// Benchmarking a second compile and calling it "cached" would
		// report the cold number twice under two names.
		Waiting: "the cached half: no pillar cache exists, so only the cold number is measured"},

	{Metric: "Nodes per hub", Method: byHarness,
		Waiting: "a benchmark `make perf` can repeat: met on AWS, where 20,000 connected to a Linux hub and to a FreeBSD hub on UFS and on ZFS, answered every job sent to all of them, and came back after a clean restart, in 3 to 27 s on Linux and within 46 s on FreeBSD with ZFS; at the 25,000 cap on a Linux hub with 5.766 to 5.768, the first job to all 25,000 took p95 2.71 to 2.81 s and a warm one 2.11 to 2.23 s, connection 25,001 was refused while the 25,000 stayed, and a clean restart had all 25,000 back in 2.7 s; at the cap on a FreeBSD hub with ZFS, with 5.766 to 5.770, every job to all 25,000 returned at p95 0.44 to 3.95 s, connection 25,001 was refused, and a clean restart had all 25,000 back in 3 to 5 s; on a FreeBSD development host before those changes the first job at the cap took p95 11.3 s (ledger 5.279)"},
	{Metric: "Nodes per estate with relays", Method: byHarness,
		Waiting: "a run at scale: the harness lays out an upstream and two relays (`simfleet setup-relays`, ledger 5.773), and 200 nodes through two relays on one machine received and returned every ping after 5.771 and 5.772 fixed what the first run through a relay found; on AWS two relays of 25,000 each held every node, and a ping to them matched none because neither could tell the upstream about its nodes (5.777); with that fixed, all 50,000 received and returned every ping at p95 10.5 to 11.7 s, because each relay read the job's record for every return (5.777.1); with 5.778, all 50,000 returned every ping at p95 1.0 to 2.1 s (5.778.1); that is one relay tier; the harness lays out two (`setup-relays -tiers 2`, ledger 5.779), and 400 nodes behind four leaf relays behind two middle relays on one machine received and returned every ping; met on AWS through two tiers, where 100,000 behind four leaf relays behind two middle relays received and returned each of three pings at p95 0.74 to 2.56 s once the upstream knew every node, 6 min 29 s after first contact (5.779.1); one run of `test.ping`, not a benchmark, so `make perf` cannot repeat it"},
	{Metric: "`test.ping` to 10,000 nodes", Method: byHarness,
		Waiting: "a FreeBSD hub on UFS on a first connection: met on AWS at 20,000 on Linux (with the return log of 5.769, p95 0.29 to 0.89 s on a default 3,000-IOPS gp3 volume, where it was 6.4 to 6.8 s; 1.75 s warm on a 16,000-IOPS volume before it, 2.11 to 2.81 s at 25,000; 3.86 s at 10,000 before 5.766) and on FreeBSD with ZFS (0.46 to 1.18 s with 5.769 and 5.770; 0.44 to 3.95 s at 25,000); on UFS a warm job is met with 5.769, at 0.29 to 0.78 s against 33.5 to 40.3 s, and the first job after a restart with 5.770, at 0.55 to 0.57 s against 1 m 23 s, but the first job after every node's first connection still took 71 s, because each connect must write its node's data (ledger 5.279, 5.660, 5.660.1, 5.766, 5.767, 5.768, 5.769, 5.770); not a benchmark, so `make perf` cannot repeat it"},
	{Metric: "`state.apply` dispatch to 10,000 nodes", Method: byHarness,
		Waiting: "a benchmark `make perf` can repeat: met on AWS at 20,000, every node had it in 783 ms on Linux (183 ms on 2026-11-30), 685 ms on FreeBSD with UFS and 882 ms with ZFS, and in 769 ms at 10,000 on Linux (ledger 5.279)"},
	{Metric: "Hub memory at 20,000 nodes", Method: byHarness,
		Waiting: "a benchmark `make perf` can repeat: met on AWS once each node's queue held pointers, at peak over five or six jobs to all 20,000 3.71 GiB on Linux, 3.72 GiB on FreeBSD with ZFS and 3.80 GiB with UFS (ledger 5.661); since 5.768, with one connection per node instead of two, 2,084 to 2,442 MiB resident on Linux after jobs to all 20,000, and 2,872 to 3,102 MiB at the 25,000 cap, and 3,173 to 3,386 MiB at peak there on FreeBSD with ZFS; before 5.661, 4.26 to 4.51 GiB at peak on Linux and 4.74 to 4.89 GiB on FreeBSD (ledger 5.279)"},
	{Metric: "Reactor throughput", Method: byHarness,
		Waiting: "a FreeBSD hub, and a benchmark `make perf` can repeat: met on a 16-core Linux hub on AWS with a reaction that dispatches nothing, 300,000 of 300,000 events at 5,000 a second with at most 4 queued; a reaction that dispatches a job for each event reached about 280 a second, bounded by each job record's durable write (ledger 5.668.1, 5.670)"},
	{Metric: "File server throughput", Method: byHarness,
		Waiting: "a benchmark `make perf` can repeat: the harness has a file client (`simfleet setup-files` and `files`, ledger 5.784), and across a 10 Gb link a FreeBSD hub on a 20-thread Ivy Bridge Xeon met the row with 16 MiB files, 9.75 Gbit/s of payload against the link's measured 9.86, with about 14 threads busy, and did not with a state tree of small files, 6.7 to 7.3 Gbit/s, because it hashed every file on every request (5.784); keeping each file's digest while it is unchanged, the large files moved 9.64 to 9.76 Gbit/s with under 6 threads busy, and the tree at 256 nodes 9.52 and 8.83 Gbit/s, the second held under the row's 90% by one slow second (5.785); those seconds were the hub host's ZFS flushes, and with that host retuned the tree at 256 nodes met the row in twelve runs of twelve, 9.25 to 9.76 Gbit/s (5.785.1); at 64 nodes 8.86 to 9.46, held back by having only 64 fetches in flight, and 9.75 with 256 in flight over the same connections (5.785.2); on Linux, amd64 on AWS, every case met in three runs of three, 12.02 to 12.34 Gbit/s against a link held to 12.41 by the instance's allowance, with the hub at most about 9 of 32 vCPUs (5.785.3); on Linux arm64 on AWS likewise, 14.69 to 14.81 Gbit/s against 14.89, the hub at most about 11 of 32 vCPUs (5.785.4)"},
	{Metric: "Node memory, idle with 10 beacons", Method: bySoak,
		Waiting: "a node left running and watched"},
	{Metric: "Node CPU, idle", Method: bySoak,
		Waiting: "a node left running and watched"},
	// internal/integration logs this figure on every run, from the hub
	// process starting to the first highstate returning from three
	// enrolled nodes: 6.7 s on beastie and 6.3 s on system76-pc
	// (DIVERGENCE 5.1010). That is one host on loopback, so it is a
	// figure and not the row: SPEC's method is the integration matrix.
	{Metric: "Cold start to first highstate", Method: byIntegration,
		Waiting: "the containerised matrix of SPEC 31; internal/integration logs a one-host loopback figure"},
}

// ---- the guards ----

// TestTheTableIsSpecsOwn holds the table above to SPEC section 30's table
// in both directions.
//
// A target that is not tracked here is a target nobody is measuring, and a
// row here that SPEC no longer names is a row that will be read as still
// applying.
func TestTheTableIsSpecsOwn(t *testing.T) {
	rows := specTargetRows(t)

	mine := map[string]bool{}
	for _, tg := range targets {
		if mine[tg.Metric] {
			t.Errorf("%q has two rows in this table", tg.Metric)
		}
		mine[tg.Metric] = true
		if !rows[tg.Metric] {
			t.Errorf("this table carries %q, which SPEC section 30 does not name.\n"+
				"Either it was renamed there, or this row is stale.", tg.Metric)
		}
	}
	for metric := range rows {
		if !mine[metric] {
			t.Errorf("SPEC section 30 names %q and nothing here tracks it.\n"+
				"Add a row saying what measures it, or what it waits on.", metric)
		}
	}
}

// TestEveryTargetIsMeasuredOrSaysWhatItWaitsOn is the rule that keeps the
// table honest: a row is either measured by a named benchmark that exists,
// or it says what it needs. Never both, and never neither.
func TestEveryTargetIsMeasuredOrSaysWhatItWaitsOn(t *testing.T) {
	benchmarks := benchmarkNames(t)

	for _, tg := range targets {
		switch {
		case tg.Measured == "" && tg.Waiting == "":
			t.Errorf("%q neither names a benchmark nor says what it waits on", tg.Metric)
		case tg.Measured == "" && tg.Method == byBenchmark:
			t.Errorf("%q is measured by benchmark according to SPEC and names none", tg.Metric)
		case tg.Measured != "" && tg.Method != byBenchmark:
			t.Errorf("%q names the benchmark %s, but its method is %q",
				tg.Metric, tg.Measured, tg.Method)
		}
		if (tg.Measured != "") != (tg.Limit != 0) {
			t.Errorf("%q names %q and a limit of %v; a measured row needs both",
				tg.Metric, tg.Measured, tg.Limit)
		}
		if tg.Measured != "" && !benchmarks[tg.Measured] {
			t.Errorf("%q names the benchmark %s, which this package does not define",
				tg.Metric, tg.Measured)
		}
	}
}

// specTargetRows reads the first column of SPEC section 30's table.
func specTargetRows(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "SPEC.md"))
	if err != nil {
		t.Fatalf("SPEC.md: %v", err)
	}
	body := string(raw)
	i := strings.Index(body, "## 30. Performance targets")
	if i < 0 {
		t.Fatal("SPEC.md has no section 30; this package is reading a spec it was not written for")
	}
	body = body[i:]
	if j := strings.Index(body, "\n## "); j > 0 {
		body = body[:j]
	}

	rows := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) < 3 {
			continue
		}
		metric := strings.TrimSpace(cells[0])
		if metric == "" || metric == "Metric" || strings.HasPrefix(metric, "---") {
			continue
		}
		rows[metric] = true
	}
	if len(rows) == 0 {
		t.Fatal("SPEC section 30's table read as empty; the reader is broken, not the spec")
	}
	return rows
}

// benchmarkNames lists the benchmarks this package defines, read from its
// own source. A row naming a benchmark that was renamed or deleted is a
// row that measures nothing.
func benchmarkNames(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("reading this package: %v", err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		src, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		for _, line := range strings.Split(string(src), "\n") {
			const prefix = "func Benchmark"
			if !strings.HasPrefix(line, prefix) {
				continue
			}
			name := line[len("func "):]
			if k := strings.IndexByte(name, '('); k > 0 {
				out[name[:k]] = true
			}
		}
	}
	return out
}

// TestTheTreesHaveTheShapeSpecNames is what stops a benchmark from
// reporting a number for a tree that is not the one SPEC describes.
//
// It is the same lesson as the quota leg of DIVERGENCE 5.48: a test that
// runs and reaches no assertion looks like progress in a log and is not.
// A benchmark cannot fail, so if the generator drifts -- a template that
// stops rendering, an include that stops resolving, a loop bound that
// changes -- the only thing that would say so is this.
func TestTheTreesHaveTheShapeSpecNames(t *testing.T) {
	compiled := compileHighstate(t)
	if got := len(compiled.Low); got != highstateDecls {
		t.Errorf("the state tree compiles to %d chunks; SPEC section 30 names 500", got)
	}
	if got := len(compiled.SLS); got != slsFiles {
		t.Errorf("the state tree compiled %d SLS files; SPEC section 30 names 50", got)
	}

	// The Jinja has to have run. A renderer that returned its input
	// unchanged would still parse as YAML and still produce chunks, and
	// the compile would then be measuring the wrong work.
	var rendered bool
	for _, ch := range compiled.Low {
		if ch.ID == "app00-conf-0" {
			rendered = true
			raw, _ := ch.Args.Get("contents")
			contents, ok := raw.(string)
			if !ok {
				t.Fatalf("app00-conf-0 has no rendered contents: %#v", raw)
			}
			if !strings.Contains(contents, "APP00-production") {
				t.Errorf("the macro did not run: contents is %q", contents)
			}
			if !strings.Contains(contents, "package nginx 1") {
				t.Errorf("the loop over pillar did not run: contents is %q", contents)
			}
		}
	}
	if !rendered {
		t.Fatalf("the tree has no app00-conf-0; the loop that emits the declarations did not run")
	}

	pil := compilePillar(t)
	if got := len(pil.SLS); got != pillarFiles {
		t.Errorf("the pillar tree compiled %d SLS files; SPEC section 30 names 200", got)
	}
	// Every one of the 200 files writes a key of its own and a counter
	// under the same `shared:counters` map, so a merge that replaced
	// instead of recursing would leave one counter rather than 200. That
	// is the work the pillar benchmark is measuring, so it is asserted
	// rather than assumed.
	shared, ok := pil.Pillar.Get("shared")
	if !ok {
		t.Fatal("the compiled pillar has no `shared` key; the merge did not run")
	}
	sharedMap, ok := shared.(*value.Map)
	if !ok {
		t.Fatalf("`shared` is %T, not a map", shared)
	}
	counters, _ := sharedMap.Get("counters")
	countersMap, ok := counters.(*value.Map)
	if !ok {
		t.Fatalf("`shared:counters` is %T, not a map", counters)
	}
	if got := countersMap.Len(); got != pillarFiles {
		t.Errorf("`shared:counters` merged to %d entries, want one per pillar file (%d)",
			got, pillarFiles)
	}
	if got := pil.Pillar.Len(); got != pillarFiles+2 { // the per-file keys, plus shared and owners
		t.Errorf("the compiled pillar has %d top-level keys, want %d", got, pillarFiles+2)
	}
}

// ---- what the benchmarks compile ----

func compileHighstate(t testing.TB) *state.Compiled {
	t.Helper()
	c := highstateCompiler()
	out := c.CompileHighstate()
	if err := out.Err(); err != nil {
		t.Fatalf("the generated state tree does not compile:\n%v", err)
	}
	return out
}

func highstateCompiler() *state.Compiler {
	return &state.Compiler{
		Loader:   highstateTree(),
		Registry: builtin.New().States.Signatures(),
		Config: state.Config{
			NodeID: "web01.prod",
			Grains: nodeGrains(),
			Pillar: nodePillar(),
		},
	}
}

func compilePillar(t testing.TB) *pillar.Compiled {
	t.Helper()
	c := pillarCompiler()
	out := c.Compile()
	if err := out.Err(); err != nil {
		t.Fatalf("the generated pillar tree does not compile:\n%v", err)
	}
	return out
}

func pillarCompiler() *pillar.Compiler {
	return &pillar.Compiler{
		Loader: pillarTree(),
		Config: pillar.Config{
			NodeID: "web01.prod",
			Grains: nodeGrains(),
		},
	}
}

// ---- the benchmarks ----

// BenchmarkHighstateCompile measures SPEC section 30's highstate row:
// 500 states over 50 SLS files with heavy Jinja, under 2 s on the node.
//
// The tree is built once, outside the timer, because building it is this
// package's own work and not the compiler's. Everything the compiler does
// per run is inside: the loader is re-read, every file is re-rendered, and
// nothing is cached between iterations, which is what a node does on a
// highstate with a cold file server.
func BenchmarkHighstateCompile(b *testing.B) {
	c := highstateCompiler()
	if out := c.CompileHighstate(); out.Err() != nil {
		b.Fatalf("the generated state tree does not compile:\n%v", out.Err())
	}

	b.ReportAllocs()
	for b.Loop() {
		out := c.CompileHighstate()
		if len(out.Low) != highstateDecls {
			b.Fatalf("compiled %d chunks, want %d", len(out.Low), highstateDecls)
		}
	}
	reportMillis(b)
}

// BenchmarkPillarCompile measures the cold half of SPEC section 30's
// pillar row: 200 pillar SLS, under 500 ms on the hub.
//
// The cached half of that row is not here and cannot be: nothing in this
// build caches a compiled pillar. See the `Waiting` note on its row.
func BenchmarkPillarCompile(b *testing.B) {
	c := pillarCompiler()
	if out := c.Compile(); out.Err() != nil {
		b.Fatalf("the generated pillar tree does not compile:\n%v", out.Err())
	}

	b.ReportAllocs()
	for b.Loop() {
		out := c.Compile()
		if len(out.SLS) != pillarFiles {
			b.Fatalf("compiled %d pillar files, want %d", len(out.SLS), pillarFiles)
		}
	}
	reportMillis(b)
}

// reportMillis adds the unit SPEC 30 states its targets in, so a run can
// be read against the specification without arithmetic.
func reportMillis(b *testing.B) {
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/1e6, "ms/compile")
}
