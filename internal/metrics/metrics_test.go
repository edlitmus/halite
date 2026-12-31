package metrics

import (
	"math"
	"strings"
	"sync"
	"testing"
)

func render(t *testing.T, r *Registry) string {
	t.Helper()
	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestACounterIsExposedWithItsHelpAndType(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("halostat_jobs_dispatched_total", "Jobs dispatched.", "fun")
	c.With("test.ping").Inc()
	c.With("test.ping").Inc()
	c.With("state.apply").Add(3)

	out := render(t, r)
	for _, want := range []string{
		"# HELP halostat_jobs_dispatched_total Jobs dispatched.",
		"# TYPE halostat_jobs_dispatched_total counter",
		`halostat_jobs_dispatched_total{fun="state.apply"} 3`,
		`halostat_jobs_dispatched_total{fun="test.ping"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the exposition is missing %q:\n%s", want, out)
		}
	}
}

// A counter that has never been observed is written as zero rather than
// left out: absent and zero read very differently on a dashboard, and
// only one of them is what "nothing has gone wrong yet" means.
func TestAnUnobservedUnlabelledCounterIsZeroRatherThanAbsent(t *testing.T) {
	r := NewRegistry()
	r.Counter("halostat_events_dropped_total", "Events dropped.")
	out := render(t, r)
	if !strings.Contains(out, "halostat_events_dropped_total 0") {
		t.Errorf("an unobserved counter is not exposed:\n%s", out)
	}
}

func TestAGaugeGoesUpAndDown(t *testing.T) {
	r := NewRegistry()
	g := r.Gauge("halostat_hub_nodes_connected", "Nodes connected.")
	g.Set(4)
	g.Add(-1)
	if out := render(t, r); !strings.Contains(out, "halostat_hub_nodes_connected 3") {
		t.Errorf("the gauge reads wrong:\n%s", out)
	}
}

// A counter that went backwards is read by every consumer as a process
// restart, which would misreport an estate rather than a metric.
func TestACounterRefusesToGoBackwards(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("halostat_authz_decisions_total", "Decisions.")
	c.Add(5)
	c.Add(-3)
	if out := render(t, r); !strings.Contains(out, "halostat_authz_decisions_total 5") {
		t.Errorf("the counter moved backwards:\n%s", out)
	}
}

// NaN compares false with everything, so the negative-amount guard did
// not stop it, and once summed it never left. Issue 614 measured both:
// `scratch_total NaN` after Add(2), Add(NaN), Add(1), and
// `scratch_seconds_sum NaN` after Observe(1), Observe(NaN), Observe(1).
func TestANaNDoesNotPoisonACounterOrAHistogram(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("scratch_total", "Scratch.")
	c.Add(2)
	c.Add(math.NaN())
	c.Add(1)
	h := r.Histogram("scratch_seconds", "Scratch.", []float64{1, 10})
	h.Observe(1)
	h.Observe(math.NaN())
	h.Observe(1)

	out := render(t, r)
	for _, want := range []string{
		"scratch_total 3\n",
		"scratch_seconds_sum 2\n",
		// Dropped whole: _count agrees with _sum about how many
		// measurements there were.
		"scratch_seconds_count 2\n",
		`scratch_seconds_bucket{le="+Inf"} 2` + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the exposition is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "NaN") {
		t.Errorf("a NaN reached the exposition:\n%s", out)
	}
}

// Two label sets whose values differ only in where a NUL falls are two
// series. With the values joined by NUL they made one key and one line
// with the value 2 (issue 614).
func TestLabelValuesContainingTheSeparatorStayDistinct(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("scratch_total", "Scratch.", "x", "y")
	c.With("a\x00b", "c").Inc()
	c.With("a", "b\x00c").Inc()

	r.families["scratch_total"].mu.Lock()
	n := len(r.families["scratch_total"].order)
	r.families["scratch_total"].mu.Unlock()
	if n != 2 {
		t.Fatalf("two distinct label sets made %d series:\n%s", n, render(t, r))
	}
	if out := render(t, r); strings.Contains(out, "} 2\n") {
		t.Errorf("one series counted both:\n%s", out)
	}
	// And a length prefix cannot be forged either: "1:a" as one value
	// against "1" and "a" as two would collide under a naive scheme
	// that wrote the length without bounding it.
	d := r.Counter("scratch2_total", "Scratch.", "x", "y")
	d.With("1:a", "").Inc()
	d.With("", "1:a").Inc()
	d.With("1", "a").Inc()
	r.families["scratch2_total"].mu.Lock()
	n = len(r.families["scratch2_total"].order)
	r.families["scratch2_total"].mu.Unlock()
	if n != 3 {
		t.Errorf("three distinct label sets made %d series", n)
	}
}

func TestAHistogramBucketsCumulatively(t *testing.T) {
	r := NewRegistry()
	h := r.Histogram("halostat_job_duration_seconds", "Job duration.", []float64{0.1, 1, 10}, "fun")
	for _, v := range []float64{0.05, 0.5, 5, 50} {
		h.With("test.ping").Observe(v)
	}
	out := render(t, r)
	for _, want := range []string{
		`halostat_job_duration_seconds_bucket{fun="test.ping",le="0.1"} 1`,
		`halostat_job_duration_seconds_bucket{fun="test.ping",le="1"} 2`,
		`halostat_job_duration_seconds_bucket{fun="test.ping",le="10"} 3`,
		`halostat_job_duration_seconds_bucket{fun="test.ping",le="+Inf"} 4`,
		`halostat_job_duration_seconds_sum{fun="test.ping"} 55.55`,
		`halostat_job_duration_seconds_count{fun="test.ping"} 4`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the histogram is missing %q:\n%s", want, out)
		}
	}
}

// A label value carries a function name, an event tag, or a path, none
// of which this program chose. A quote would produce a line no scraper
// can parse; a newline would produce a line the sender chose.
func TestALabelValueCannotBreakOutOfItsLine(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("halostat_events_published_total", "Events.", "tag_prefix")
	c.With("halostat/\"odd\"\nhalostat_injected 99").Inc()

	out := render(t, r)
	if strings.Contains(out, "\nhalostat_injected") {
		t.Errorf("a label value produced its own line:\n%s", out)
	}
	if !strings.Contains(out, `\"odd\"`) || !strings.Contains(out, `\n`) {
		t.Errorf("the label value is not escaped:\n%s", out)
	}
	if lines := strings.Count(strings.TrimSpace(out), "\n"); lines != 2 {
		t.Errorf("the family rendered %d lines past the first:\n%s", lines, out)
	}
}

// An unbounded label turns one family into a series per distinct value,
// and a metrics endpoint that grows without bound is an outage rather
// than an observation.
func TestSeriesPastTheBoundAreCountedUnderOverflow(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("halostat_ext_invocations_total", "Invocations.", "name")
	for i := 0; i < MaxSeries+50; i++ {
		c.With("ext" + itoa(i)).Inc()
	}
	out := render(t, r)
	if !strings.Contains(out, `halostat_ext_invocations_total{name="__overflow__"} 51`) {
		t.Errorf("the overflow series is wrong:\n%s", firstLines(out, 4))
	}
	if got := strings.Count(out, "halostat_ext_invocations_total{"); got != MaxSeries {
		t.Errorf("the family holds %d series, want %d", got, MaxSeries)
	}
}

// The exposition is diffed between two captures during an incident, so
// an unchanged registry must render identically.
func TestTheOrderIsStable(t *testing.T) {
	r := NewRegistry()
	r.Counter("halostat_zzz_total", "Z.", "k").With("b").Inc()
	r.Counter("halostat_zzz_total", "Z.", "k").With("a").Inc()
	r.Counter("halostat_aaa_total", "A.").Inc()
	first := render(t, r)
	if second := render(t, r); first != second {
		t.Errorf("two renders differ:\n%s\n---\n%s", first, second)
	}
	if strings.Index(first, "halostat_aaa_total") > strings.Index(first, "halostat_zzz_total") {
		t.Errorf("families are not in name order:\n%s", first)
	}
	if strings.Index(first, `k="a"`) > strings.Index(first, `k="b"`) {
		t.Errorf("series are not in label order:\n%s", first)
	}
}

// Instrumentation is written unconditionally, so a program that exposes
// nothing must still be able to run every line of it.
func TestANilRegistryIsUsable(t *testing.T) {
	var r *Registry
	c := r.Counter("halostat_x_total", "X.", "k")
	g := r.Gauge("halostat_y", "Y.")
	h := r.Histogram("halostat_z_seconds", "Z.", nil, "k")
	r.GaugeFunc("halostat_w", "W.", func() float64 { return 1 })
	r.BuildInfo("hub")

	c.With("a").Inc()
	c.Inc()
	g.Set(2)
	g.Add(1)
	h.With("a").Observe(0.5)
	h.Observe(0.5)

	if out := render(t, r); out != "" {
		t.Errorf("a nil registry rendered %q", out)
	}
}

func TestAGaugeFuncIsReadAtExpositionTime(t *testing.T) {
	r := NewRegistry()
	depth := 0
	r.GaugeFunc("halostat_reactor_queue_depth", "Queue depth.", func() float64 { return float64(depth) })
	if out := render(t, r); !strings.Contains(out, "halostat_reactor_queue_depth 0") {
		t.Fatalf("wrong at first:\n%s", out)
	}
	depth = 7
	if out := render(t, r); !strings.Contains(out, "halostat_reactor_queue_depth 7") {
		t.Errorf("the gauge did not follow its source:\n%s", out)
	}
}

func TestBuildInfoCarriesTheIdentityInItsLabels(t *testing.T) {
	r := NewRegistry()
	r.BuildInfo("hub")
	out := render(t, r)
	if !strings.Contains(out, `component="hub"`) || !strings.Contains(out, "go_version=") {
		t.Errorf("build info is incomplete:\n%s", out)
	}
	if !strings.HasSuffix(strings.TrimSpace(out), " 1") {
		t.Errorf("build info is not 1:\n%s", out)
	}
}

// Declaring one name twice with a different shape would leave an
// exposition quietly missing half its series, found during the incident
// it was meant to explain.
func TestARedeclarationWithADifferentShapePanics(t *testing.T) {
	r := NewRegistry()
	r.Counter("halostat_jobs_total", "Jobs.", "fun")
	defer func() {
		if recover() == nil {
			t.Error("redeclaring with different labels was accepted")
		}
	}()
	r.Counter("halostat_jobs_total", "Jobs.", "node")
}

func TestTheWrongNumberOfLabelValuesPanics(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("halostat_jobs_total", "Jobs.", "fun", "result")
	defer func() {
		if recover() == nil {
			t.Error("a short label set was accepted")
		}
	}()
	c.With("test.ping").Inc()
}

func firstLines(s string, n int) string {
	lines := strings.SplitN(s, "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

// Every counter in SPEC 26.2 is written from the goroutine that did the
// work — a handler, a reactor worker, a beacon tick — so the registry is
// concurrent by construction.
func TestConcurrentObservationsAreNotLost(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("halostat_job_returns_total", "Returns.", "result")
	h := r.Histogram("halostat_job_duration_seconds", "Duration.", []float64{1}, "fun")

	const workers, each = 8, 500
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				c.With("ok").Inc()
				h.With("test.ping").Observe(0.5)
			}
		}()
	}
	wg.Wait()

	out := render(t, r)
	if !strings.Contains(out, `halostat_job_returns_total{result="ok"} `+itoa(workers*each)) {
		t.Errorf("observations were lost:\n%s", out)
	}
	if !strings.Contains(out, `halostat_job_duration_seconds_count{fun="test.ping"} `+itoa(workers*each)) {
		t.Errorf("histogram observations were lost:\n%s", out)
	}
}

// The text format allows one HELP and one TYPE per metric name in a
// document. Two components that both expose `halostat_build_info` — which
// is what its `component` label is for — produce two of each when their
// expositions are concatenated, and a scraper rejects the whole body.
func TestMergingTwoExpositionsDeclaresEachFamilyOnce(t *testing.T) {
	api := "# HELP halostat_build_info Build identity.\n" +
		"# TYPE halostat_build_info gauge\n" +
		`halostat_build_info{component="api"} 1` + "\n" +
		"# HELP halostat_api_requests_total Requests.\n" +
		"# TYPE halostat_api_requests_total counter\n" +
		`halostat_api_requests_total{route="/v1/run"} 3` + "\n"
	hub := "# HELP halostat_build_info Build identity.\n" +
		"# TYPE halostat_build_info gauge\n" +
		`halostat_build_info{component="hub"} 1` + "\n" +
		"# HELP halostat_hub_nodes_connected Nodes.\n" +
		"# TYPE halostat_hub_nodes_connected gauge\n" +
		"halostat_hub_nodes_connected 4\n"

	out := Merge(api, hub)
	if got := strings.Count(out, "# HELP halostat_build_info"); got != 1 {
		t.Errorf("halostat_build_info is declared %d times:\n%s", got, out)
	}
	if got := strings.Count(out, "# TYPE halostat_build_info"); got != 1 {
		t.Errorf("halostat_build_info has %d type lines:\n%s", got, out)
	}
	for _, want := range []string{
		`halostat_build_info{component="api"} 1`,
		`halostat_build_info{component="hub"} 1`,
		"halostat_hub_nodes_connected 4",
		`halostat_api_requests_total{route="/v1/run"} 3`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the merge lost %q:\n%s", want, out)
		}
	}
	// Every series line still sits under its own declaration.
	if strings.Index(out, "# TYPE halostat_api_requests_total") >
		strings.Index(out, `halostat_api_requests_total{route="/v1/run"} 3`) {
		t.Errorf("a series is above its declaration:\n%s", out)
	}
}

// A comment explaining that a component's metrics are absent is the most
// important line in the body when it is there.
func TestMergingKeepsAnExplanatoryComment(t *testing.T) {
	out := Merge("# HELP halostat_x A.\n# TYPE halostat_x gauge\nhalostat_x 1\n",
		"# the hub's metrics are absent: connection refused\n")
	if !strings.Contains(out, "# the hub's metrics are absent") {
		t.Errorf("the comment was dropped:\n%s", out)
	}
	if !strings.Contains(out, "halostat_x 1") {
		t.Errorf("the metric was dropped:\n%s", out)
	}
}

func TestMergingIsStable(t *testing.T) {
	a := "# HELP halostat_z Z.\n# TYPE halostat_z counter\nhalostat_z 1\n"
	b := "# HELP halostat_a A.\n# TYPE halostat_a counter\nhalostat_a 2\n"
	first := Merge(a, b)
	if second := Merge(a, b); first != second {
		t.Errorf("two merges differ:\n%s\n---\n%s", first, second)
	}
	if strings.Index(first, "halostat_a") > strings.Index(first, "halostat_z") {
		t.Errorf("families are not in name order:\n%s", first)
	}
}

// A counter read at exposition time exports every value it was declared
// with, at zero, before anything moves it -- which is what lets
// increase() see the first event (DIVERGENCE 5.235) -- and then follows
// its source rather than a copy of it.
func TestACounterFuncExportsEveryValueAndFollowsItsSource(t *testing.T) {
	r := NewRegistry()
	lost := map[string]float64{}
	r.CounterFunc("halostat_trace_spans_dropped_total", "Spans lost.", "reason",
		[]string{"queue_full", "export_failed"}, func(reason string) float64 { return lost[reason] })

	out := render(t, r)
	for _, want := range []string{
		"# TYPE halostat_trace_spans_dropped_total counter\n",
		"halostat_trace_spans_dropped_total{reason=\"export_failed\"} 0\n",
		"halostat_trace_spans_dropped_total{reason=\"queue_full\"} 0\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("before the first event, no %q:\n%s", strings.TrimSpace(want), out)
		}
	}
	// Name order, like every other family's series.
	if strings.Index(out, "export_failed") > strings.Index(out, "queue_full") {
		t.Errorf("the series are not in label order:\n%s", out)
	}

	lost["export_failed"] = 12
	if out := render(t, r); !strings.Contains(out, "{reason=\"export_failed\"} 12\n") ||
		!strings.Contains(out, "{reason=\"queue_full\"} 0\n") {
		t.Errorf("the counter did not follow its source:\n%s", out)
	}

	// A nil registry declares nothing and does not call the source.
	var none *Registry
	none.CounterFunc("halostat_x_total", "x", "reason", []string{"a"}, func(string) float64 {
		t.Fatal("a nil registry read its source")
		return 0
	})
}
