package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime/trace"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// The file server row of SPEC 30: "Saturate a 10 Gb link on `roots`
// with a warm page cache", by the harness.
//
// `setup-files` writes a tree for the hub to serve and adds it to the
// hub's file_roots; `files` has simulated nodes fetch from it, each
// through its own client's FetchFile, which is the call a node's file
// client makes (internal/fileserver's Remote), for a fixed time.
//
// Every fetch is a cold one: the node sends no If-None-Match, so the hub
// sends the whole body. A node with the file cached gets a 304 and no
// body, which is cheap and is not what the row is about; a node fetching
// a tree for the first time, or after it changed, is.
//
// What a fetch counts is the payload: the body's bytes, after the harness
// has checked that their length is the manifest's size and that the
// digest the hub sent is the manifest's, so that a byte counted is a byte
// of the file asked for. TCP, TLS and HTTP framing are not counted, so
// the figure is slightly under what the link carried. The hub's own
// halostat_fileserver_bytes_total, read before and after, is the same
// payload counted at the other end.
//
// "Saturate" needs a figure for the link. -link-gbps is that figure, and
// it is measured, not the link's nominal speed: a raw TCP test (iperf3)
// between the two machines in the direction the hub sends. With it, the
// result says what share of the link the file server used; without it,
// the result has no verdict.

// fileProfiles are the trees setup-files can write.
//
//   - tree is a state tree: many files from 512 B to 512 KiB, sizes spread
//     evenly on a log scale. The spread is chosen, not captured; -from
//     takes the sizes from a real tree instead.
//   - large is a few large files, for which the per-request cost is
//     nothing beside the bytes: what is left is the hub's hashing, TLS
//     and copying.
var fileProfiles = map[string]struct {
	count     int
	min, max  int64
	logSpread bool
}{
	"tree":  {count: 400, min: 512, max: 512 << 10, logSpread: true},
	"large": {count: 32, min: 16 << 20, max: 16 << 20},
}

// fileSizes is the size of each file a profile writes. It is
// deterministic in the seed, so that two runs serve the same tree.
func fileSizes(profile string, seed uint64) ([]int64, error) {
	p, ok := fileProfiles[profile]
	if !ok {
		return nil, fmt.Errorf("-profile %q: it is tree or large", profile)
	}
	sizes := make([]int64, p.count)
	for i := range sizes {
		switch {
		case p.min == p.max:
			sizes[i] = p.min
		case p.logSpread:
			lo, hi := math.Log(float64(p.min)), math.Log(float64(p.max))
			sizes[i] = int64(math.Exp(lo + seededUnit(seed, i)*(hi-lo)))
		default:
			sizes[i] = p.min + int64(seededUnit(seed, i)*float64(p.max-p.min+1))
		}
	}
	return sizes, nil
}

// sizesFrom reads the size of every regular file under dir. Only sizes
// are taken: the harness writes its own contents, so a real tree can
// shape the load without its contents leaving it.
func sizesFrom(dir string) ([]int64, error) {
	var sizes []int64
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		sizes = append(sizes, info.Size())
		return nil
	})
	if err == nil && len(sizes) == 0 {
		err = fmt.Errorf("%s holds no regular files", dir)
	}
	return sizes, err
}

// The tree is fixed by its seed, so that two runs serve the same bytes,
// and random-looking, so that compression would gain nothing were the hub
// to compress. math/rand would do and is refused outside the template
// package (SPEC 25.3, internal/buildpolicy's TestNoMathRand), so both come
// from the standard crypto packages, keyed by the seed: SHA-256 for each
// size and AES-CTR for each file's contents. Nothing here is a secret; the
// ciphers are only deterministic generators.

// seededUnit is a number in [0, 1) fixed by the seed and i.
func seededUnit(seed uint64, i int) float64 {
	var in [24]byte
	copy(in[:8], "sizes\x00\x00\x00")
	binary.BigEndian.PutUint64(in[8:], seed)
	binary.BigEndian.PutUint64(in[16:], uint64(i))
	sum := sha256.Sum256(in[:])
	return float64(binary.BigEndian.Uint64(sum[:8])>>11) / (1 << 53)
}

// seededStream is file i's contents, as a keystream fixed by the seed.
func seededStream(seed, i uint64) (cipher.Stream, error) {
	var in [16]byte
	copy(in[:8], "contents")
	binary.BigEndian.PutUint64(in[8:], seed)
	key := sha256.Sum256(in[:])
	block, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil, err
	}
	var iv [aes.BlockSize]byte
	binary.BigEndian.PutUint64(iv[:8], i)
	return cipher.NewCTR(block, iv[:]), nil
}

// writeTree writes one file per size under dir, in subdirectories of 50,
// with contents from a seeded generator: random, so that compression
// would gain nothing were the hub to compress, and fixed by the seed.
func writeTree(dir string, sizes []int64, seed uint64) (int64, error) {
	var total int64
	buf := make([]byte, 1<<20)
	for i, size := range sizes {
		sub := filepath.Join(dir, fmt.Sprintf("d%03d", i/50))
		if err := fileperm.MkdirAll(sub, 0o755); err != nil {
			return total, err
		}
		f, err := os.Create(filepath.Join(sub, fmt.Sprintf("f%05d.bin", i)))
		if err != nil {
			return total, err
		}
		stream, err := seededStream(seed, uint64(i))
		if err != nil {
			f.Close()
			return total, err
		}
		clear(buf)
		left := size
		for left > 0 {
			n := min(left, int64(len(buf)))
			stream.XORKeyStream(buf[:n], buf[:n])
			if _, err := f.Write(buf[:n]); err != nil {
				f.Close()
				return total, err
			}
			left -= n
		}
		if err := f.Close(); err != nil {
			return total, err
		}
		total += size
	}
	return total, nil
}

func setupFilesCmd(args []string) error {
	fs := flag.NewFlagSet("setup-files", flag.ExitOnError)
	root := fs.String("root", "", "the directory `simfleet setup` wrote")
	env := fs.String("env", "base", "the file server environment to serve the tree as")
	profile := fs.String("profile", "tree", "tree (400 files, 512 B to 512 KiB) or large (32 files of 16 MiB)")
	from := fs.String("from", "", "take the file sizes from the regular files under this directory instead of -profile")
	seed := fs.Uint64("seed", 1, "the seed for sizes and contents")
	_ = fs.Parse(args)
	if *root == "" {
		return errors.New("-root is required")
	}
	abs, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	hubYAML := filepath.Join(abs, "hub.yaml")
	current, err := os.ReadFile(hubYAML)
	if err != nil {
		return fmt.Errorf("%w; run simfleet setup first", err)
	}
	// Refused rather than replaced: a second file_roots block is a YAML
	// key given twice, and which one the hub keeps is not a question this
	// harness should be answering by accident.
	if strings.Contains("\n"+string(current), "\nfile_roots:") {
		return fmt.Errorf("%s already has file_roots; set this root up again to change the tree", hubYAML)
	}
	var sizes []int64
	label := *profile
	if *from != "" {
		if sizes, err = sizesFrom(*from); err != nil {
			return err
		}
		label = "sizes from " + *from
	} else if sizes, err = fileSizes(*profile, *seed); err != nil {
		return err
	}
	dir := filepath.Join(abs, "files", *env)
	start := time.Now()
	total, err := writeTree(dir, sizes, *seed)
	if err != nil {
		return err
	}
	block := fmt.Sprintf("file_roots:\n  %s:\n    - %s\n", *env, dir)
	if len(current) > 0 && current[len(current)-1] != '\n' {
		block = "\n" + block
	}
	if err := os.WriteFile(hubYAML, append(current, block...), 0o644); err != nil {
		return err
	}
	fmt.Printf("%s: %d files, %.1f MiB (%s) as environment %q, in %s; restart the hub to serve it\n",
		dir, len(sizes), float64(total)/(1<<20), label, *env, time.Since(start).Round(time.Millisecond))
	return nil
}

// filesResult is one run, as `files` prints it and, with -json, writes it.
type filesResult struct {
	Env         string  `json:"env"`
	Files       int     `json:"files"`
	TreeBytes   int64   `json:"tree_bytes"`
	Nodes       int     `json:"nodes"`
	Concurrency int     `json:"concurrency"`
	Seconds     float64 `json:"seconds"`
	// What the harness fetched and checked.
	Fetches int64 `json:"fetches"`
	Bytes   int64 `json:"bytes"`
	Failed  int64 `json:"failed"`
	// Cut is how many fetches were still in flight when the run ended,
	// and OldestCutSeconds how long the oldest of them had been: a fetch
	// stuck behind the others shows here rather than in the latency,
	// which counts only fetches that finished. The hub counts what it
	// wrote of a cut fetch's body, so HubBytes can exceed Bytes by up to
	// Cut bodies.
	Cut              int64   `json:"cut"`
	OldestCutSeconds float64 `json:"oldest_cut_seconds"`
	Gbps             float64 `json:"payload_gbps"`
	SlowestGbps      float64 `json:"slowest_second_gbps"`
	MedianGbps       float64 `json:"median_second_gbps"`
	FetchLatency     latency `json:"fetch_latency"`
	// The hub's own count of the bytes it served, after minus before.
	HubBytes float64 `json:"hub_bytes"`
	// The harness's own CPU over the run, in seconds, so that a run whose
	// driver was the limit can be told from one whose hub was. Absent
	// where the platform cannot say (ownCPU).
	DriverCPU *float64 `json:"driver_cpu_seconds,omitempty"`
	// LinkGbps is the measured raw TCP ceiling given with -link-gbps, and
	// OfLink the payload rate's share of it.
	LinkGbps float64  `json:"link_gbps,omitempty"`
	OfLink   float64  `json:"of_link,omitempty"`
	Errors   []string `json:"errors,omitempty"`
}

// fileRowShare is the share of the link's measured TCP ceiling that the
// payload must reach for the row to be called saturated. The rest is
// headroom for what the payload does not count -- TLS records, HTTP/2
// frames and the requests going the other way -- and for the run's
// first and last seconds, which have fetches only partly in them.
const fileRowShare = 0.90

func filesCmd(args []string) error {
	fs := flag.NewFlagSet("files", flag.ExitOnError)
	root := fs.String("root", "", "the directory `simfleet setup` and `setup-files` wrote")
	hub := fs.String("hub", "127.0.0.1:4510", "the hub's address")
	serverName := fs.String("server-name", "localhost", "the name to verify in the hub's certificate")
	n := fs.Int("n", 100, "how many simulated nodes fetch, each over its own connection")
	first := fs.Int("first", 1, "the number of the first node")
	prefix := fs.String("prefix", "sim", "the node id prefix setup used")
	env := fs.String("env", "base", "the environment to fetch from")
	concurrency := fs.Int("concurrency", 0, "fetches in flight at once (0: one per node)")
	duration := fs.Duration("duration", 30*time.Second, "how long to fetch for")
	linkGbps := fs.Float64("link-gbps", 0, "the link's measured raw TCP rate in the direction the hub sends, in Gbit/s, for a verdict")
	jsonOut := fs.String("json", "", "also append the result, as one JSON line, to this file")
	timeline := fs.String("timeline", "", "also write the payload finished in each 100 ms of the run, stamped with wall-clock time, to this file")
	traceOut := fs.String("trace", "", "also write a Go execution trace of the driver over the measured seconds to this file")
	_ = fs.Parse(args)
	if *root == "" {
		return errors.New("-root is required")
	}
	if *n < 1 || *first < 1 || *duration <= 0 || *concurrency < 0 {
		return errors.New("-n, -first and -duration must be positive")
	}
	if *concurrency == 0 {
		*concurrency = *n
	}
	if err := checkDescriptorHeadroom(*hub, *n); err != nil {
		return err
	}

	ca, err := (pki.RoleFiles(filepath.Join(*root, "pki"), pki.RoleHub)).ReadCert(pki.CACertFile)
	if err != nil {
		return err
	}
	f := &fleet{hubURL: "https://" + *hub, serverName: *serverName, ca: ca}
	clients := make([]*transport.Client, 0, *n)
	for i := *first; i < *first+*n; i++ {
		id := nodeID(*prefix, i)
		base := filepath.Join(*root, "fleet", id)
		pair, err := tls.LoadX509KeyPair(base+".crt", base+".key")
		if err != nil {
			return fmt.Errorf("%s: %w; run simfleet setup with -n of at least %d", id, err, *first+*n-1)
		}
		clients = append(clients, f.client(&sim{id: id, pair: pair}))
	}
	op, err := f.operator(*root)
	if err != nil {
		return err
	}
	ctx := context.Background()
	raw, err := clients[0].FileManifest(ctx, *env, "")
	if err != nil {
		return fmt.Errorf("reading the manifest: %w", err)
	}
	var m fileserver.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("reading the manifest: %w", err)
	}
	if len(m.Files) == 0 {
		return fmt.Errorf("the hub serves no files in %q; run simfleet setup-files and restart the hub", *env)
	}
	if m.Truncated {
		return fmt.Errorf("the hub's manifest of %q is truncated; the harness fetches only from a whole one", *env)
	}

	// Each node's first fetch opens its connection; doing it here keeps
	// the handshakes out of the measured seconds. The smallest file, so
	// that warming is not a load of its own.
	smallest := m.Files[0]
	for _, e := range m.Files {
		if e.Size < smallest.Size {
			smallest = e
		}
	}
	if err := warmFiles(ctx, clients, *env, smallest, *concurrency); err != nil {
		return err
	}

	before, err := scrape(ctx, op)
	if err != nil {
		return fmt.Errorf("reading the hub's metrics before the run: %w", err)
	}
	cpuBefore, cpuKnown := ownCPU()
	// The trace covers the measured seconds only, so that it holds what
	// the timeline does and not the setup before it.
	if *traceOut != "" {
		tf, err := os.Create(*traceOut)
		if err != nil {
			return err
		}
		defer tf.Close()
		if err := trace.Start(tf); err != nil {
			return err
		}
	}
	r := fetchFiles(ctx, clients, *env, m.Files, *concurrency, *duration)
	if *traceOut != "" {
		trace.Stop()
	}
	if *timeline != "" {
		if err := r.writeTimeline(*timeline); err != nil {
			return err
		}
	}
	cpuAfter, _ := ownCPU()
	after, err := scrape(ctx, op)
	if err != nil {
		return fmt.Errorf("reading the hub's metrics after the run: %w", err)
	}

	res := filesResult{Env: *env, Files: len(m.Files), Nodes: *n, Concurrency: *concurrency,
		Seconds: r.elapsed.Seconds(), Fetches: r.fetches.Load(), Bytes: r.bytes.Load(), Failed: r.failed.Load(),
		Cut: r.cut.Load(), OldestCutSeconds: r.oldestCut.Seconds(),
		FetchLatency: dist(r.latencies()), Errors: r.errs,
		HubBytes: after["halostat_fileserver_bytes_total"] - before["halostat_fileserver_bytes_total"]}
	if cpuKnown {
		used := cpuAfter - cpuBefore
		res.DriverCPU = &used
	}
	for _, e := range m.Files {
		res.TreeBytes += e.Size
	}
	res.Gbps = gbps(res.Bytes, r.elapsed)
	res.SlowestGbps, res.MedianGbps = r.secondRates()
	if *linkGbps > 0 {
		res.LinkGbps = *linkGbps
		res.OfLink = res.Gbps / *linkGbps
	}
	res.print(os.Stdout)
	return writeJSONLine(*jsonOut, res)
}

func gbps(bytes int64, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(bytes) * 8 / d.Seconds() / 1e9
}

func warmFiles(ctx context.Context, clients []*transport.Client, env string, e fileserver.Entry, concurrency int) error {
	work := make(chan *transport.Client)
	var firstErr atomic.Pointer[error]
	var wg sync.WaitGroup
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range work {
				if _, _, _, err := c.FetchFile(ctx, env, e.Path, ""); err != nil {
					firstErr.CompareAndSwap(nil, &err)
				}
			}
		}()
	}
	for _, c := range clients {
		work <- c
	}
	close(work)
	wg.Wait()
	if err := firstErr.Load(); err != nil {
		return fmt.Errorf("connecting the nodes before the run: %w", *err)
	}
	return nil
}

// fetching is what fetchFiles counted.
type fetching struct {
	fetches, bytes, failed atomic.Int64
	cut                    atomic.Int64
	oldestCut              time.Duration
	elapsed                time.Duration
	perSecond              []atomic.Int64
	start                  time.Time
	tickBytes, tickFetches []atomic.Int64 // per tick, for -timeline
	mu                     sync.Mutex
	lat                    []time.Duration
	errs                   []string
}

func (r *fetching) latencies() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := append([]time.Duration(nil), r.lat...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// secondRates is the slowest and the median payload rate over the run's
// seconds, the first and the last left out. A fetch counts in the second
// it finished in, so the first second lacks every fetch still under way
// at its end, and the last lacks the fetches cut off there: each is a
// partial second of payload, not a slow one.
func (r *fetching) secondRates() (slowest, median float64) {
	if len(r.perSecond) < 3 {
		return 0, 0
	}
	rates := make([]float64, 0, len(r.perSecond)-2)
	for i := 1; i < len(r.perSecond)-1; i++ {
		rates = append(rates, gbps(r.perSecond[i].Load(), time.Second))
	}
	sort.Float64s(rates)
	return rates[0], rates[len(rates)/2]
}

// checkFetch says what is wrong with a body the hub sent for e, or
// nothing. The digest header is "algorithm:digest"; the manifest carries
// the digest alone.
func checkFetch(e fileserver.Entry, body []byte, digest string, notModified bool) error {
	switch {
	case notModified:
		return fmt.Errorf("%s: the hub answered 304 to a fetch that named no digest", e.Path)
	case int64(len(body)) != e.Size:
		return fmt.Errorf("%s: %d bytes, and the manifest says %d", e.Path, len(body), e.Size)
	case digest == "":
		return fmt.Errorf("%s: no digest", e.Path)
	}
	_, hex, ok := strings.Cut(digest, ":")
	if !ok || hex != e.Hash {
		return fmt.Errorf("%s: digest %s, and the manifest says %s", e.Path, digest, e.Hash)
	}
	return nil
}

// fetchFiles keeps concurrency fetches in flight for d, closed loop: a
// fetcher starts its next fetch when its last one ends, because the row
// is about how much the hub can send, and a fixed offered rate would
// measure the schedule instead. Fetcher k uses node k's client, so that
// the load is spread over as many connections as there are nodes, and
// walks the tree from its own place in it, so that the fetchers are not
// all reading the same file at once.
//
// A fetch's bytes are counted in the second it finished in, and the run
// is exactly d long: the fetches still in flight at the end are cut off
// there and counted as cut, not as failed and not as payload. The first
// version waited for them, so one fetch stuck behind the others for the
// client's whole 60 s timeout stretched a 30 s run to 61 s and halved
// the rate it reported over the bytes it had moved in 30.
func fetchFiles(ctx context.Context, clients []*transport.Client, env string, files []fileserver.Entry,
	concurrency int, d time.Duration) *fetching {
	r := &fetching{perSecond: make([]atomic.Int64, max(int(d/time.Second), 1))}
	ticks := max(int((d+tick-1)/tick), 1)
	r.tickBytes = make([]atomic.Int64, ticks)
	r.tickFetches = make([]atomic.Int64, ticks)
	start := time.Now()
	r.start = start
	deadline := start.Add(d)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var wg sync.WaitGroup
	for k := range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := clients[k%len(clients)]
			next := k * len(files) / concurrency
			for time.Now().Before(deadline) {
				e := files[next%len(files)]
				next++
				began := time.Now()
				body, digest, notModified, err := c.FetchFile(ctx, env, e.Path, "")
				if err == nil {
					err = checkFetch(e, body, digest, notModified)
				}
				done := time.Now()
				if err != nil && ctx.Err() != nil {
					r.cut.Add(1)
					r.mu.Lock()
					r.oldestCut = max(r.oldestCut, done.Sub(began))
					r.mu.Unlock()
					continue
				}
				if err != nil {
					r.failed.Add(1)
					r.mu.Lock()
					if len(r.errs) < 10 {
						r.errs = append(r.errs, err.Error())
					}
					r.mu.Unlock()
					continue
				}
				r.fetches.Add(1)
				r.bytes.Add(int64(len(body)))
				if s := int(done.Sub(start) / time.Second); s < len(r.perSecond) {
					r.perSecond[s].Add(int64(len(body)))
				}
				r.addTick(done, int64(len(body)))
				r.mu.Lock()
				r.lat = append(r.lat, done.Sub(began))
				r.mu.Unlock()
			}
		}()
	}
	wg.Wait()
	r.elapsed = d
	return r
}

// verdict is the row's answer, or why there is none.
func (r filesResult) verdict() string {
	if r.LinkGbps == 0 {
		return "no verdict: give -link-gbps, the link's measured raw TCP rate"
	}
	word := "MET"
	if r.OfLink < fileRowShare || r.Failed > 0 {
		word = "NOT MET"
	}
	return fmt.Sprintf("%s (%.2f Gbit/s of payload, %.0f%% of the link's %.2f; the row asks %.0f%% and no failed fetch)",
		word, r.Gbps, 100*r.OfLink, r.LinkGbps, 100*fileRowShare)
}

func (r filesResult) print(w io.Writer) {
	fmt.Fprintf(w, "files: %d nodes, %d in flight, %d files (%.1f MiB) in %q, for %.1fs\n",
		r.Nodes, r.Concurrency, r.Files, float64(r.TreeBytes)/(1<<20), r.Env, r.Seconds)
	fmt.Fprintf(w, "  fetched %d (%.2f GiB), %d failed; payload %.2f Gbit/s, per second slowest %.2f, median %.2f\n",
		r.Fetches, float64(r.Bytes)/(1<<30), r.Failed, r.Gbps, r.SlowestGbps, r.MedianGbps)
	fmt.Fprintf(w, "  fetch p50 %s, p95 %s, last %s; %d cut off at the end, the oldest %s in flight\n",
		secs(r.FetchLatency.P50), secs(r.FetchLatency.P95), secs(r.FetchLatency.Last), r.Cut, secs(r.OldestCutSeconds))
	cpu := "an unknown amount of"
	if r.DriverCPU != nil {
		cpu = fmt.Sprintf("%.1f s of", *r.DriverCPU)
	}
	fmt.Fprintf(w, "  the hub counted %.2f GiB served; the driver used %s CPU\n", r.HubBytes/(1<<30), cpu)
	for _, e := range r.Errors {
		fmt.Fprintf(w, "  error: %s\n", e)
	}
	fmt.Fprintf(w, "  SPEC 30 file server throughput: %s\n", r.verdict())
}

// tick is the width of a -timeline line.
const tick = 100 * time.Millisecond

// addTick counts a fetch of n bytes that finished at done in its tick.
// A fetch can finish a moment past the deadline, before its context is
// cancelled; the result counts it as payload, so the timeline counts it
// too, in the last tick. Dropping it left the timeline short of the
// result by a fetch or two on CI's slower machines.
func (r *fetching) addTick(done time.Time, n int64) {
	t := min(max(int(done.Sub(r.start)/tick), 0), len(r.tickBytes)-1)
	r.tickBytes[t].Add(n)
	r.tickFetches[t].Add(1)
}

// writeTimeline writes one line a tick of the run: the tick's wall-clock
// start in Unix milliseconds, the payload of the fetches that finished in
// it as a rate in Gbit/s, how many finished, and their payload in bytes.
//
// It exists for the slow seconds the summary only counts. A second's rate
// says that a second was slow, not when inside it, and the wall clock is
// what lines a tick up with what the hub's host was doing then: its
// counters, its execution trace, its disks. That is how the slow seconds
// of the file server row were found to be the hub host's ZFS flushes and
// not the hub (DIVERGENCE 5.785.1). Fetches count in the tick they
// finished in, as they do in the seconds; a tick is short against a large
// file, so a run of those reads as bursts.
func (r *fetching) writeTimeline(path string) error {
	var b strings.Builder
	for i := range r.tickBytes {
		n := r.tickBytes[i].Load()
		fmt.Fprintf(&b, "%d %.3f %d %d\n", r.start.Add(time.Duration(i)*tick).UnixMilli(),
			gbps(n, tick), r.tickFetches[i].Load(), n)
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}
