package job

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/fileperm"
)

// Cache is the job cache of SPEC 9.4: a local store under the state
// directory, segmented by day, holding each job and the returns filed
// against it.
//
// A directory of files rather than a database, for the same reason the
// key store is: the thing an operator does when something has gone
// wrong is read it.
//
// Retention is by age and by total size, whichever binds first, and the
// hub enforces it rather than an external cron job. Salt's local_cache
// growing without bound is a common cause of a full disk on a master, // lexicon:allow
// and this will not do that.
type Cache struct {
	dir string
	// Retention is the maximum age of a job's records. Zero keeps them
	// for ever, which is a choice an operator can make and not a
	// default.
	Retention time.Duration
	// MaxBytes is the ceiling on the whole store.
	MaxBytes int64
	Now      func() time.Time

	// mu serialises Update against Update, per job.
	//
	// A job record is read, changed and written back by several of the
	// hub's goroutines at once, and the write is a whole-file replace.
	// Two of them interleaving lose one of the two changes -- see
	// Update, which is what to use instead of Get and Put for anything
	// that changes a record that already exists.
	mu    sync.Mutex
	locks map[ID]*jobLock

	// idxMu guards idx: per job, which targets have answered. See
	// returnIndex and File.
	idxMu sync.Mutex
	idx   map[ID]*returnIndex
	// maxIndexed overrides maxIndexedJobs, for a test that would
	// otherwise write hundreds of jobs to reach it.
	maxIndexed int
}

// jobLock is one job's mutex and how many callers hold or wait for it,
// so that the last one out can remove it.
type jobLock struct {
	mu    sync.Mutex
	users int
}

// ErrNoJob is returned for a jid the hub has no record of.
var ErrNoJob = errors.New("no such job")

// ErrNotTargeted is AddReturn refusing a return from a node the job was
// never sent to.
var ErrNotTargeted = errors.New("the job was not sent to this node")

// OpenCache prepares the store.
func OpenCache(dir string) (*Cache, error) {
	if dir == "" {
		return nil, fmt.Errorf("the job cache needs a directory")
	}
	if err := fileperm.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the job cache: %w", err)
	}
	return &Cache{dir: dir}, nil
}

func (c *Cache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Dir is where the cache lives, for a message that names it.
func (c *Cache) Dir() string { return c.dir }

// jobDir is the segment and job directory for a jid, refusing anything
// that is not a jid: this becomes a path.
func (c *Cache) jobDir(id ID) (string, error) {
	if !id.Valid() {
		return "", fmt.Errorf("%q is not a job identifier", id)
	}
	return filepath.Join(c.dir, id.Day(), string(id)), nil
}

// ErrForeignRecord is returned for a record whose schema this build
// does not know.
//
// It means a newer hub wrote it, which happens after a rollback: the
// binary went back and the records did not. Reading one is fine and
// stays fine -- `jobs list` on a rolled-back hub should keep working --
// and *writing* it is refused, because a write round-trips the record
// through this build's struct and drops every field the struct does not
// have. Silently. Ten keys in and eight out, measured.
//
// Refusing is this project's answer everywhere else it has faced the
// same choice: the pruned event-bus offset, the snap version that snapd
// will not hold, the pf anchor nothing references. Truncating a record
// and reporting success is the one option that leaves nobody able to
// find out.
var ErrForeignRecord = errors.New("this record was written by a newer halostat")

// ForeignRecordError says which record and which schema.
type ForeignRecordError struct {
	JID    ID
	Schema string
	Known  string
}

func (e *ForeignRecordError) Error() string {
	return fmt.Sprintf(
		"the record for %s has schema %q and this build writes %q: it was written by a "+
			"newer halostat, and writing it back would silently drop every field this "+
			"build does not know. It can still be read. Run the version that wrote it, "+
			"or move the record aside",
		e.JID, e.Schema, e.Known)
}

func (e *ForeignRecordError) Is(target error) bool { return target == ErrForeignRecord }

// checkSchema decides whether this build may write a record.
//
// An empty schema is a record written before the field existed, which is
// this build's own shape: it is accepted and stamped. Anything else that
// is not this build's is refused.
func checkSchema(j *Job) error {
	switch j.Schema {
	case "", JobSchema, SignedJobSchema, ShardedJobSchema:
		return nil
	default:
		return &ForeignRecordError{JID: j.JID, Schema: j.Schema, Known: SchemaFor(j)}
	}
}

// Put writes a job's record. SPEC 9.1 step 4: this happens before
// delivery, with the resolved node set, so that a missing return is
// detectable rather than invisible.
//
// It refuses a record whose schema this build does not know rather than
// truncating it. See ErrForeignRecord.
func (c *Cache) Put(j *Job) error {
	if err := checkSchema(j); err != nil {
		return err
	}
	// The lowest schema that can represent it, so that a record an older
	// build could write back faithfully stays writable by one. See
	// SchemaFor.
	j.Schema = SchemaFor(j)
	dir, err := c.jobDir(j.JID)
	if err != nil {
		return err
	}
	// No returns/: this build files a job's returns in its log
	// (returnLogName), and a directory made for every job and never used
	// is one more name to create on a filesystem where creating names is
	// the cost (DIVERGENCE 5.769).
	if err := fileperm.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating the record for %s: %w", j.JID, err)
	}
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding the record for %s: %w", j.JID, err)
	}
	if err := writeAtomic(filepath.Join(dir, "job.json"), append(raw, '\n'), 0o600); err != nil {
		return err
	}
	c.refreshIndex(j)
	return nil
}

// Update changes a job's record without losing a concurrent change.
//
// `Get`, change the value, `Put` is the obvious way to edit a record and
// it is wrong here, because `Put` replaces the whole file. Two of the
// hub's goroutines doing it at once keep one change and discard the
// other, and the one discarded is whichever finished reading first.
//
// That is not hypothetical. A node reconnecting is given the jobs it
// missed by one goroutine, which then clears the node from the job's
// spool; the return the node sends back arrives on another, which marks
// the job complete. Both read the record, both write it. When the
// second read happened before the first write, the spool entry came
// back from the dead and **the node was sent the job again on its next
// reconnection** -- a second run of an instruction an operator issued
// once. CI caught it as an intermittent failure of
// `TestAQueuedJobWaitsForTheNodeToReturn`; DIVERGENCE 4.11 has the
// account.
//
// `mutate` is called with the record as it is on disk, inside the lock,
// and may be called only once. It must change the record it is given
// rather than a copy taken earlier -- that is the whole point. Return a
// non-nil error to abandon the update and write nothing.
//
// What this does not do is make the cache safe for two *processes*. One
// hub owns its job directory; two would need a lock on the file, and
// nothing in SPEC asks for that.
func (c *Cache) Update(id ID, mutate func(*Job) error) (*Job, error) {
	unlock := c.lock(id)
	defer unlock()

	j, err := c.Get(id)
	if err != nil {
		return nil, err
	}
	// Before the mutator runs, not after. A caller that has already
	// been handed the record and had its change refused has no way to
	// tell whether anything happened, and a mutator with a side effect
	// would have had it.
	if err := checkSchema(j); err != nil {
		return nil, err
	}
	if err := mutate(j); err != nil {
		return nil, err
	}
	if err := c.Put(j); err != nil {
		return nil, err
	}
	return j, nil
}

// lock takes the mutex for one job and returns the release.
//
// Per job rather than one for the store: the hub delivers to many jobs
// at once and a single lock would serialise a busy hub's whole
// bookkeeping behind whichever record was slowest to write.
//
// The entry is removed when the last caller holding or waiting for it
// lets go. It was kept for ever, one for every job the hub had updated
// since it started, for a hub whose uptime is measured in months. The
// count is taken under the store's mutex before waiting on the job's,
// so an entry somebody is queued on is never removed from under them,
// and the next caller for that job finds the same mutex rather than a
// fresh one that would let two of them in at once.
func (c *Cache) lock(id ID) func() {
	c.mu.Lock()
	if c.locks == nil {
		c.locks = map[ID]*jobLock{}
	}
	l, ok := c.locks[id]
	if !ok {
		l = &jobLock{}
		c.locks[id] = l
	}
	l.users++
	c.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		c.mu.Lock()
		l.users--
		if l.users == 0 {
			delete(c.locks, id)
		}
		c.mu.Unlock()
	}
}

// Get reads a job's record.
func (c *Cache) Get(id ID) (*Job, error) {
	dir, err := c.jobDir(id)
	if err != nil {
		return nil, err
	}
	raw, err := atomicfile.Read(filepath.Join(dir, "job.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", id, ErrNoJob)
	}
	if err != nil {
		return nil, fmt.Errorf("reading the record for %s: %w", id, err)
	}
	var j Job
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("the record for %s is not readable: %w", id, err)
	}
	return &j, nil
}

// AddReturn files one node's answer.
//
// It is idempotent by (jid, node, chunk), per SPEC 6.2: a node that
// retries because it lost the acknowledgement must not produce two
// returns, and a hub that counted them twice would report a job
// complete that is not.
//
// **Only from a node the job was sent to** (issue 321, M-12). This
// checked only that the job existed, so any enrolled node could file a
// return under its own name for any job whose identifier it guessed --
// they are timestamps -- and it was stored, emitted as
// `halostat/job/<jid>/ret/<node>` and, for a state run,
// `halostat/state/<jid>/<node>/ok`, which is what a reactor watches. And
// a synchronous run through the API could finish on it. A relay's
// return names the node it ran on, which has to be a target too.
//
// **Chunk 0 only.** SPEC 6.5 describes a node paginating a return over
// 16 MiB by chunk, and no node does: nothing in this tree sets Chunk.
// What a caller-chosen chunk did do was let one node write a file per
// number against any job, which is half of M-13. A pagination that is
// built will say what it needs here.
//
// A wrapper over File, which also says what the filing learned about the
// job; the hub's return handler uses that.
func (c *Cache) AddReturn(r *Return) (bool, error) {
	f, err := c.File(r)
	return f.Fresh, err
}

// returnFile names a return's file, and refuses a node identity that
// would escape the directory.
func returnFile(nodeID string, chunk int) string {
	if nodeID == "" || strings.ContainsAny(nodeID, "/\\") || strings.Contains(nodeID, "..") {
		return ""
	}
	if chunk == 0 {
		return nodeID + ".json"
	}
	return fmt.Sprintf("%s.%d.json", nodeID, chunk)
}

// Returns reads every answer filed against a job, in node order: those in
// its return log, and those an earlier build filed as files.
//
// One a node. A node's return is appended once (File waits out a retry
// that races the first copy, and refuses one that follows it), but a
// write whose sync failed is cut back only on a best-effort truncate, so
// the first record for a node is the one counted, as the index counts it.
func (c *Cache) Returns(id ID) ([]*Return, error) {
	dir, err := c.jobDir(id)
	if err != nil {
		return nil, err
	}
	logged, _, _, err := readReturnLog(filepath.Join(dir, returnLogName))
	if err != nil {
		return nil, err
	}
	files, err := returnFiles(filepath.Join(dir, "returns"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("reading the returns for %s: %w", id, err)
	}
	type key struct {
		node  string
		chunk int
	}
	seen := make(map[key]bool, len(logged)+len(files))
	var out []*Return
	for _, r := range logged {
		k := key{r.NodeID, r.Chunk}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	for _, name := range files {
		raw, err := atomicfile.Read(filepath.Join(dir, "returns", name))
		if err != nil {
			return nil, fmt.Errorf("reading the returns for %s: %w", id, err)
		}
		var r Return
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("the return at %s is not readable: %w", name, err)
		}
		if k := (key{r.NodeID, r.Chunk}); !seen[k] {
			seen[k] = true
			out = append(out, &r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NodeID == out[j].NodeID {
			return out[i].Chunk < out[j].Chunk
		}
		return out[i].NodeID < out[j].NodeID
	})
	return out, nil
}

// Missing lists the nodes a job was dispatched to that have not
// returned. It is the question `halostat-hub jobs missing` asks, and the
// reason the node set is recorded before delivery.
func (c *Cache) Missing(id ID) ([]string, error) {
	j, err := c.Get(id)
	if err != nil {
		return nil, err
	}
	returns, err := c.Returns(id)
	if err != nil {
		return nil, err
	}
	answered := make(map[string]bool, len(returns))
	for _, r := range returns {
		answered[r.NodeID] = true
	}
	var missing []string
	for _, node := range j.Nodes {
		if !answered[node] {
			missing = append(missing, node)
		}
	}
	sort.Strings(missing)
	return missing, nil
}

// List returns the most recent jobs, newest first.
func (c *Cache) List(limit int) ([]*Job, error) {
	var out []*Job
	err := c.walk(func(id ID) (bool, error) {
		j, err := c.Get(id)
		if errors.Is(err, ErrNoJob) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		out = append(out, j)
		return limit > 0 && len(out) >= limit, nil
	})
	return out, err
}

// walk calls fn with every job's ID, newest day first and newest job within
// it, until fn says stop or fails. List, Summaries and EachQueued all walk
// with it, so that what one finds the others do.
func (c *Cache) walk(fn func(id ID) (stop bool, err error)) error {
	days, err := os.ReadDir(c.dir)
	if err != nil {
		return fmt.Errorf("reading the job cache at %s: %w", c.dir, err)
	}
	var names []string
	for _, d := range days {
		if d.IsDir() {
			names = append(names, d.Name())
		}
	}
	// Newest day first, and newest job within it: the answer to "what
	// just happened" should not need paging.
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for _, day := range names {
		jobs, err := os.ReadDir(filepath.Join(c.dir, day))
		if err != nil {
			return err
		}
		var ids []string
		for _, e := range jobs {
			if e.IsDir() {
				ids = append(ids, e.Name())
			}
		}
		sort.Sort(sort.Reverse(sort.StringSlice(ids)))
		for _, id := range ids {
			stop, err := fn(ID(id))
			if err != nil || stop {
				return err
			}
		}
	}
	return nil
}

// Summary is the part of a job's record that a scan of the whole store needs:
// everything but the lists with a name per node in them (nodes, delivered,
// queued), which are most of a large job's record and which no scan reads.
type Summary struct {
	JID       ID        `json:"jid"`
	Fun       string    `json:"fun"`
	Target    string    `json:"target,omitempty"`
	Submitter string    `json:"submitter,omitempty"`
	State     State     `json:"state,omitempty"`
	Offline   Offline   `json:"offline,omitempty"`
	Expires   time.Time `json:"expires"`
}

// Expired is Job.Expired for a summary.
func (s *Summary) Expired(now time.Time) bool {
	return !s.Expires.IsZero() && now.After(s.Expires)
}

// Summaries calls fn with the summary of each job, newest first, until fn
// says stop or limit have been read (0 for every job), as List would find
// them.
//
// **Why not List.** List decodes every record whole and holds them all
// until it returns, and three things a hub does at every start walked the
// store with it: the queue index (seed), the warning about batches left
// batching, and closing runner calls a restart orphaned. On FreeBSD, with
// 200 records of a 25,000-node estate (238 MB of job.json), the three
// allocated about 3.4 GB between them in the first seconds after a start
// and the hub held about 0.8 GB from then on, of which the node lists were
// most (DIVERGENCE 5.808.16). encoding/json skips the fields a struct does
// not name without building them, so a summary costs the record's bytes
// while it is read, and nothing after.
func (c *Cache) Summaries(limit int, fn func(*Summary) (stop bool)) error {
	n := 0
	return c.walk(func(id ID) (bool, error) {
		var s Summary
		found, err := c.readPart(id, &s)
		if err != nil || !found {
			return false, err
		}
		n++
		return fn(&s) || (limit > 0 && n >= limit), nil
	})
}

// queuedOnly is the part of a record EachQueued reads.
type queuedOnly struct {
	JID     ID       `json:"jid"`
	Offline Offline  `json:"offline,omitempty"`
	Queued  []string `json:"queued,omitempty"`
}

// EachQueued calls fn for every job with the queue policy that still has
// nodes queued, with its ID as its record gives it and those nodes, a
// record at a time; see Summaries for why not List. It is what the hub's
// queue index is filled from, when the first node or relay connects after a
// start (DIVERGENCE 5.808.8, 5.808.16).
func (c *Cache) EachQueued(fn func(id ID, queued []string)) error {
	return c.walk(func(id ID) (bool, error) {
		var j queuedOnly
		found, err := c.readPart(id, &j)
		if err != nil || !found {
			return false, err
		}
		if j.Offline == Queue && len(j.Queued) > 0 {
			fn(j.JID, j.Queued)
		}
		return false, nil
	})
}

// readPart decodes the fields of a job's record that v names, and reports
// false for a job with no record, which List skips too. A record that cannot
// be read is an error, as it is for Get, so that a scan fails rather than
// answering short of a job.
func (c *Cache) readPart(id ID, v any) (bool, error) {
	dir, err := c.jobDir(id)
	if err != nil {
		return false, err
	}
	raw, err := atomicfile.Read(filepath.Join(dir, "job.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading the record for %s: %w", id, err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return false, fmt.Errorf("the record for %s is not readable: %w", id, err)
	}
	return true, nil
}

// Prune enforces retention: by age first, because an old record is the
// one an operator is least likely to want, and then by total size until
// the store is under its ceiling.
func (c *Cache) Prune() (int, error) {
	removed := 0
	now := c.now()

	type segment struct {
		path  string
		id    ID
		at    time.Time
		bytes int64
	}
	var segments []segment
	var total int64

	days, err := os.ReadDir(c.dir)
	if err != nil {
		return 0, fmt.Errorf("reading the job cache at %s: %w", c.dir, err)
	}
	for _, day := range days {
		if !day.IsDir() {
			continue
		}
		jobs, err := os.ReadDir(filepath.Join(c.dir, day.Name()))
		if err != nil {
			return removed, err
		}
		for _, e := range jobs {
			if !e.IsDir() {
				continue
			}
			id := ID(e.Name())
			at, err := id.Time()
			if err != nil {
				continue
			}
			path := filepath.Join(c.dir, day.Name(), e.Name())
			size, err := dirSize(path)
			if err != nil {
				return removed, err
			}
			if c.Retention > 0 && now.Sub(at) > c.Retention {
				if err := os.RemoveAll(path); err != nil {
					return removed, err
				}
				c.forgetIndex(id)
				removed++
				continue
			}
			segments = append(segments, segment{path: path, id: id, at: at, bytes: size})
			total += size
		}
	}

	if c.MaxBytes > 0 && total > c.MaxBytes {
		sort.Slice(segments, func(i, j int) bool { return segments[i].at.Before(segments[j].at) })
		for _, s := range segments {
			if total <= c.MaxBytes {
				break
			}
			if err := os.RemoveAll(s.path); err != nil {
				return removed, err
			}
			c.forgetIndex(s.id)
			total -= s.bytes
			removed++
		}
	}

	// An empty day directory left behind reads as a day with jobs in
	// it until you look.
	for _, day := range days {
		if !day.IsDir() {
			continue
		}
		path := filepath.Join(c.dir, day.Name())
		if entries, err := os.ReadDir(path); err == nil && len(entries) == 0 {
			os.Remove(path)
		}
	}
	return removed, nil
}

func dirSize(path string) (int64, error) {
	var total int64
	err := filepath.Walk(path, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total, err
}

// writeAtomic writes through a temporary file in the same directory.
//
// The idiom is one package rather than six copies of it, because all six
// were wrong on Windows in the same way: see internal/atomicfile.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	return atomicfile.Write(path, data, mode)
}
