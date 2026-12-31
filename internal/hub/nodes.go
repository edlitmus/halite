package hub

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/target"
	"github.com/halostat/halostat/internal/value"
)

// NodeData is what the hub remembers about a node between connections:
// the grains it reported and when.
//
// Kept on disk so that targeting works immediately after a hub restart
// rather than only for nodes that have reconnected since. SPEC 8.3
// calls this the node data cache and requires that stale entries be
// annotated rather than hidden -- a job that silently misses half the
// fleet because the hub had forgotten it is worse than one that reports
// the doubt.
type NodeData struct {
	NodeID string `json:"node_id"`
	// Grains is the raw JSON the node sent, kept as it arrived so that
	// a 64-bit integer grain is not rounded through float64 on the way
	// to disk. SPEC 6.4.
	Grains   json.RawMessage `json:"grains,omitempty"`
	Version  string          `json:"version,omitempty"`
	LastSeen time.Time       `json:"last_seen"`
}

// errNoNodeCache marks a hub running without one. Targeting on a node
// ID still works; targeting on a grain matches nothing, which is the
// honest answer when nothing has been cached.
var errNoNodeCache = errors.New("this hub has no node data cache")

// ErrUnknownNode is what Get reports for a node the cache holds nothing
// about.
//
// Absence used to be `(nil, nil)`: no data, no error. Every caller
// checks the error, and three of the four then dereferenced the nil --
// so `halostat-hub runner pillar.show_pillar node=x` panicked the hub for
// any node that had never pushed its grains, and so did `cachedNode`,
// and so did the fleet version survey for any accepted node in the same
// state. A nil pointer behind a nil error is a trap that has to be
// remembered at every call site, and this package forgot it three times
// out of four.
//
// Reporting absence as an error is the fix that cannot be forgotten:
// the callers that were wrong already check the error and are now
// right without being touched, and the two that genuinely want "no data
// is fine" say so with errors.Is.
var ErrUnknownNode = errors.New("this hub holds no data for the node")

// NodeCache is the store of node data.
type NodeCache struct {
	dir string
	// StaleAfter is grain_stale_after: how old cached grains may be
	// before a match on them is annotated.
	StaleAfter time.Duration
	Now        func() time.Time

	// memo is what Matchable has read, so that a dispatch does not read
	// and decode every node's file again. See NodeView.
	memo nodeMemo
	// reads counts node files Matchable has read, and looks the files it
	// has stat'ed, for the tests that show it does not look at them again.
	reads atomic.Int64
	looks atomic.Int64
	// margin is how long after a file's mtime it must have been read
	// for what was read to be trusted again. nodeMemoMargin, except in
	// the tests that change it to show what it is for.
	margin time.Duration

	// pending is what nodes reported that is not yet in their files, and
	// what they reported that is, while other reports are still being
	// written: see Report. writers counts the goroutines writing it, for
	// Flush, and active is the same count, read under pmu.
	pmu     sync.Mutex
	pending map[string]*nodePending
	writers sync.WaitGroup
	active  int
}

// nodePending is one node's report on its way to its file, or in it
// while other nodes' reports are still on their way (Report).
type nodePending struct {
	// data is the latest report not yet written: nil once it is in the
	// file. deleted is that Delete forgot the node after it was reported;
	// the writer then removes the file again once its write, which may
	// land after Delete's removal, is done. writing is that a writer is
	// running for this node.
	data    *NodeData
	deleted bool
	writing bool
	// entry is the report as a dispatch matches it, decoded once rather
	// than for every dispatch, and kept once data is written.
	entry *nodeEntry
	// waiters are told when a write that covers their report is done:
	// theirs, or a later one that replaced it before it was written.
	waiters []chan recordResult
}

// recordResult is what a write of a node's report came to.
type recordResult struct {
	wrote bool
	err   error
}

// nodeMemoMargin is how far behind the clock a file's mtime must be for
// what was read from it to be used again, and the directory's mtime for
// a whole dispatch to skip looking at the files. A timestamp is coarse:
// a few milliseconds on Linux, whole seconds on some filesystems. A
// write in the same tick as the mtime a read saw leaves that mtime as it
// was, and trusting the read would hide the write. The key store has
// the same margin for the same reason (keystore.listCacheMargin,
// DIVERGENCE 5.669).
const nodeMemoMargin = 2 * time.Second

// nodeMemo is what has been read from the node cache.
type nodeMemo struct {
	mu      sync.Mutex
	entries map[string]*nodeEntry
	// dirMtime and dirOK: when the directory's mtime is still dirMtime
	// and dirOK is set, every entry was checked against its file since
	// the directory last changed, and none needs looking at again.
	dirMtime time.Time
	dirOK    bool
	// gen counts the times a dispatch made dirOK true. An entry from a
	// view that began before the last of them was read against an
	// older directory, and is not stored. See NodeView.Close.
	gen uint64
}

// nodeEntry is one node's file as it was read.
type nodeEntry struct {
	mtime time.Time
	size  int64
	// solid is that the file was read nodeMemoMargin or more after its
	// mtime, so a later write would carry a later one. An entry that is
	// not solid is read again rather than trusted.
	solid    bool
	grains   *value.Map
	lastSeen time.Time
	// err is that the file would not decode: an unreadable entry, which
	// resolve skips and reports. It is kept so as not to decode it again,
	// and is never mistaken for good data.
	err error
}

// OpenNodeCache prepares the store.
func OpenNodeCache(dir string) (*NodeCache, error) {
	if dir == "" {
		return nil, fmt.Errorf("the node cache needs a directory")
	}
	if err := fileperm.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the node cache: %w", err)
	}
	// MkdirAll is satisfied by a directory that already exists, whoever
	// owns it. A cache left behind by a hand-run as root is then opened
	// without complaint by a hub running as its service account, which
	// can read nothing in it — and the symptom is every target matching
	// no node, because a node whose cached data cannot be read is
	// skipped. Checked here so it is one message at startup rather than
	// a puzzle at the first job.
	probe := filepath.Join(dir, ".writable")
	if err := fileperm.WriteFile(probe, nil, 0o600); err != nil {
		return nil, fmt.Errorf("the node cache at %s is not usable by this process: %w", dir, err)
	}
	if err := os.Remove(probe); err != nil {
		return nil, fmt.Errorf("the node cache at %s is not usable by this process: %w", dir, err)
	}
	return &NodeCache{dir: dir}, nil
}

func (c *NodeCache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *NodeCache) path(nodeID string) (string, error) {
	if c.dir == "" {
		// An empty directory would make filepath.Join produce a
		// relative path and read the working directory, which is how a
		// cache miss turns into reading whatever happens to be there.
		return "", errNoNodeCache
	}
	if err := pki.ValidateNodeID(nodeID); err != nil {
		return "", err
	}
	return filepath.Join(c.dir, nodeID+".json"), nil
}

// Record records what a node reported, unless the hub already holds the
// same report and a recent enough time for it. It says whether it wrote.
//
// **Why not always Put.** A node reports its grains every time it
// connects, before its stream is attached (subscribe), and every
// grains_refresh_interval. Put rewrites the node's file each time --
// a temporary file, a sync, a rename into cache_dir/nodes and a sync of
// that directory -- and the only thing that differed was LastSeen. A hub
// restart had 20,000 nodes do that at once, in one directory, before
// any of them counted as connected. On FreeBSD with UFS the creates and
// renames were the cost: when the first job after a start was submitted
// the hub had admitted 3,548 to 7,161 of 20,000 connected nodes, the job
// waited 65 to 85 s for an identifier, and the nodes not yet admitted
// never had it (DIVERGENCE 5.279, 5.770). On ZFS the same rewrites came
// with minutes of CPU in two runs of four. And every rewrite changes the
// directory's mtime, which is what tells a dispatch it may trust the
// node data it has already read (NodeView), so each one also cost the
// next dispatch a stat of every node.
//
// **What a skip costs.** LastSeen is when the grains were reported, and
// only staleness reads it: a match on grains older than grain_stale_after
// is annotated. So a report identical to the held one is skipped only
// while the held LastSeen is younger than half of StaleAfter (or of
// defaultRecordRefresh, when staleness is off). A node that keeps
// reporting the same grains has its time refreshed long before targeting
// would call it stale; what LastSeen loses is precision below that
// bound, which nothing reads.
//
// "Identical" is the grains as compact JSON and the version. The file
// holds the grains indented (Put), and the node sends them compact, so
// a byte comparison of the two would never match.
//
// **The read is bounded with the writes.** It is a blocking system call,
// and every node that connects makes one, so 20,000 nodes reconnecting
// made 20,000 of them at once: each holds an OS thread until it returns,
// and nothing bounded how many ran. Put was bounded by the write slots
// (atomicfile.MaxConcurrentWrites); the read Record added in front of it
// was not, and `TestHubThreadsAreBoundedUnderAStorm` ran out of threads
// in 3 of 8 runs under FIPS, and in CI (DIVERGENCE 5.775). The read takes
// a write slot of its own, released before Put takes one: Bounded's
// function must not wait for a second slot.
//
// Record waits for the write. Since DIVERGENCE 5.797 it is Report and a
// wait, so that it and a node's connection never write one node's file at
// the same time; see Report.
func (c *NodeCache) Record(data *NodeData) (bool, error) {
	r := <-c.Report(data)
	return r.wrote, r.err
}

// Report records what a node reported, as Record does, without waiting
// for the disk: the report is visible to every reader of the cache
// before Report returns, and is written to the node's file afterwards.
//
// **Why.** A node's connection (`subscribe`) records its report before
// its stream is attached, so that a job dispatched in the same second as
// the node connects does not miss its grains. It used to do that by
// writing the file, so a node was not admitted until the disk had taken
// a temporary file, a sync, a rename and a directory sync. 5.770 stopped
// rewriting an unchanged report, which covered a hub restart, but not a
// node's first connection, nor every reconnect after a hub was down for
// half of grain_stale_after: then every node writes. On FreeBSD with UFS
// and 20,000 nodes connecting for the first time, the hub had admitted
// fewer than 2,000 when all were connected, and a job sent then missed
// over 200 of them. Held in memory, the report is just as visible to a
// dispatch, and admission waits for nothing.
//
// That alone did not make the first job quick. Resolving its target
// read every written node's file, in the directory the queued writes
// were changing, and on UFS the job finished only when the last write
// had. A target that reads only IDs now reads no file (resolve); one
// that reads grains still does, and still waits. And the job's own
// record then waited for a write slot behind the node writes, which is
// what maxNodeWriters is for (DIVERGENCE 5.797).
//
// **One writer per node.** A node's reports are written by one goroutine
// at a time, in order, each a Record of the latest report (the
// comparison with the file, then Put, bounded as before). A report that
// arrives while one is being written replaces it and is written next; the
// earlier one's waiters are told when that write is done, since the file
// then holds what the node reported since. The report is dropped from
// memory only once its write is done, so a reader never finds neither --
// unless the write failed, when the node is left as a failed write always
// left it: with whatever its file held before, or no file.
//
// **Kept until the writes go quiet.** A report whose write is done stays
// in memory, as what the file now holds, until no node's write is left
// running; then every such report is dropped at once. Dropped as soon as
// its own write was done, it left a dispatch to find the node in the
// directory, and while writes are running the directory's mtime keeps
// changing, so the memo's shortcut (NodeView) is off and every such node
// costs a stat, and a read if its file changed -- in the directory a
// hundred and more writers are renaming into. On a UFS hub with 20,000
// nodes connecting for the first time, a grain target sent 40 s after the
// first job took 10.5 to 12.7 s, and goroutine dumps found its handler in
// those stats and opens (DIVERGENCE 5.797.3, 5.797.5). Kept, a node the
// hub wrote itself is answered from memory for as long as the writes run.
//
// What that costs is a file changed by hand while the hub was writing the
// same node's report: the change is not seen until the writes go quiet,
// when the report is dropped and the next dispatch looks at the file as it
// always did. A file the hub is not writing is looked at as before. Quiet
// comes between any two writes on an estate that is not reconnecting en
// masse, since a write takes milliseconds.
//
// **What it does not do** is make the report durable before the node is
// admitted. A hub that stops in between keeps the file as it was; Flush
// waits for the writes when a hub stops in order, and a node reports
// again when it reconnects to the restarted hub.
func (c *NodeCache) Report(data *NodeData) <-chan recordResult {
	done := make(chan recordResult, 1)
	if _, err := c.path(data.NodeID); err != nil {
		done <- recordResult{err: err}
		return done
	}
	c.pmu.Lock()
	if c.pending == nil {
		c.pending = map[string]*nodePending{}
	}
	e := c.pending[data.NodeID]
	if e == nil {
		e = &nodePending{}
		c.pending[data.NodeID] = e
	}
	e.data, e.deleted, e.entry = data, false, nil
	e.waiters = append(e.waiters, done)
	start := !e.writing
	if start {
		e.writing = true
		c.active++
		c.writers.Add(1)
	}
	c.pmu.Unlock()
	if start {
		go c.writePending(data.NodeID, e)
	}
	return done
}

// writePending writes a node's reports until none is left unwritten.
func (c *NodeCache) writePending(nodeID string, e *nodePending) {
	defer c.writers.Done()
	defer c.wrote()
	for {
		c.pmu.Lock()
		if e.deleted {
			waiters := e.waiters
			e.waiters = nil
			e.writing = false
			delete(c.pending, nodeID)
			c.pmu.Unlock()
			err := c.removeFile(nodeID)
			for _, w := range waiters {
				w <- recordResult{err: err}
			}
			return
		}
		data, waiters := e.data, e.waiters
		e.waiters = nil
		c.pmu.Unlock()

		nodeWriteSlots <- struct{}{}
		wrote, err := c.record(data)
		<-nodeWriteSlots
		result := recordResult{wrote: wrote, err: err}
		// Decoded here, outside the lock, so that what is kept once the
		// write is done is the form a dispatch uses.
		var kept *nodeEntry
		if err == nil {
			kept = pendingEntry(nodeID, data)
		}

		c.pmu.Lock()
		if e.data == data && !e.deleted {
			e.writing = false
			if err != nil {
				delete(c.pending, nodeID)
			} else {
				// In the file now; kept until the writes go quiet (Report).
				e.data, e.entry = nil, kept
			}
			c.pmu.Unlock()
			for _, w := range waiters {
				w <- result
			}
			return
		}
		c.pmu.Unlock()
		// A later report, or a Delete, arrived during the write; its turn
		// is next, and these waiters' report is covered by it.
		for _, w := range waiters {
			w <- result
		}
	}
}

// wrote is a writer's end: the last one to end drops every report that
// is already in its file, since nothing is being written any more and the
// directory can be trusted to say what changed (Report).
func (c *NodeCache) wrote() {
	c.pmu.Lock()
	defer c.pmu.Unlock()
	c.active--
	if c.active > 0 {
		return
	}
	for id, e := range c.pending {
		if !e.writing {
			delete(c.pending, id)
		}
	}
}

// maxNodeWriters is how many node reports are written at once: half of
// the process's write slots (atomicfile.MaxConcurrentWrites).
//
// Every write with an fsync in the hub takes one of those slots, and a
// writer waits in line for one. When 20,000 nodes connected to a UFS hub
// for the first time, some 13,000 node writes were queued for them, and
// the first job's own record -- `deliver` writing the job, before the
// submit returns -- waited at the back of that line: in goroutine dumps
// 50 and 80 s into the run, the submit was in atomicfile.Bounded under
// job.Cache.Update both times, and the job took 76 to 105 s, finishing
// when the node writes did (DIVERGENCE 5.797). Before Report, a node
// waited for its own write to be admitted, so that line was the price of
// admission; now nothing waits on a node's write but Flush, and the
// writes that somebody is waiting for -- a job's record, a return, which
// is acknowledged only once it is on disk -- should not stand behind it.
//
// So node writes take a slot of this smaller pool first, and hold it
// across the comparison and the write. At most half the process's slots
// are ever theirs, and a write of anything else finds one free, or waits
// only for writes of its own kind. The rest of the node writes wait here,
// where they hold no thread: a goroutine blocked on a channel is not in
// the kernel. Half rather than fewer because the node writes are the
// bulk of the disk's work at such a start, and every slot taken from them
// lengthens the time until the last one lands.
const maxNodeWriters = atomicfile.MaxConcurrentWrites / 2

var nodeWriteSlots = make(chan struct{}, maxNodeWriters)

// Flush waits until every report is in its file.
func (c *NodeCache) Flush() { c.writers.Wait() }

// pendingFor is a node's report that is not yet in its file, if any.
// forgotten is that the node was deleted since it reported. A report
// already written is not one: Get reads it from the file.
func (c *NodeCache) pendingFor(nodeID string) (data *NodeData, forgotten, ok bool) {
	c.pmu.Lock()
	defer c.pmu.Unlock()
	e := c.pending[nodeID]
	if e == nil {
		return nil, false, false
	}
	if e.deleted {
		return nil, true, true
	}
	if e.data == nil {
		return nil, false, false
	}
	copied := *e.data
	return &copied, false, true
}

// heldEntry is a node's report as a dispatch matches it, whether or not
// it is in its file yet, while the hub holds it (Report). It is decoded
// once per report, not once per dispatch.
func (c *NodeCache) heldEntry(nodeID string) (entry *nodeEntry, forgotten, ok bool) {
	c.pmu.Lock()
	e := c.pending[nodeID]
	if e == nil {
		c.pmu.Unlock()
		return nil, false, false
	}
	if e.deleted {
		c.pmu.Unlock()
		return nil, true, true
	}
	if e.entry != nil {
		entry = e.entry
		c.pmu.Unlock()
		return entry, false, true
	}
	data := e.data
	c.pmu.Unlock()
	entry = pendingEntry(nodeID, data)
	c.pmu.Lock()
	if c.pending[nodeID] == e && e.data == data && e.entry == nil {
		e.entry = entry
	}
	c.pmu.Unlock()
	return entry, false, true
}

// record is Record as it was before Report: compare with the node's file,
// and write when the report differs or the held time is old enough.
func (c *NodeCache) record(data *NodeData) (bool, error) {
	var old *NodeData
	var err error
	_ = atomicfile.Bounded(func() error {
		old, err = c.getFile(data.NodeID)
		return nil
	})
	if err == nil &&
		old.Version == data.Version &&
		sameJSON(old.Grains, data.Grains) &&
		data.LastSeen.Sub(old.LastSeen) < c.recordRefresh() {
		return false, nil
	}
	if err := c.Put(data); err != nil {
		return false, err
	}
	return true, nil
}

// defaultRecordRefresh bounds how stale LastSeen may be left by Record
// when grain_stale_after is off. Half an hour is the node's default
// grains_refresh_interval.
const defaultRecordRefresh = 30 * time.Minute

// recordRefresh is how old a held LastSeen may be and still not be
// rewritten for an identical report: half of StaleAfter.
func (c *NodeCache) recordRefresh() time.Duration {
	if c.StaleAfter > 0 {
		return c.StaleAfter / 2
	}
	return defaultRecordRefresh
}

// sameJSON says whether a and b are the same JSON text once insignificant
// whitespace is removed. Two empty values are the same; anything that
// does not compact is not.
func sameJSON(a, b json.RawMessage) bool {
	if len(a) == 0 || len(b) == 0 {
		return len(a) == len(b)
	}
	var ca, cb bytes.Buffer
	if json.Compact(&ca, a) != nil || json.Compact(&cb, b) != nil {
		return false
	}
	return bytes.Equal(ca.Bytes(), cb.Bytes())
}

// Put records what a node reported, unconditionally. Record is what the
// paths a node reports through use.
func (c *NodeCache) Put(data *NodeData) error {
	path, err := c.path(data.NodeID)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding the node data for %s: %w", data.NodeID, err)
	}
	return writeNodeFile(path, append(raw, '\n'), 0o600)
}

// Get reads one node's data.
//
// A report not yet written (Report) is what it answers with, ahead of
// the file.
func (c *NodeCache) Get(nodeID string) (*NodeData, error) {
	if _, err := c.path(nodeID); err != nil {
		return nil, err
	}
	if data, forgotten, ok := c.pendingFor(nodeID); ok {
		if forgotten {
			return nil, fmt.Errorf("%s: %w; it has to have connected and pushed its grains first",
				nodeID, ErrUnknownNode)
		}
		return data, nil
	}
	return c.getFile(nodeID)
}

// getFile reads one node's file, whatever is pending for it.
func (c *NodeCache) getFile(nodeID string) (*NodeData, error) {
	path, err := c.path(nodeID)
	if err != nil {
		return nil, err
	}
	raw, err := atomicfile.Read(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w; it has to have connected and pushed its grains first",
			nodeID, ErrUnknownNode)
	}
	if err != nil {
		return nil, fmt.Errorf("reading the node data for %s: %w", nodeID, err)
	}
	var data NodeData
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, &nodeDecodeError{fmt.Errorf("the node data for %s is not readable: %w", nodeID, err)}
	}
	return &data, nil
}

// nodeDecodeError is a node's file that was read and would not decode,
// as against one that could not be read. NodeView keeps the first and
// not the second.
type nodeDecodeError struct{ err error }

func (e *nodeDecodeError) Error() string { return e.err.Error() }
func (e *nodeDecodeError) Unwrap() error { return e.err }

// Delete forgets a node, for one that has been removed from the estate.
//
// A report still being written is forgotten too: its writer removes the
// file again once its write is done, so the write cannot bring the node
// back after this has returned.
func (c *NodeCache) Delete(nodeID string) error {
	if _, err := c.path(nodeID); err != nil {
		return err
	}
	c.pmu.Lock()
	if e := c.pending[nodeID]; e != nil {
		e.deleted = true
	}
	c.pmu.Unlock()
	return c.removeFile(nodeID)
}

// removeFile removes a node's file.
func (c *NodeCache) removeFile(nodeID string) error {
	path, err := c.path(nodeID)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("forgetting %s: %w", nodeID, err)
	}
	return nil
}

// Matchable builds the value a target expression is evaluated against.
//
// A node with no cached grains still matches on its ID, because a glob
// or a list target needs nothing else, and refusing to consider it
// would mean a freshly enrolled node silently missing from every job
// until it happened to connect.
//
// The Pillar it returns is always empty: the cache holds grains, and a
// node's pillar exists only when the hub compiles it. A caller that has
// to honour `-I` or `-J` installs a loader, as Server.resolve does
// through targetPillar; one that does not gets a pillar target that
// matches nothing and a `not I@...` that matches everything.
//
// It goes through a NodeView of its own. A caller that asks for many
// nodes at once, as resolve does for every dispatch, should open one
// view for all of them, which is what saves the reading.
func (c *NodeCache) Matchable(nodeID string) (target.Node, error) {
	return c.View().Matchable(nodeID)
}

// NodeView is one look at the node cache, for one dispatch.
//
// resolve evaluates a target against every targetable node, and every
// node's file used to be read and decoded for every job: a few thousand
// reads per dispatch, even for a target that names one node by its ID.
// A reaction that dispatched a job took 0.1 to 0.5 seconds on a hub of
// 8,000 nodes, nearly all of it here (DIVERGENCE 5.670).
//
// A view keeps what it reads in the cache's memo and uses it again:
//
//   - When the directory's mtime has not changed since a view checked
//     every entry (dirOK), a node's entry is used without looking at its
//     file at all. Every write to the cache changes the directory: Put
//     writes a new file beside the old one and renames it over, and
//     Delete removes it.
//   - When it has changed, each node's file is looked at (a stat), and
//     read and decoded again only when its mtime or size is not the one
//     the entry was read at. A busy estate, whose nodes connect and push
//     grains all the time, changes the directory constantly; this is
//     what it pays.
//
// An entry is trusted only when its file was read nodeMemoMargin after
// its mtime (solid), and the directory skipped only when it was looked
// at that long after its mtime, so that a write in the same timestamp
// tick is not hidden. A file that would not decode is kept as such and
// skipped by resolve exactly as before; one that could not be read at
// all is not kept, and is tried again next time.
type NodeView struct {
	c        *NodeCache
	fast     bool
	ok       bool
	dirMtime time.Time
	started  time.Time
	gen      uint64
	seen     map[string]bool
}

// View opens a view. Close it when the dispatch has looked at every
// node, so that the next can skip the files.
func (c *NodeCache) View() *NodeView {
	v := &NodeView{c: c, started: time.Now(), seen: map[string]bool{}}
	if c.dir == "" {
		return v
	}
	info, err := os.Stat(c.dir)
	if err != nil {
		return v
	}
	v.ok, v.dirMtime = true, info.ModTime()
	c.memo.mu.Lock()
	v.gen = c.memo.gen
	v.fast = c.memo.dirOK && c.memo.dirMtime.Equal(v.dirMtime)
	c.memo.mu.Unlock()
	return v
}

func (c *NodeCache) memoMargin() time.Duration {
	if c.margin != 0 {
		return c.margin
	}
	return nodeMemoMargin
}

// Matchable is NodeCache.Matchable, through this view.
func (v *NodeView) Matchable(nodeID string) (target.Node, error) {
	c := v.c
	n := target.Node{ID: nodeID, Grains: idGrains(nodeID), Pillar: value.NewMap(0)}
	path, err := c.path(nodeID)
	// A node the hub holds nothing about still matches on its own ID,
	// and so does every node when the hub has no cache at all. Both are
	// "no grains to match on" rather than a failure: SPEC 8.2's ID
	// matching does not depend on a node having connected.
	if errors.Is(err, errNoNodeCache) {
		return n, nil
	}
	if err != nil {
		return n, err
	}
	// A report the hub holds -- not yet in its file, or in it while other
	// writes run (Report) -- is answered from memory, and the node is not
	// counted as seen: what the memo holds for it was not checked against
	// the file, which the write is changing or has changed, so Close must
	// drop it rather than trust it.
	if entry, forgotten, ok := c.heldEntry(nodeID); ok {
		if forgotten {
			return n, nil
		}
		return v.from(n, nodeID, entry)
	}
	v.seen[nodeID] = true

	c.memo.mu.Lock()
	e := c.memo.entries[nodeID]
	c.memo.mu.Unlock()
	if v.fast && e != nil && e.solid {
		return v.from(n, nodeID, e)
	}
	c.looks.Add(1)
	info, statErr := os.Stat(path)
	if errors.Is(statErr, fs.ErrNotExist) {
		c.memo.mu.Lock()
		delete(c.memo.entries, nodeID)
		c.memo.mu.Unlock()
		return n, nil
	}
	if statErr == nil && e != nil && e.solid && e.mtime.Equal(info.ModTime()) && e.size == info.Size() {
		return v.from(n, nodeID, e)
	}

	readAt := time.Now()
	c.reads.Add(1)
	data, err := c.getFile(nodeID)
	if errors.Is(err, ErrUnknownNode) {
		return n, nil
	}
	var decodeErr *nodeDecodeError
	if err != nil && !errors.As(err, &decodeErr) {
		// Not read at all: permissions, say. Not kept, so that putting
		// it right is seen at once rather than at the next write.
		return n, err
	}
	fresh := &nodeEntry{err: err}
	if statErr == nil {
		fresh.mtime, fresh.size = info.ModTime(), info.Size()
		fresh.solid = readAt.Sub(info.ModTime()) >= c.memoMargin()
	}
	if err == nil {
		fresh.lastSeen = data.LastSeen
		fresh.grains, fresh.err = matchableGrains(nodeID, data.Grains)
	}
	if statErr == nil {
		v.store(nodeID, fresh)
	}
	return v.from(n, nodeID, fresh)
}

// pendingEntry is a report not yet written, as the memo would hold it.
func pendingEntry(nodeID string, data *NodeData) *nodeEntry {
	e := &nodeEntry{lastSeen: data.LastSeen}
	e.grains, e.err = matchableGrains(nodeID, data.Grains)
	return e
}

// matchableGrains decodes the grains a node reported into what a target
// expression is matched against: the node's own report, except that `id`
// is the node's ID -- the name its certificate gave the cache entry --
// and not whatever the report said.
//
// A node chooses its grains, and SPEC 8 matches job targets on them
// knowing that: any node can claim `role:db`. `id` is the one grain the
// hub does not have to take a node's word for, and it did. A node that
// reported `id: db1` was matched by `G@id:db1` and sent db1's jobs,
// through the connection or a grain refresh alike, and a mine entry
// whose `allow_tgt` was `G@id:db1` was read by it. 5.816 fixed the same
// thing for pillar; this is the job and mine side. DIVERGENCE 5.817.
//
// Here, at the decode, and not where a target is evaluated: the memo
// keeps what this returns, so the binding is paid once per file read
// rather than once per node per dispatch, which at fleet size is the
// cost 5.670 took out. And not at the write, because the cache
// keeps the report as the node sent it (SPEC 6.4: a 64-bit grain must
// not round through float64), and `cache.grains` shows an operator that
// report, claim and all.
//
// A report that is not a mapping, or is empty, still yields `id`, as a
// node with no report at all does (idGrains): `G@id:x` matches node x
// whether or not it has reported yet, the way `x` does.
func matchableGrains(nodeID string, raw json.RawMessage) (*value.Map, error) {
	grains := value.NewMap(1)
	if len(raw) > 0 {
		decoded, err := value.DecodeJSON(raw)
		if err != nil {
			return value.NewMap(0), fmt.Errorf("the cached grains for %s are not readable: %w", nodeID, err)
		}
		if m, ok := decoded.(*value.Map); ok {
			grains = m
		}
	}
	grains.Set("id", nodeID)
	return grains, nil
}

// idGrains is what a node with no cached report is matched against.
func idGrains(nodeID string) *value.Map {
	m := value.NewMap(1)
	m.Set("id", nodeID)
	return m
}

// store keeps an entry, unless the memo already holds one read at a
// later mtime, or another view has made the directory trusted since
// this one began: either way this entry may describe a file that has
// since been replaced, and in a fast view it would not be looked at
// again.
func (v *NodeView) store(nodeID string, e *nodeEntry) {
	m := &v.c.memo
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gen != v.gen {
		return
	}
	if old := m.entries[nodeID]; old != nil && old.mtime.After(e.mtime) {
		return
	}
	if m.entries == nil {
		m.entries = map[string]*nodeEntry{}
	}
	m.entries[nodeID] = e
}

// from answers with an entry. The grains are shared between views and
// dispatches; nothing that matches a target writes to them.
func (v *NodeView) from(n target.Node, nodeID string, e *nodeEntry) (target.Node, error) {
	if e.err != nil {
		return n, e.err
	}
	n.Grains = e.grains
	c := v.c
	if c.StaleAfter > 0 && !e.lastSeen.IsZero() && c.now().Sub(e.lastSeen) > c.StaleAfter {
		n.GrainsStale = true
	}
	return n, nil
}

// Close ends a view that looked at every node a dispatch could match.
// When the directory had changed, every entry this view did not look at
// is dropped, since nothing checked it against its file, and the
// directory is marked trusted at the mtime this view saw -- if the view
// began nodeMemoMargin after it, and no other view did the same in the
// meantime.
func (v *NodeView) Close() {
	if !v.ok || v.fast {
		return
	}
	m := &v.c.memo
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gen != v.gen {
		return
	}
	for id := range m.entries {
		if !v.seen[id] {
			delete(m.entries, id)
		}
	}
	m.dirMtime = v.dirMtime
	m.dirOK = v.started.Sub(v.dirMtime) >= v.c.memoMargin()
	m.gen++
}

// Known lists every node the hub has data for, in ID order.
func (c *NodeCache) Known() ([]string, error) {
	if c.dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return nil, fmt.Errorf("reading the node cache at %s: %w", c.dir, err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		out = append(out, e.Name()[:len(e.Name())-len(".json")])
	}
	// And the reports not yet in their files: a node is known from the
	// moment it reports, not from when its write lands.
	c.pmu.Lock()
	listed := make(map[string]bool, len(out))
	for _, id := range out {
		listed[id] = true
	}
	kept := out[:0]
	for _, id := range out {
		if e := c.pending[id]; e != nil && e.deleted {
			continue
		}
		kept = append(kept, id)
	}
	out = kept
	for id, e := range c.pending {
		if !e.deleted && !listed[id] {
			out = append(out, id)
		}
	}
	c.pmu.Unlock()
	sort.Strings(out)
	return out, nil
}

// writeNodeFile is how Put writes a node's file: writeAtomic, except in
// the tests that hold a write in place to show what a reader sees while
// a report is on its way to its file (Report).
var writeNodeFile = func(path string, data []byte, mode os.FileMode) error {
	return writeAtomic(path, data, mode)
}

// writeAtomic writes through a temporary file in the same directory.
//
// The idiom is one package rather than six copies of it, because all six
// were wrong on Windows in the same way: see internal/atomicfile.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	return atomicfile.Write(path, data, mode)
}

// NodeData is what the hub recorded about one node.
//
// Exported for a relay, which reports its subordinates' grains upstream
// so that targeting works on a relayed node exactly as on a directly
// connected one.
func (s *Server) NodeData(nodeID string) (*NodeData, error) {
	return s.nodes().Get(nodeID)
}
