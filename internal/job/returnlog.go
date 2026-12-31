package job

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/fileperm"
)

// returnLogName is the file, beside job.json, that a job's returns are
// appended to: one return a line, each line a compact JSON object of the
// shape SPEC 9.4 freezes, so that `jq` reads it as it read the files.
//
// Beside job.json rather than in returns/, because nothing that can be
// put in returns/ is safe from being read as a return. A node identity
// may begin with an underscore and contain dots and hyphens, so every
// name that does not start with "." or "-" ends in ".json" for some node
// (pki.ValidateNodeID), and a dotfile is one an operator does not see.
//
// **Why a log, and not a file a return.** SPEC 9.4 has always called the
// job cache "a local append-only store"; it was built as a directory of
// files, and each return cost a create, a write, a sync, a rename and a
// sync of the directory. At 20,000 nodes that was 40,000 syncs a job,
// bound by the volume's IOPS on ext4 (6.26 s on a default gp3 volume),
// and on UFS the creates and renames themselves were the cost: 92% of a
// warm job's system-call time was rename(2), and the ping row missed at
// p95 33.5 to 40.3 s (DIVERGENCE 5.279, 2026-12-01). The log is one
// write and one sync for every return that arrives while the previous
// sync is in progress, and no file is created or renamed after the
// first. DIVERGENCE 5.769 has the account.
const returnLogName = "returns.jsonl"

// returnLog is one job's return log, with group commit: a return is
// acknowledged only once it is durable, as before, but one sync makes
// durable every return queued behind it.
//
// **The contract this keeps.** A node holds a return in memory only and
// forgets it once the hub acknowledges it (nodelink.PostReturn), so the
// hub's disk is then the only copy. append therefore returns only after
// the bytes and, for the log's first write, its name are synced. A
// design that acknowledged before the sync and synced on an interval
// was considered and refused: a crash would lose returns that every
// node had been told were filed, and nothing would say so.
//
// **How a batch forms, without a timer.** The first caller with nothing
// in flight becomes the leader and writes whatever is queued -- at first
// only its own return. Every caller that arrives while the leader is
// writing or syncing queues. When the leader's sync finishes it answers
// its batch and hands the lead to the first caller queued, which writes
// the whole queue in one write and one sync. So an idle hub pays one
// sync a return, exactly as before, and a busy one pays one a batch,
// with batches as large as the disk is slow. A timer would add its wait
// to every return on an idle hub to save nothing.
type returnLog struct {
	path string

	mu sync.Mutex
	// end is the offset just past the last whole record. Every write
	// goes there, and the file is never longer than end while nobody is
	// writing: a write that failed is cut back to it, and a torn tail
	// left by a crash is cut when the index is built. Guarded by mu.
	end int64
	// leading is whether a caller is writing a batch. Guarded by mu.
	leading bool
	// queue is the returns waiting for the next batch. Guarded by mu.
	queue []*logEntry
	// durable is whether the log's name is synced into the job's
	// directory. Read and written only by the leader, and the lead
	// passes through mu, so it needs no lock of its own.
	durable bool
}

// logEntry is one return waiting to be written, and where its answer goes.
type logEntry struct {
	data []byte
	// done carries the outcome, or the lead (logResult.lead) to the
	// entry first in the queue when the batch before it is answered. It
	// is buffered for one, so the leader never waits on it: an entry is
	// sent the lead at most once and its outcome once, and reads the
	// first before the second is sent.
	done chan logResult
}

type logResult struct {
	err  error
	lead bool
}

// syncReturnLog makes a batch durable. A variable so that a test can
// count the syncs, and fail one.
var syncReturnLog = func(f *os.File) error { return f.Sync() }

// syncJobDir syncs the directory the log was created in, so that its name
// survives a power loss. Best effort, as atomicfile's own directory sync
// is: a directory cannot be opened for reading on Windows.
var syncJobDir = func(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// append writes one record, a line ending in '\n', and returns once it is
// durable or failed.
func (l *returnLog) append(rec []byte) error {
	e := &logEntry{data: rec, done: make(chan logResult, 1)}
	l.mu.Lock()
	l.queue = append(l.queue, e)
	if l.leading {
		l.mu.Unlock()
		r := <-e.done
		if !r.lead {
			return r.err
		}
	} else {
		l.leading = true
		l.mu.Unlock()
	}
	l.commit()
	return (<-e.done).err
}

// commit writes and syncs everything queued, answers it, and passes the
// lead on. Called by the leader only, whose own entry is in the queue.
func (l *returnLog) commit() {
	l.mu.Lock()
	batch := l.queue
	l.queue = nil
	start := l.end
	l.mu.Unlock()

	size := 0
	for _, e := range batch {
		size += len(e.data)
	}
	buf := make([]byte, 0, size)
	for _, e := range batch {
		buf = append(buf, e.data...)
	}
	err := atomicfile.Bounded(func() error { return l.write(buf, start) })

	l.mu.Lock()
	if err == nil {
		l.end = start + int64(len(buf))
	}
	var next *logEntry
	if len(l.queue) > 0 {
		next = l.queue[0]
	} else {
		l.leading = false
	}
	l.mu.Unlock()

	for _, e := range batch {
		e.done <- logResult{err: err}
	}
	if next != nil {
		next.done <- logResult{lead: true}
	}
}

// write puts buf at start and syncs it. On a failure it cuts the file back
// to start, so that what is on disk past the last acknowledged record is
// never a record nobody acknowledged: the callers are told it failed, and
// their nodes will post again.
func (l *returnLog) write(buf []byte, start int64) error {
	f, err := fileperm.OpenFile(l.path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("opening the return log %s: %w", l.path, err)
	}
	defer f.Close()
	fail := func(what string, err error) error {
		_ = f.Truncate(start)
		return fmt.Errorf("%s the return log %s: %w", what, l.path, err)
	}
	if _, err := f.WriteAt(buf, start); err != nil {
		return fail("writing", err)
	}
	if err := syncReturnLog(f); err != nil {
		return fail("syncing", err)
	}
	if !l.durable {
		syncJobDir(filepath.Dir(l.path))
		l.durable = true
	}
	return nil
}

// encodeReturnRecord is r as one line of the log.
//
// Marshal escapes a newline inside a string, so the only way one could
// reach the line is raw JSON carried in the return (Return.Return) that
// was not compacted. Compact removes it; the check after is what makes
// "one return a line" a property of this function rather than of the
// encoder's version.
func encodeReturnRecord(r *Return) ([]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("encoding the return from %s: %w", r.NodeID, err)
	}
	if bytes.IndexByte(raw, '\n') >= 0 {
		var b bytes.Buffer
		if err := json.Compact(&b, raw); err != nil {
			return nil, fmt.Errorf("encoding the return from %s: %w", r.NodeID, err)
		}
		raw = b.Bytes()
	}
	if bytes.IndexByte(raw, '\n') >= 0 {
		return nil, fmt.Errorf("the return from %s does not encode as one line", r.NodeID)
	}
	return append(raw, '\n'), nil
}

// readReturnLog reads a job's log: every whole record in order, the offset
// just past the last of them, and the file's size. A missing log is no
// records and no error, which is a job nothing has answered yet or one an
// earlier build filed.
//
// **Only the tail can be torn.** Records are only ever appended, and a
// batch is acknowledged only after its sync, so a crash can leave a part
// of the last batch and nothing after it. Bytes after the last newline
// are that, or a batch still being written while this reads: neither has
// been acknowledged, and both are left out.
//
// **A whole line that does not decode is an error**, naming the file and
// the offset. It is not a crash's leftovers -- those have no newline --
// and treating it as the tail would have the index cut away every
// acknowledged return after it.
func readReturnLog(path string) (recs []*Return, end int64, size int64, err error) {
	raw, err := atomicfile.Read(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, 0, nil
	}
	if err != nil {
		return nil, 0, 0, fmt.Errorf("reading the return log %s: %w", path, err)
	}
	size = int64(len(raw))
	for {
		i := bytes.IndexByte(raw[end:], '\n')
		if i < 0 {
			return recs, end, size, nil
		}
		line := raw[end : end+int64(i)]
		var r Return
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, 0, 0, fmt.Errorf("the return log %s is not readable at offset %d: %w", path, end, err)
		}
		recs = append(recs, &r)
		end += int64(i) + 1
	}
}

// openReturnLog prepares a job's log for appending: it reads what is
// there, cuts a torn tail away so the next write starts at a record
// boundary, and says which nodes have a return in it.
func openReturnLog(dir string) (*returnLog, []*Return, error) {
	path := filepath.Join(dir, returnLogName)
	recs, end, size, err := readReturnLog(path)
	if err != nil {
		return nil, nil, err
	}
	if size > end {
		if err := os.Truncate(path, end); err != nil {
			return nil, nil, fmt.Errorf("cutting the unacknowledged tail of the return log %s: %w", path, err)
		}
	}
	// A log that exists after a restart has a name that survived it.
	l := &returnLog{path: path, end: end, durable: size > 0}
	return l, recs, nil
}
