package eventbus

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/fileperm"
)

// Bus is a segmented append-only log.
type Bus struct {
	dir string

	mu      sync.Mutex
	current *os.File
	segment int
	written int64
	// closed records that Close has run, so that a later Append is
	// refused rather than silently reopening the segment.
	closed bool

	// leading, queue: the appends waiting to be written, and whether one
	// of their callers is writing them. Guarded by queueMu, never by mu,
	// so that queueing does not wait behind a write. See Append.
	queueMu sync.Mutex
	leading bool
	queue   []*pendingAppend
	// onBatch, when set, is called by the leader with each batch's size
	// before it is written, so a test can hold a batch and watch the next
	// one form. Nil outside tests.
	onBatch func(n int)

	// waiters are woken when a record is appended, so a follower does
	// not poll a file that is not changing.
	waitMu  sync.Mutex
	waiters []chan struct{}

	// SegmentBytes caps one file. A segment is the unit of retention,
	// so a very large one means retention that binds late.
	SegmentBytes int64
	// Retention and MaxBytes are the two limits of SPEC 17.2,
	// whichever binds first.
	Retention time.Duration
	MaxBytes  int64
	// FsyncAlways are the tag globs written durably before the append
	// returns. SPEC 17.2 names the security-relevant classes; the rest
	// are flushed and synced on an interval.
	FsyncAlways []string
	Now         func() time.Time
}

// Defaults for the limits above.
const (
	DefaultSegmentBytes = 32 << 20
	DefaultRetention    = 30 * 24 * time.Hour
	DefaultMaxBytes     = 4 << 30
)

// SecurityTags are the classes SPEC 17.2 writes durably: an
// authentication attempt or a key action that is lost in a crash is
// exactly the record an audit needs.
var SecurityTags = []string{"halostat/auth**", "halostat/key/**"}

// Open prepares a bus.
func Open(dir string) (*Bus, error) {
	if dir == "" {
		return nil, fmt.Errorf("the event bus needs a directory")
	}
	if err := fileperm.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the event bus: %w", err)
	}
	b := &Bus{
		dir:          dir,
		SegmentBytes: DefaultSegmentBytes,
		Retention:    DefaultRetention,
		MaxBytes:     DefaultMaxBytes,
		FsyncAlways:  SecurityTags,
	}
	segments, err := b.segments()
	if err != nil {
		return nil, err
	}
	if len(segments) > 0 {
		b.segment = segments[len(segments)-1]
	} else {
		b.segment = 1
	}
	return b, nil
}

func (b *Bus) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// Dir is where the log lives.
func (b *Bus) Dir() string { return b.dir }

func (b *Bus) path(seq int) string {
	return filepath.Join(b.dir, fmt.Sprintf("%08d.ndjson", seq))
}

// segments lists the sequence numbers present, in order.
func (b *Bus) segments() ([]int, error) {
	entries, err := os.ReadDir(b.dir)
	if err != nil {
		return nil, fmt.Errorf("reading the event bus at %s: %w", b.dir, err)
	}
	var out []int
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".ndjson") {
			continue
		}
		seq, err := strconv.Atoi(strings.TrimSuffix(e.Name(), ".ndjson"))
		if err != nil {
			continue
		}
		out = append(out, seq)
	}
	sort.Ints(out)
	return out, nil
}

// Append writes one event and returns its offset. Appends that arrive
// while another is being written are written together; see commit.
func (b *Bus) Append(e *Event) (string, error) {
	if err := ValidTag(e.Tag); err != nil {
		return "", err
	}
	if e.Stamp.IsZero() {
		e.Stamp = b.now()
	}
	line, err := e.encode()
	if err != nil {
		return "", err
	}
	p := &pendingAppend{line: line, sync: MatchAny(b.FsyncAlways, e.Tag), done: make(chan appendResult, 1)}
	b.queueMu.Lock()
	b.queue = append(b.queue, p)
	if b.leading {
		b.queueMu.Unlock()
		r := <-p.done
		if !r.lead {
			return r.offset, r.err
		}
	} else {
		b.leading = true
		b.queueMu.Unlock()
	}
	b.commit()
	r := <-p.done
	return r.offset, r.err
}

// pendingAppend is one record waiting to be written, and where its answer
// goes.
type pendingAppend struct {
	line []byte
	// sync is whether its tag is one FsyncAlways names, so that its batch
	// is synced before anybody in it is answered.
	sync bool
	// done carries the outcome, or the lead to the record first in the
	// queue when the batch before it is answered. Buffered for one, so the
	// leader never waits on it, as job.returnLog's are.
	done chan appendResult
}

type appendResult struct {
	offset string
	err    error
	lead   bool
}

// maxBatchBytes is how much of a batch Append writes at once. The batch
// itself is not cut: a larger one is written in several writes, under one
// hold of the lock.
const maxBatchBytes = 1 << 20

// commit writes everything queued, answers it, and passes the lead on, as
// job.returnLog's group commit does (DIVERGENCE 5.769). Called by the
// leader only, whose own record is in the queue.
//
// Append wrote each record under the bus's lock, one write each, and a
// return is one record: on r720, a relay filing a million returns from
// 25,000 nodes had up to 255,981 of their requests waiting on this lock
// (DIVERGENCE 5.808.18), and 61% of all the time its goroutines spent
// waiting on any lock was here (5.808.19). Now the first caller with nothing in flight
// writes; every caller that arrives meanwhile queues; and the next caller
// writes the whole queue at once. An idle bus writes a record at a time,
// as before, and a busy one writes a batch at a time.
//
// The order is the queue's, so a record's offset is still after every
// record appended before it. A record whose tag FsyncAlways names is still
// durable before its caller hears so: its batch is synced before anybody
// in it is answered, which syncs its neighbours too and delays nobody who
// would not have waited for the lock.
func (b *Bus) commit() {
	b.queueMu.Lock()
	batch := b.queue
	b.queue = nil
	b.queueMu.Unlock()

	if b.onBatch != nil {
		b.onBatch(len(batch))
	}
	results := b.writeBatch(batch)

	b.queueMu.Lock()
	var next *pendingAppend
	if len(b.queue) > 0 {
		next = b.queue[0]
	} else {
		b.leading = false
	}
	b.queueMu.Unlock()

	for i, p := range batch {
		p.done <- results[i]
	}
	if next != nil {
		next.done <- appendResult{lead: true}
	}
}

// writeBatch writes a batch in order under the bus's lock, rotating where
// a record would carry its segment past SegmentBytes, and answers with
// each record's offset or the error that stopped it. A record after a
// failure is not written and has that failure for its answer.
func (b *Bus) writeBatch(batch []*pendingAppend) []appendResult {
	results := make([]appendResult, len(batch))
	b.mu.Lock()
	defer b.mu.Unlock()
	// A follower is woken whatever happened: a batch that failed part of
	// the way has still appended what came before the failure.
	defer b.wake()
	fail := func(from int, err error) []appendResult {
		for i := from; i < len(batch); i++ {
			results[i] = appendResult{err: err}
		}
		return results
	}
	if err := b.openCurrent(); err != nil {
		return fail(0, err)
	}
	buf := make([]byte, 0, min(maxBatchBytes, batchBytes(batch)))
	first, needSync := 0, false // the records buf holds: batch[first:i]
	flush := func(i int) error {
		if len(buf) > 0 {
			if _, err := b.current.Write(buf); err != nil {
				// As before, a failed write is not counted; a failed
				// sync is, because the bytes are in the file.
				b.written -= int64(len(buf))
				return fmt.Errorf("appending to the event bus: %w", err)
			}
		}
		if needSync {
			if err := b.current.Sync(); err != nil {
				return fmt.Errorf("syncing the event bus: %w", err)
			}
		}
		for j := first; j < i; j++ {
			results[j].err = nil
		}
		buf, first, needSync = buf[:0], i, false
		return nil
	}
	for i, p := range batch {
		rotate := b.SegmentBytes > 0 && b.written+int64(len(p.line)) > b.SegmentBytes && b.written > 0
		if rotate || (len(buf) > 0 && len(buf)+len(p.line) > maxBatchBytes) {
			if err := flush(i); err != nil {
				return fail(first, err)
			}
		}
		if rotate {
			if err := b.rotate(); err != nil {
				return fail(i, err)
			}
		}
		buf = append(buf, p.line...)
		b.written += int64(len(p.line))
		results[i] = appendResult{offset: fmt.Sprintf("%08d:%d", b.segment, b.written)}
		needSync = needSync || p.sync
	}
	if err := flush(len(batch)); err != nil {
		return fail(first, err)
	}
	return results
}

func batchBytes(batch []*pendingAppend) int {
	n := 0
	for _, p := range batch {
		n += len(p.line)
	}
	return n
}

// openCurrent opens the segment being written, unless the bus is shut.
//
// The closed check is the point. Close set current to nil and this
// reopened the file on the next append, so a bus that had been closed
// went on accepting events and holding the segment open for the life of
// the process. Shutdown ordering was therefore unenforceable — a caller
// could not tell whether an event after Close had been recorded — and
// on Windows the leaked handle stopped the directory being removed,
// which is how it was found.
func (b *Bus) openCurrent() error {
	if b.closed {
		return fmt.Errorf("the event bus is closed")
	}
	if b.current != nil {
		return nil
	}
	file, err := fileperm.OpenFile(b.path(b.segment), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("opening the event bus segment: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return err
	}
	b.current = file
	b.written = info.Size()
	return nil
}

func (b *Bus) rotate() error {
	if err := b.current.Sync(); err != nil {
		return err
	}
	if err := b.current.Close(); err != nil {
		return err
	}
	b.current = nil
	b.segment++
	b.written = 0
	return b.openCurrent()
}

// Sync flushes what has not been written durably yet, for the
// `fsync: interval` class of SPEC 17.2.
//
// The sync runs outside the bus's lock. It ran under it, so every append
// waited for it, and an fsync on ZFS can take a second, as a return log's
// did (DIVERGENCE 5.808.15; 5.808.19 for this change). A rotation that
// closes the file meanwhile has synced it itself, so a sync that finds it
// closed has nothing left to do.
func (b *Bus) Sync() error {
	b.mu.Lock()
	f := b.current
	b.mu.Unlock()
	if f == nil {
		return nil
	}
	if err := f.Sync(); err != nil && !errors.Is(err, os.ErrClosed) {
		return err
	}
	return nil
}

// Close releases the current segment.
func (b *Bus) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	if b.current == nil {
		return nil
	}
	err := b.current.Sync()
	closeErr := b.current.Close()
	b.current = nil
	if err != nil {
		return err
	}
	return closeErr
}

// The positions a subscriber may start from, per SPEC 17.2.
const (
	Earliest = "earliest"
	Latest   = "latest"
)

// ErrBadOffset is returned for an offset that is not one this bus
// issued.
var ErrBadOffset = errors.New("that is not an offset on this bus")

// ErrSubscriberLag is SPEC 17.2's named error: a subscriber asking to
// resume from a position the bus has since pruned.
//
// It is deliberately not ErrBadOffset. The offset was issued by this bus
// and was valid when it was handed out; what has happened is that the
// subscriber fell further behind than the retention window is wide. The
// two call for different answers — a malformed offset says nothing about
// where the reader was, so there is nowhere to resume but the end, while
// a lagged one says exactly where it was, and the oldest surviving event
// is the nearest point to it.
//
// Returning it at all is the whole argument of SPEC 17.2. This build
// used to skip forward to the oldest surviving segment and return events
// from there with no indication that anything was missed; the chaos
// scenario measured 380 events silently skipped. That is what Salt's bus
// does — checked against 3007.1 and 3008.2, which have no offset,
// replay or resume at any level and drop at a ZeroMQ high-water mark of
// 1000 without telling anyone — and SPEC 17.2 names it as the thing a
// durable log exists not to do. DIVERGENCE 4.12.
var ErrSubscriberLag = errors.New("subscriber_lag")

// LagError says how far behind a subscriber fell, because "your offset
// is gone" without a number cannot be acted on.
//
// Oldest is what to resume from to lose the least. A caller that wants
// to carry on rather than stop uses it and knows what it skipped.
type LagError struct {
	// From is the offset that was asked for.
	From string
	// Oldest is the oldest offset the bus still holds.
	Oldest string
	// Segments is how many whole segments were pruned from under the
	// subscriber. It is a lower bound on what was missed rather than an
	// event count: the bus prunes by segment and does not keep a tally
	// of what was in one it deleted.
	Segments int
}

func (e *LagError) Error() string {
	return fmt.Sprintf(
		"subscriber_lag: the offset %s has been pruned; %d whole segment(s) were "+
			"removed from under it and the oldest event the bus still holds is at %s",
		e.From, e.Segments, e.Oldest)
}

func (e *LagError) Is(target error) bool { return target == ErrSubscriberLag }

// Lag reports whether a subscriber resuming from this offset has fallen
// off the back of the bus, without reading anything.
//
// Separate from Read so that a caller streaming to a client can refuse
// before it writes a success header. `latest` and `earliest` cannot lag:
// they are resolved against what exists now.
func (b *Bus) Lag(from string) error {
	switch from {
	case "", Latest, Earliest:
		return nil
	}
	segment, _, err := parseOffset(from)
	if err != nil {
		return nil // malformed is ErrBadOffset's business, not this one
	}
	segments, err := b.segments()
	if err != nil {
		return err
	}
	if len(segments) == 0 || segment >= segments[0] {
		return nil
	}
	// The difference, not a walk. It was a loop counting from segment up
	// to segments[0] one step at a time, which parseOffset's refusal of a
	// segment below 1 now bounds, but a loop whose length a caller chooses
	// is the wrong shape whatever bounds it today. DIVERGENCE 5.859.
	return &LagError{
		From:     from,
		Oldest:   fmt.Sprintf("%08d:%d", segments[0], 0),
		Segments: segments[0] - segment,
	}
}

// parseOffset reads a segment and position.
//
// **A segment below 1 is not an offset this bus issued** -- segments are
// numbered from 1 -- and it is refused as one (audit finding 9).
// strconv.Atoi took a negative one, and Lag then counted from it to the
// oldest segment a step at a time: `-9223372036854775808:0` as
// Last-Event-ID held a hub core for about 9.2e18 steps that the request
// could not cancel, and `-1:0` was told, falsely, that segments had been
// pruned from under it. DIVERGENCE 5.859.
func parseOffset(offset string) (int, int64, error) {
	seg, pos, ok := strings.Cut(offset, ":")
	if !ok {
		return 0, 0, fmt.Errorf("%w: %q", ErrBadOffset, offset)
	}
	segment, err := strconv.Atoi(seg)
	if err != nil || segment < 1 {
		return 0, 0, fmt.Errorf("%w: %q", ErrBadOffset, offset)
	}
	at, err := strconv.ParseInt(pos, 10, 64)
	if err != nil || at < 0 {
		return 0, 0, fmt.Errorf("%w: %q", ErrBadOffset, offset)
	}
	return segment, at, nil
}

// Resolve turns `earliest`, `latest`, or an offset into a concrete
// starting point.
func (b *Bus) Resolve(from string) (int, int64, error) {
	segments, err := b.segments()
	if err != nil {
		return 0, 0, err
	}
	switch from {
	case "", Latest:
		if len(segments) == 0 {
			return 1, 0, nil
		}
		last := segments[len(segments)-1]
		info, err := os.Stat(b.path(last))
		if err != nil {
			return last, 0, nil
		}
		return last, info.Size(), nil
	case Earliest:
		if len(segments) == 0 {
			return 1, 0, nil
		}
		return segments[0], 0, nil
	}
	return parseOffset(from)
}

// Read returns up to limit events from a starting position, filtered by
// tag globs, and the offset to continue from.
func (b *Bus) Read(from string, tags []string, limit int) ([]Event, string, error) {
	// Before anything is read. A reader that has fallen off the back is
	// told so rather than silently advanced to the oldest segment that
	// still exists — SPEC 17.2, and DIVERGENCE 4.12 for what it used to
	// do instead.
	if err := b.Lag(from); err != nil {
		return nil, "", err
	}
	segment, at, err := b.Resolve(from)
	if err != nil {
		return nil, "", err
	}
	if limit <= 0 {
		limit = 200
	}
	segments, err := b.segments()
	if err != nil {
		return nil, "", err
	}

	var out []Event
	next := fmt.Sprintf("%08d:%d", segment, at)
	for _, seq := range segments {
		if seq < segment {
			continue
		}
		start := int64(0)
		if seq == segment {
			start = at
		}
		events, end, err := b.readSegment(seq, start, tags, limit-len(out))
		if err != nil {
			return nil, "", err
		}
		out = append(out, events...)
		next = fmt.Sprintf("%08d:%d", seq, end)
		if len(out) >= limit {
			break
		}
	}
	return out, next, nil
}

// readSegment scans one file from a position.
func (b *Bus) readSegment(seq int, at int64, tags []string, limit int) ([]Event, int64, error) {
	file, err := os.Open(b.path(seq))
	if errors.Is(err, fs.ErrNotExist) {
		// A segment retention removed between listing and reading is
		// not an error; the subscriber has simply fallen behind.
		return nil, at, nil
	}
	if err != nil {
		return nil, at, fmt.Errorf("reading the event bus: %w", err)
	}
	defer file.Close()
	if _, err := file.Seek(at, io.SeekStart); err != nil {
		return nil, at, err
	}

	var out []Event
	pos := at
	reader := bufio.NewReader(file)
	for len(out) < limit {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 && line[len(line)-1] == '\n' {
			pos += int64(len(line))
			// A record whose tag no pattern matches is not decoded: its
			// tag is read off the front of the line (lineTag). A reactor
			// reads the whole bus for a few tags, and decoding every
			// record to throw most away was 11% of a relay's CPU on r720
			// while it filed a million returns (DIVERGENCE 5.808.21).
			if tag, ok := lineTag(line); ok && !MatchAny(tags, tag) {
				if err != nil {
					break
				}
				continue
			}
			var e Event
			if jsonErr := json.Unmarshal(line, &e); jsonErr == nil {
				e.Offset = fmt.Sprintf("%08d:%d", seq, pos)
				if MatchAny(tags, e.Tag) {
					out = append(out, e)
				}
			}
			// A line that will not parse is a truncated write from a
			// crash. It is skipped rather than ending the read: the
			// records after it are still good.
		}
		if err != nil {
			break
		}
	}
	return out, pos, nil
}

// lineTag reads a record's tag without decoding the record, when the line
// has the shape Event.encode writes: `{"_stamp":"…","_tag":"…",` with
// nothing escaped in either string. Anything else -- a tag JSON had to
// escape (a quote, a backslash, `<`, `>`, `&`, invalid UTF-8), a line
// written some other way, a torn one -- says ok false, and the caller
// decodes the record as it always did. So the fast path can only skip a
// record the decoder would have read with the same tag; the test holds
// the two to each other (TestLineTagAgreesWithTheDecoder).
func lineTag(line []byte) (string, bool) {
	rest, ok := bytes.CutPrefix(line, []byte(`{"_stamp":"`))
	if !ok {
		return "", false
	}
	end := bytes.IndexByte(rest, '"')
	if end < 0 || bytes.IndexByte(rest[:end], '\\') >= 0 {
		return "", false
	}
	rest, ok = bytes.CutPrefix(rest[end+1:], []byte(`,"_tag":"`))
	if !ok {
		return "", false
	}
	end = bytes.IndexByte(rest, '"')
	if end < 0 || bytes.IndexByte(rest[:end], '\\') >= 0 {
		return "", false
	}
	// The tag must be followed by the next field or the end of the
	// object, as encode writes it; anything else is not a line this
	// reader understands.
	if after := rest[end+1:]; len(after) == 0 || (after[0] != ',' && after[0] != '}') {
		return "", false
	}
	return string(rest[:end]), true
}

// wake releases everything waiting for a record.
func (b *Bus) wake() {
	b.waitMu.Lock()
	waiters := b.waiters
	b.waiters = nil
	b.waitMu.Unlock()
	for _, ch := range waiters {
		close(ch)
	}
}

// Wait returns a channel closed when the next record is appended, so a
// follower blocks rather than polling a file that is not changing.
//
// Each call registers a channel that is kept until the next append, so
// a follower that stops waiting -- a timeout, a heartbeat -- and calls
// again before anything is appended holds two. Ask once and keep the
// channel until it fires.
func (b *Bus) Wait() <-chan struct{} {
	ch := make(chan struct{})
	b.waitMu.Lock()
	b.waiters = append(b.waiters, ch)
	b.waitMu.Unlock()
	return ch
}

// Waiting is how many channels Wait has handed out that no append has
// closed yet.
func (b *Bus) Waiting() int {
	b.waitMu.Lock()
	defer b.waitMu.Unlock()
	return len(b.waiters)
}

// Prune enforces retention by age and by total size, whichever binds
// first. A whole segment is the unit: half a file is not a thing a
// reader can be given.
func (b *Bus) Prune() (int, error) {
	segments, err := b.segments()
	if err != nil {
		return 0, err
	}
	b.mu.Lock()
	current := b.segment
	b.mu.Unlock()

	now := b.now()
	removed := 0
	var total int64
	type seg struct {
		seq   int
		bytes int64
		mod   time.Time
	}
	var keep []seg
	for _, seq := range segments {
		info, err := os.Stat(b.path(seq))
		if err != nil {
			continue
		}
		// The segment being written is never a candidate.
		if seq == current {
			total += info.Size()
			continue
		}
		if b.Retention > 0 && now.Sub(info.ModTime()) > b.Retention {
			if err := os.Remove(b.path(seq)); err != nil {
				return removed, err
			}
			removed++
			continue
		}
		keep = append(keep, seg{seq: seq, bytes: info.Size(), mod: info.ModTime()})
		total += info.Size()
	}
	for _, s := range keep {
		if b.MaxBytes <= 0 || total <= b.MaxBytes {
			break
		}
		if err := os.Remove(b.path(s.seq)); err != nil {
			return removed, err
		}
		total -= s.bytes
		removed++
	}
	return removed, nil
}
