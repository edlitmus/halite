package beacon

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// watchdirs is the first beacon here told of a change by the kernel
// rather than reading a condition on a clock. Everything but the system
// calls is in this file, so that what a notification means is tested on
// every platform; watchdirs_windows.go holds the calls.

// Salt's words for a change, which is what a reactor written for its
// watchdog beacon compares `change` with.
const (
	changeCreated  = "created"
	changeModified = "modified"
	changeDeleted  = "deleted"
	changeMoved    = "moved"
)

// gapSuffix ends the tag of an event saying changes may have been
// missed. It cannot be a path's, which begins with a drive or a server.
const gapSuffix = "gap"

// changeMask is which changes a directory reports.
type changeMask struct{ create, modify, remove, move bool }

func (m changeMask) wants(change string) bool {
	switch change {
	case changeCreated:
		return m.create
	case changeModified:
		return m.modify
	case changeDeleted:
		return m.remove
	case changeMoved:
		return m.move
	}
	return false
}

// watchedDir is one entry of `directories`.
type watchedDir struct {
	path    string
	mask    changeMask
	recurse bool
}

// watchDirs hands over what the kernel has said since the last poll, no
// more of it than the rate limit will let through.
func watchDirs(_ *exec.Context, in *Instance) ([]Event, error) {
	dirs, err := parseWatchDirs(in)
	if err != nil {
		return nil, err
	}
	var out []Event
	err = in.Hold(func() (any, error) {
		return newDirSource(dirs, in.queueDepth(), in.isQuiet, in.epoch.Load, openDirWatch), nil
	}, func(r any) error {
		out = r.(*dirSource).poll(in.available())
		return nil
	})
	return out, err
}

func closeWatchDirs(r any) { r.(*dirSource).close() }

func validateWatchDirs(in *Instance) error {
	_, err := parseWatchDirs(in)
	return err
}

// parseWatchDirs reads the schema of Salt's `watchdog` beacon, with
// `recurse` added.
//
// Stricter than Salt about an option it does not know, because the
// alternative is a watcher that looks configured and is not: `recursive`
// for `recurse` would watch the top directory and never mention it.
func parseWatchDirs(in *Instance) ([]watchedDir, error) {
	for _, e := range in.Args.Entries() {
		if key := value.KeyString(e.Key); key != "directories" {
			return nil, fmt.Errorf("`%s` is not a setting of the watchdirs beacon; `mask` and `recurse` go under each directory", key)
		}
	}
	raw, ok := in.Arg("directories")
	if !ok {
		return nil, errors.New("the watchdirs beacon needs `directories`")
	}
	listed, ok := raw.(*value.Map)
	if !ok {
		return nil, fmt.Errorf("`directories` is a mapping of directory to its settings, not %s", value.TypeName(raw))
	}
	if listed.Len() == 0 {
		return nil, errors.New("`directories` names no directory to watch")
	}
	out := make([]watchedDir, 0, listed.Len())
	seen := map[string]bool{}
	for _, e := range listed.Entries() {
		name := value.KeyString(e.Key)
		d, err := parseWatchedDir(name, e.Val)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if folded := strings.ToLower(d.path); seen[folded] {
			return nil, fmt.Errorf("%s is listed twice", name)
		} else {
			seen[folded] = true
		}
		out = append(out, d)
	}
	return out, nil
}

func parseWatchedDir(name string, settings any) (watchedDir, error) {
	d := watchedDir{mask: changeMask{create: true, modify: true, remove: true, move: true}}
	d.path = strings.ReplaceAll(name, "/", `\`)
	drive := len(d.path) >= 3 && d.path[1:3] == `:\`
	if !drive && !strings.HasPrefix(d.path, `\\`) {
		// A service's current directory is System32, so a relative path
		// would quietly watch somewhere nobody meant.
		return d, errors.New(`a watched directory is an absolute path, as C:\logs or \\server\share`)
	}
	d.path = strings.TrimRight(d.path, `\`)
	if len(d.path) == 2 {
		d.path += `\`
	}
	if settings == nil {
		return d, nil
	}
	m, ok := settings.(*value.Map)
	if !ok {
		return d, fmt.Errorf("a directory's settings are a mapping, not %s", value.TypeName(settings))
	}
	for _, e := range m.Entries() {
		switch key := value.KeyString(e.Key); key {
		case "mask":
			mask, err := parseMask(e.Val)
			if err != nil {
				return d, err
			}
			d.mask = mask
		case "recurse":
			recurse, ok := e.Val.(bool)
			if !ok {
				return d, fmt.Errorf("`recurse` is true or false, not %s", value.TypeName(e.Val))
			}
			d.recurse = recurse
		default:
			return d, fmt.Errorf("`%s` is not a setting of a watched directory; `mask` and `recurse` are", key)
		}
	}
	return d, nil
}

func parseMask(v any) (changeMask, error) {
	list, ok := v.([]any)
	if !ok {
		return changeMask{}, fmt.Errorf("`mask` is a list, not %s", value.TypeName(v))
	}
	if len(list) == 0 {
		// Salt reads an empty mask as the default.
		return changeMask{create: true, modify: true, remove: true, move: true}, nil
	}
	var m changeMask
	for _, item := range list {
		switch word := value.KeyString(item); word {
		case "create":
			m.create = true
		case "modify":
			m.modify = true
		case "delete":
			m.remove = true
		case "move":
			m.move = true
		default:
			return m, fmt.Errorf("%q is not in a mask; create, modify, delete and move are", word)
		}
	}
	return m, nil
}

// ---- what the kernel says ----

// The FILE_ACTION values of a notification.
const (
	actionAdded      = 1
	actionRemoved    = 2
	actionModified   = 3
	actionRenamedOld = 4
	actionRenamedNew = 5
)

// notification is one FILE_NOTIFY_INFORMATION record: an action, and a
// name relative to the watched directory.
type notification struct {
	action uint32
	name   string
}

// decodeNotifications reads the chain of records in a completed buffer.
//
// The kernel writes this buffer, but a network redirector fills it from
// what a server sent, so every offset is checked before it is followed.
func decodeNotifications(buf []byte) ([]notification, error) {
	const header = 12
	var out []notification
	for off := 0; ; {
		rest := buf[off:]
		if len(rest) < header {
			return out, fmt.Errorf("a notification at byte %d of %d is cut short", off, len(buf))
		}
		next := binary.LittleEndian.Uint32(rest)
		action := binary.LittleEndian.Uint32(rest[4:])
		nameLen := binary.LittleEndian.Uint32(rest[8:])
		if nameLen%2 != 0 || uint64(nameLen) > uint64(len(rest)-header) {
			return out, fmt.Errorf("a notification at byte %d of %d has a name of %d bytes", off, len(buf), nameLen)
		}
		units := make([]uint16, nameLen/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(rest[header+2*i:])
		}
		out = append(out, notification{action: action, name: string(utf16.Decode(units))})
		if next == 0 {
			return out, nil
		}
		if next < header+nameLen || uint64(next) >= uint64(len(rest)) {
			return out, fmt.Errorf("a notification at byte %d of %d links %d bytes on", off, len(buf), next)
		}
		off += int(next)
	}
}

// dirWatch is one open directory. close does not wait for the reader.
type dirWatch interface {
	// changed says why the watch no longer stands for its path, or nil.
	changed() error
	close()
}

// dirOpener starts a watch. A change made after it returns is reported
// to the feed, from another goroutine.
type dirOpener func(d watchedDir, feed *dirFeed) (dirWatch, error)

// dirFeed carries one watch's notifications to its source. A directory
// opened again gets a new feed, so a watch that has been given up cannot
// speak for the one that replaced it.
type dirFeed struct {
	src *dirSource
	dir watchedDir

	// The rest is guarded by src.mu.
	abandoned bool
	failure   error
	epoch     uint64
	// renamedFrom is the first half of a rename whose second half has
	// not come. The two can fall either side of a buffer's end.
	renamedFrom    string
	renamePolledAt bool
}

// deliver takes the notifications of one completed read.
func (f *dirFeed) deliver(records []notification) {
	f.src.mu.Lock()
	defer f.src.mu.Unlock()
	if f.unwanted() {
		return
	}
	for _, r := range records {
		if r.action != actionRenamedNew {
			f.settleRename()
		}
		switch r.action {
		case actionAdded:
			f.say(changeCreated, r.name, "")
		case actionRemoved:
			f.say(changeDeleted, r.name, "")
		case actionModified:
			f.say(changeModified, r.name, "")
		case actionRenamedOld:
			f.renamedFrom, f.renamePolledAt = r.name, false
		case actionRenamedNew:
			if f.renamedFrom == "" {
				f.say(changeCreated, r.name, "")
				continue
			}
			f.say(changeMoved, f.renamedFrom, r.name)
			f.renamedFrom = ""
		}
	}
}

// unwanted reports whether what is arriving now is to be forgotten: the
// beacon is disabled, or a state run it must not answer is in progress.
//
// Asked as a change arrives rather than when it is handed over. A poll
// after the run would otherwise report everything the run did.
func (f *dirFeed) unwanted() bool {
	if f.abandoned || f.src.closed {
		return true
	}
	f.catchUp()
	if f.src.quiet() {
		f.renamedFrom = ""
		return true
	}
	return false
}

// catchUp forgets what this feed and its source hold from before the
// beacon was last disabled. The caller holds src.mu.
func (f *dirFeed) catchUp() {
	f.src.catchUp()
	if f.epoch != f.src.seen {
		f.epoch, f.renamedFrom = f.src.seen, ""
	}
}

// lost records that notifications were dropped before this side saw
// them, and why.
func (f *dirFeed) lost(reason string) {
	f.src.mu.Lock()
	defer f.src.mu.Unlock()
	if f.unwanted() {
		return
	}
	f.settleRename()
	f.src.gap(f.dir.path, reason)
}

// failed records that the watch has ended by itself. The next poll
// opens the directory again.
func (f *dirFeed) failed(err error) {
	f.src.mu.Lock()
	defer f.src.mu.Unlock()
	f.failure = err
	if !f.unwanted() {
		f.settleRename()
	}
}

// settleRename gives up on the second half of a rename: whatever became
// of it, the first name is gone.
func (f *dirFeed) settleRename() {
	if f.renamedFrom != "" {
		f.say(changeDeleted, f.renamedFrom, "")
		f.renamedFrom = ""
	}
}

func (f *dirFeed) say(change, name, dest string) {
	if !f.dir.mask.wants(change) {
		return
	}
	root := strings.TrimRight(f.dir.path, `\`) + `\`
	path := root + name
	data := map[string]any{"path": path, "change": change}
	subjects := []string{path}
	if dest != "" {
		data["dest"] = root + dest
		subjects = append(subjects, root+dest)
	}
	f.src.add(f.dir.path, Event{Suffix: windowsPathSuffix(path), Data: data}, subjects...)
}

// ---- the source ----

// dirSource is one instance's watches and the changes waiting for a
// poll to take them.
type dirSource struct {
	open  dirOpener
	quiet func() bool
	// epoch moves on each time the beacon is disabled, and seen is the
	// one the backlog belongs to.
	epoch func() uint64
	limit int
	// dirs is touched only by poll, of which the engine runs one at a
	// time.
	dirs []*dirState

	// mu guards the rest, and is never held over a system call: a
	// network path that has gone away can take most of a minute to open,
	// and the readers of the other directories must not wait for it.
	mu      sync.Mutex
	closed  bool
	seen    uint64
	backlog []*waiting
	// newest is the last change waiting for each path, which is the only
	// one a repeat may be folded into without changing the order.
	newest  map[string]*waiting
	dropped []droppedChanges
}

type dirState struct {
	watchedDir
	watch dirWatch
	feed  *dirFeed
	// said is the failure already reported, so that a directory missing
	// all day is one event and not one a second.
	said string
	// interrupted is why there is something to own up to once the
	// directory is watched again.
	interrupted string
}

type waiting struct {
	dir      string
	event    Event
	subjects []string
}

type droppedChanges struct {
	dir   string
	count int
}

func newDirSource(dirs []watchedDir, limit int, quiet func() bool, epoch func() uint64, open dirOpener) *dirSource {
	s := &dirSource{open: open, quiet: quiet, epoch: epoch, seen: epoch(), limit: limit, newest: map[string]*waiting{}}
	for _, d := range dirs {
		s.dirs = append(s.dirs, &dirState{watchedDir: d})
	}
	return s
}

// poll sees that every directory is being watched and hands over at most
// budget events.
func (s *dirSource) poll(budget int) []Event {
	for _, d := range s.dirs {
		s.tend(d)
	}
	return s.take(budget)
}

// tend opens a directory that is not being watched, and gives up a watch
// that has stopped standing for its path.
func (s *dirSource) tend(d *dirState) {
	if d.watch != nil {
		why := s.stopped(d.feed)
		if why == nil {
			why = d.watch.changed()
		}
		if why == nil {
			return
		}
		s.abandon(d)
		d.interrupted = why.Error()
	}

	s.mu.Lock()
	s.catchUp()
	feed := &dirFeed{src: s, dir: d.watchedDir, epoch: s.seen}
	s.mu.Unlock()
	watch, err := s.open(d.watchedDir, feed)

	s.mu.Lock()
	s.catchUp()
	if err == nil {
		d.watch, d.feed = watch, feed
	}
	if !s.quiet() {
		s.report(d, err)
	}
	s.mu.Unlock()

	if err != nil && d.interrupted == "" {
		d.interrupted = err.Error()
	}
	if err == nil {
		d.interrupted, d.said = "", ""
	}
}

// report says that a directory cannot be watched, or that it is watched
// again and something may have happened in between.
func (s *dirSource) report(d *dirState, err error) {
	if err != nil {
		if d.said != err.Error() {
			d.said = err.Error()
			s.add(d.path, Event{Suffix: "error", Data: map[string]any{
				"directory": d.path, "error": err.Error(),
			}})
		}
		return
	}
	if d.interrupted != "" {
		s.gap(d.path, "watched again after an interruption: "+d.interrupted)
	}
}

// stopped is why a feed's watch ended, or nil. It also settles a rename
// whose second half has not come in a whole poll.
func (s *dirSource) stopped(f *dirFeed) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f.catchUp()
	if f.renamedFrom != "" && f.renamePolledAt {
		f.settleRename()
	}
	f.renamePolledAt = true
	return f.failure
}

func (s *dirSource) abandon(d *dirState) {
	s.mu.Lock()
	d.feed.abandoned = true
	watch := d.watch
	d.watch, d.feed = nil, nil
	s.mu.Unlock()
	watch.close()
}

func (s *dirSource) gap(dir, reason string) {
	s.add(dir, Event{Suffix: gapSuffix, Data: map[string]any{"directory": dir, "reason": reason}})
}

// add puts an event in the backlog, folding a repeat of the newest one
// about the same thing into it. The caller holds mu.
func (s *dirSource) add(dir string, ev Event, subjects ...string) {
	if len(subjects) == 0 {
		subjects = []string{dir + "\x00" + ev.Suffix}
	}
	ev.Count = 1
	if last := s.newest[subjects[0]]; last != nil && digest(last.event) == digest(ev) {
		last.event.Count++
		return
	}
	for len(s.backlog) >= s.limit {
		oldest := s.backlog[0]
		s.backlog = s.backlog[1:]
		s.forget(oldest)
		s.countDropped(oldest)
	}
	w := &waiting{dir: dir, event: ev, subjects: subjects}
	s.backlog = append(s.backlog, w)
	for _, subject := range subjects {
		s.newest[subject] = w
	}
}

func (s *dirSource) forget(w *waiting) {
	for _, subject := range w.subjects {
		if s.newest[subject] == w {
			delete(s.newest, subject)
		}
	}
}

func (s *dirSource) countDropped(w *waiting) {
	for i := range s.dropped {
		if s.dropped[i].dir == w.dir {
			s.dropped[i].count += w.event.Count
			return
		}
	}
	s.dropped = append(s.dropped, droppedChanges{dir: w.dir, count: w.event.Count})
}

// take removes up to budget events from the backlog, any loss first.
func (s *dirSource) take(budget int) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.catchUp()
	var out []Event
	for len(out) < budget && len(s.dropped) > 0 {
		d := s.dropped[0]
		s.dropped = s.dropped[1:]
		out = append(out, Event{
			Suffix: gapSuffix,
			Data: map[string]any{
				"directory": d.dir,
				"reason":    "more changes were waiting than queue_depth allows, and the oldest were dropped",
				"dropped":   int64(d.count),
			},
			dropped: d.count,
		})
	}
	for len(out) < budget && len(s.backlog) > 0 {
		w := s.backlog[0]
		s.backlog = s.backlog[1:]
		s.forget(w)
		out = append(out, w.event)
	}
	return out
}

// catchUp forgets what was waiting when the beacon was last disabled.
// The caller holds mu.
func (s *dirSource) catchUp() {
	now := s.epoch()
	if now == s.seen {
		return
	}
	s.seen = now
	s.backlog, s.dropped = nil, nil
	s.newest = map[string]*waiting{}
}

// close lets every directory go. The engine calls it between polls, so
// nothing is being opened meanwhile, and a reader still finishing finds
// the source closed.
func (s *dirSource) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	for _, d := range s.dirs {
		if d.watch != nil {
			d.watch.close()
		}
	}
}

// maxSuffix keeps a tag inside the 512 bytes the bus accepts, beside the
// longest node id and the prefix.
const maxSuffix = 200

// windowsPathSuffix is pathSuffix for a Windows path: `C:\a\b` becomes
// `C:/a/b`, so a reactor globs on segments as it does elsewhere.
//
// The bus refuses a tag holding `..` or a control character, or one too
// long, and a refused event is lost. `v1..2` is an ordinary file name.
// So those are replaced, and a deep path is cut at a segment; the event's
// `path` is always whole.
func windowsPathSuffix(path string) string {
	s := strings.TrimLeft(strings.ReplaceAll(path, `\`, "/"), "/")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, s)
	s = replaceDotRuns(s)
	if len(s) <= maxSuffix {
		return s
	}
	cut := strings.LastIndexByte(s[:maxSuffix+1], '/')
	if cut <= 0 {
		return strings.ToValidUTF8(s[:maxSuffix], "")
	}
	return s[:cut]
}

// replaceDotRuns turns each run of two or more dots into underscores.
func replaceDotRuns(s string) string {
	b := []byte(s)
	for i := 0; i < len(b); {
		end := i
		for end < len(b) && b[end] == '.' {
			end++
		}
		if end-i > 1 {
			copy(b[i:end], strings.Repeat("_", end-i))
		}
		i = max(end, i+1)
	}
	return string(b)
}
