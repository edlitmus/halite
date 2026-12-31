package beacon

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/halostat/halostat/internal/exec"
)

// The inotify beacon: file notification from the Linux kernel (issue
// 1269). Salt's inotify beacon, without pyinotify: the syscalls are in
// the standard library.
//
// One inotify descriptor per instance, drained without blocking on each
// poll, as the kqueue beacon drains its queue. Unlike kqueue, a watch on
// a directory reports its entries by name, so a directory costs one
// watch and no rescan, and files in it need no watch of their own.
//
// `change` is pyinotify's maskname, which is what Salt's beacon reports
// and what a reactor written against it compares: `IN_MODIFY`, and
// `IN_CREATE|IN_ISDIR` for a directory (pyinotify 0.9.6,
// EventsCodes.maskname). The mask names are Salt's.

// inotifyMasks is Salt's list of mask names, in its order, with the bit
// each sets. ignored and unmount only ever come back from the kernel;
// oneshot, onlydir and excl_unlink change how a watch behaves.
var inotifyMasks = []struct {
	name string
	bit  uint32
}{
	{"access", syscall.IN_ACCESS},
	{"attrib", syscall.IN_ATTRIB},
	{"close_nowrite", syscall.IN_CLOSE_NOWRITE},
	{"close_write", syscall.IN_CLOSE_WRITE},
	{"create", syscall.IN_CREATE},
	{"delete", syscall.IN_DELETE},
	{"delete_self", syscall.IN_DELETE_SELF},
	{"excl_unlink", syscall.IN_EXCL_UNLINK},
	{"ignored", syscall.IN_IGNORED},
	{"modify", syscall.IN_MODIFY},
	{"moved_from", syscall.IN_MOVED_FROM},
	{"moved_to", syscall.IN_MOVED_TO},
	{"move_self", syscall.IN_MOVE_SELF},
	{"oneshot", syscall.IN_ONESHOT},
	{"onlydir", syscall.IN_ONLYDIR},
	{"open", syscall.IN_OPEN},
	{"unmount", syscall.IN_UNMOUNT},
}

// inotifyFlags are the masks that are not events.
const inotifyFlags = syscall.IN_ONESHOT | syscall.IN_ONLYDIR | syscall.IN_EXCL_UNLINK

// inotifyBookkeeping is what every watch asks for beyond its mask, so
// the watches stay right: new directories for auto_add, and a watched
// path that goes away, so it can be watched again when it is back.
const inotifyBookkeeping = syscall.IN_CREATE | syscall.IN_MOVED_TO | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF

// inotifyWatch is one watch descriptor.
type inotifyWatch struct {
	path string
	root *watchRoot
	dir  bool
}

// inotifyWatcher is what an instance holds between polls.
type inotifyWatcher struct {
	fd     int
	roots  []*watchRoot
	byWD   map[int32]*inotifyWatch
	byPath map[string]int32
	// missing is roots that do not exist yet, or went away, and are
	// looked for on every poll.
	missing map[*watchRoot]bool
	// retry is paths the kernel refused for want of a watch, tried again
	// on every poll.
	retry  map[string]*watchRoot
	events []Event
	// arrivals reads the descriptor as events are posted (issue 1278).
	arrivals *arrivals
}

func inotifyBeacon(_ *exec.Context, in *Instance) ([]Event, error) {
	var out []Event
	err := in.Hold(func() (any, error) {
		roots, err := readWatchRoots(in, "inotify", inotifyMaskNames(), []string{"create", "delete", "modify"})
		if err != nil {
			return nil, err
		}
		a, err := newArrivals(in)
		if err != nil {
			return nil, err
		}
		w, err := newInotifyWatcher(roots)
		if err != nil {
			a.stop()
			return nil, err
		}
		w.arrivals = a
		a.start(w.fd, w.poll)
		return w, nil
	}, func(r any) error {
		var err error
		out, err = r.(*inotifyWatcher).arrivals.poll(in.available())
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Closing the descriptor drops every watch on it. The reader stops first,
// so it never polls a closed one.
func closeInotify(r any) {
	w := r.(*inotifyWatcher)
	if w.arrivals != nil {
		w.arrivals.stop()
		w.arrivals = nil
	}
	syscall.Close(w.fd)
}

func inotifyMaskNames() []string {
	names := make([]string, 0, len(inotifyMasks))
	for _, m := range inotifyMasks {
		names = append(names, m.name)
	}
	return names
}

func newInotifyWatcher(roots []*watchRoot) (*inotifyWatcher, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		if errors.Is(err, syscall.EMFILE) {
			return nil, fmt.Errorf("inotify_init1: %w (the account is at fs.inotify.max_user_instances)", err)
		}
		return nil, fmt.Errorf("inotify_init1: %w", err)
	}
	w := &inotifyWatcher{
		fd:      fd,
		roots:   roots,
		byWD:    map[int32]*inotifyWatch{},
		byPath:  map[string]int32{},
		missing: map[*watchRoot]bool{},
		retry:   map[string]*watchRoot{},
	}
	for _, root := range roots {
		if !w.watchRoot(root) {
			w.missing[root] = true
		}
	}
	// What is there at setup is the baseline, and no event, as Salt's.
	return w, nil
}

// kernelMask is what one root asks the kernel for.
func (r *watchRoot) kernelMask() uint32 {
	var m uint32 = inotifyBookkeeping
	for _, im := range inotifyMasks {
		if r.mask[im.name] {
			m |= im.bit
		}
	}
	return m
}

// watchRoot watches one configured path, and reports whether it exists.
func (w *inotifyWatcher) watchRoot(root *watchRoot) bool {
	info, err := os.Stat(root.path)
	if err != nil {
		return false
	}
	if info.IsDir() {
		w.watchTree(root.path, root, root.recurse)
	} else {
		w.watch(root.path, root, false)
	}
	return true
}

// watchTree watches a directory, and its subdirectories when asked.
func (w *inotifyWatcher) watchTree(path string, root *watchRoot, recurse bool) {
	if path != root.path && root.excluded(path) {
		return
	}
	if _, ok := w.watch(path, root, true); !ok || !recurse {
		return
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			w.watchTree(filepath.Join(path, e.Name()), root, true)
		}
	}
}

// watch adds one watch, and reports whether it holds.
func (w *inotifyWatcher) watch(path string, root *watchRoot, dir bool) (int32, bool) {
	wd, err := syscall.InotifyAddWatch(w.fd, path, root.kernelMask())
	if err != nil {
		if errors.Is(err, syscall.ENOSPC) {
			w.retry[path] = root
			w.emitLimit(root, path, err)
		}
		return 0, false
	}
	delete(w.retry, path)
	// The same inode watched twice returns the same descriptor, and the
	// newer path is the one events now arrive under.
	w.byWD[int32(wd)] = &inotifyWatch{path: path, root: root, dir: dir}
	w.byPath[path] = int32(wd)
	return int32(wd), true
}

// emitLimit reports a watch the kernel would not add, once a poll.
func (w *inotifyWatcher) emitLimit(root *watchRoot, path string, err error) {
	for _, ev := range w.events {
		if ev.Data["change"] == "watch_limit" && ev.Data["path"] == path {
			return
		}
	}
	data := map[string]any{"path": path, "change": "watch_limit", "error": err.Error()}
	if raw, rerr := os.ReadFile("/proc/sys/fs/inotify/max_user_watches"); rerr == nil {
		data["max_user_watches"] = strings.TrimSpace(string(raw))
	}
	tag := filepath.Dir(path)
	if path == root.path {
		tag = path
	}
	w.events = append(w.events, Event{Suffix: pathSuffix(tag), Data: data})
}

// unwatch forgets a watch the kernel has already dropped, or drops it.
func (w *inotifyWatcher) unwatch(wd int32, remove bool) {
	wt, ok := w.byWD[wd]
	if !ok {
		return
	}
	if remove {
		syscall.InotifyRmWatch(w.fd, uint32(wd))
	}
	delete(w.byWD, wd)
	if w.byPath[wt.path] == wd {
		delete(w.byPath, wt.path)
	}
}

// poll drains the descriptor and returns what changed since the last
// poll.
func (w *inotifyWatcher) poll() ([]Event, error) {
	for root := range w.missing {
		if w.watchRoot(root) {
			delete(w.missing, root)
			if root.mask["create"] {
				w.emit(root, root.path, root.path, "IN_CREATE")
			}
		}
	}
	for path, root := range w.retry {
		info, err := os.Stat(path)
		if err != nil {
			delete(w.retry, path)
			continue
		}
		if info.IsDir() {
			w.watchTree(path, root, root.recurse)
		} else {
			w.watch(path, root, false)
		}
	}

	buf := make([]byte, 64*1024)
	for {
		n, err := syscall.Read(w.fd, buf)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.EAGAIN) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading inotify: %w", err)
		}
		if n <= 0 {
			break
		}
		w.parse(buf[:n])
	}
	out := w.events
	w.events = nil
	return out, nil
}

// parse reads the inotify_event records in one read.
func (w *inotifyWatcher) parse(b []byte) {
	for len(b) >= syscall.SizeofInotifyEvent {
		wd := int32(binary.NativeEndian.Uint32(b[0:4]))
		mask := binary.NativeEndian.Uint32(b[4:8])
		nameLen := int(binary.NativeEndian.Uint32(b[12:16]))
		end := syscall.SizeofInotifyEvent + nameLen
		if end > len(b) {
			return
		}
		name := strings.TrimRight(string(b[syscall.SizeofInotifyEvent:end]), "\x00")
		b = b[end:]
		w.handle(wd, mask, name)
	}
}

// handle turns one record into events and keeps the watches in step.
func (w *inotifyWatcher) handle(wd int32, mask uint32, name string) {
	if mask&syscall.IN_Q_OVERFLOW != 0 {
		w.overflow()
		return
	}
	wt, ok := w.byWD[wd]
	if !ok {
		return
	}
	path := wt.path
	if name != "" {
		path = filepath.Join(wt.path, name)
	}
	isDir := mask&syscall.IN_ISDIR != 0
	if bit := mask &^ (syscall.IN_ISDIR | inotifyFlags); w.wanted(wt.root, bit) && !wt.root.excluded(path) {
		w.emit(wt.root, wt.path, path, inotifyMaskname(mask))
	}
	if isDir && name != "" && wt.root.autoAdd && !wt.root.excluded(path) {
		switch {
		case mask&syscall.IN_CREATE != 0:
			w.addNew(path, wt.root)
		case mask&syscall.IN_MOVED_TO != 0:
			// Moved in whole: watched, and nothing in it is new.
			w.watchTree(path, wt.root, true)
		}
	}
	switch {
	case mask&syscall.IN_IGNORED != 0:
		// The kernel dropped the watch: deleted, unmounted, or oneshot.
		// A root that is gone is looked for again; a oneshot root is not.
		w.unwatch(wd, false)
		if wt.path == wt.root.path && !wt.root.mask["oneshot"] {
			w.missing[wt.root] = true
		}
	case mask&syscall.IN_MOVE_SELF != 0 && wt.path != wt.root.path:
		// A subdirectory moved: its new name arrives, if it is still in
		// the tree, as IN_MOVED_TO in its new parent.
		w.unwatch(wd, true)
	case mask&syscall.IN_MOVE_SELF != 0:
		// The root itself was renamed away: the watch would follow the
		// inode to wherever it went, so drop it and look for the path.
		w.unwatch(wd, true)
		w.missing[wt.root] = true
	}
}

// addNew watches a directory auto_add has just seen made, and reports
// what was already put in it as created, as pyinotify's auto_add does
// (0.9.6, process_IN_CREATE): a directory is new, so everything in it is.
// Without that, `mkdir -p a/b && touch a/b/f` between two polls would
// report a and nothing under it. Each entry is handled as the kernel's
// own event would be, so a directory in it is watched and listed in turn.
func (w *inotifyWatcher) addNew(path string, root *watchRoot) {
	wd, ok := w.watch(path, root, true)
	if !ok {
		return
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return
	}
	for _, e := range entries {
		if _, watched := w.byPath[filepath.Join(path, e.Name())]; watched {
			continue
		}
		// isfile and isdir, as pyinotify asks: a link counts as what it
		// points to, and anything else is skipped.
		info, err := os.Stat(filepath.Join(path, e.Name()))
		if err != nil {
			continue
		}
		var mask uint32 = syscall.IN_CREATE
		switch {
		case info.IsDir():
			mask |= syscall.IN_ISDIR
		case !info.Mode().IsRegular():
			continue
		}
		w.handle(wd, mask, e.Name())
	}
}

// wanted reports whether an event bit is one the root's mask asked for.
func (w *inotifyWatcher) wanted(root *watchRoot, bit uint32) bool {
	for _, m := range inotifyMasks {
		if m.bit&bit != 0 && root.mask[m.name] {
			return true
		}
	}
	return false
}

// overflow is the kernel's queue having filled between polls: events
// were lost and there is no knowing which. It is reported, never
// silent (SPEC 16.2), and every root is watched again, because a
// directory made in the gap would otherwise never be watched.
func (w *inotifyWatcher) overflow() {
	w.events = append(w.events, Event{
		Suffix: "overflow",
		Data: map[string]any{
			"change": "IN_Q_OVERFLOW",
			"gap":    true,
			"error":  "the kernel's inotify queue overflowed between polls, so changes were lost; see fs.inotify.max_queued_events",
		},
	})
	for _, root := range w.roots {
		if !w.watchRoot(root) {
			w.missing[root] = true
		}
	}
}

func (w *inotifyWatcher) emit(root *watchRoot, tag, path, change string) {
	w.events = append(w.events, Event{
		Suffix: pathSuffix(tag),
		Data:   map[string]any{"path": path, "change": change},
	})
}

// inotifyMaskname is pyinotify's EventsCodes.maskname: the event's name,
// with `|IN_ISDIR` appended for a directory.
func inotifyMaskname(mask uint32) string {
	name := "IN_UNKNOWN"
	bit := mask &^ (syscall.IN_ISDIR | inotifyFlags)
	for _, m := range inotifyMasks {
		if bit == m.bit {
			name = "IN_" + strings.ToUpper(m.name)
			break
		}
	}
	if mask&syscall.IN_ISDIR != 0 {
		name += "|IN_ISDIR"
	}
	return name
}
