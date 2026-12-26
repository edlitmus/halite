//go:build freebsd || darwin

package beacon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/edlitmus/halite/internal/exec"
	"github.com/edlitmus/halite/internal/regexcompat"
	"github.com/edlitmus/halite/internal/value"
)

// The kqueue beacon: file notification from the kernel on FreeBSD and
// macOS, through EVFILT_VNODE (issue 1268).
//
// The engine polls, and so does this: one kqueue per instance, drained
// without blocking on each poll. A watched file's note waits in the
// kernel until it is read, so a file written and put back inside one
// interval is still reported as written, which `filechanges`, comparing
// digests, cannot see. A directory's entries are found by rescanning it
// on its note, so an entry created and removed inside one interval is
// not reported: both scans see the same listing. The price is a descriptor per
// watched file and directory, held from one poll to the next, which is
// why a watch that cannot be opened is reported as `watch_limit`
// rather than skipped.
//
// The configuration is Salt's inotify beacon's, so a configuration can
// move across with the beacon's name and its mask names changed. A
// watched directory reports its own changes, the creation and deletion
// of its entries, and the changes to the files directly in it, which is
// what inotify reports for a directory watch.

var kqueueMasks = []struct {
	name string
	note uint32
}{
	{"write", syscall.NOTE_WRITE},
	{"extend", syscall.NOTE_EXTEND},
	{"attrib", syscall.NOTE_ATTRIB},
	{"link", syscall.NOTE_LINK},
	{"rename", syscall.NOTE_RENAME},
	{"delete", syscall.NOTE_DELETE},
	{"revoke", syscall.NOTE_REVOKE},
}

// kqueueWatched is every note a watch asks for. The mask decides which
// become events; the rest keep the bookkeeping right.
const kqueueWatched = syscall.NOTE_WRITE | syscall.NOTE_EXTEND | syscall.NOTE_ATTRIB |
	syscall.NOTE_LINK | syscall.NOTE_RENAME | syscall.NOTE_DELETE | syscall.NOTE_REVOKE

// kqueueRoot is one configured path.
type kqueueRoot struct {
	path            string
	mask            map[string]bool
	recurse         bool
	autoAdd         bool
	excludePrefix   []string
	excludePatterns []*regexp.Regexp
}

func (r *kqueueRoot) excluded(path string) bool {
	for _, p := range r.excludePrefix {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	for _, re := range r.excludePatterns {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

// kqueueWatch is one open descriptor.
type kqueueWatch struct {
	fd   int
	path string
	root *kqueueRoot
	// tag is the event suffix: the directory the change happened in,
	// as Salt's inotify beacon tags it.
	tag string
	dir bool
	// entries is a directory's listing at the last scan, name to
	// whether it is a directory.
	entries map[string]bool
}

// kqueueWatcher is what an instance holds between polls.
type kqueueWatcher struct {
	kq     int
	roots  []*kqueueRoot
	byFD   map[int]*kqueueWatch
	byPath map[string]*kqueueWatch
	// missing is roots that do not exist yet, or went away, and are
	// looked for on every poll.
	missing map[*kqueueRoot]bool
	// retry is paths whose watch could not be opened for want of a
	// descriptor, tried again on every poll.
	retry map[string]*kqueueRoot
	// events collects what this poll will report.
	events []Event
}

func kqueueBeacon(_ *exec.Context, in *Instance) ([]Event, error) {
	var out []Event
	err := in.Hold(func() (any, error) {
		roots, err := kqueueConfig(in)
		if err != nil {
			return nil, err
		}
		return newKqueueWatcher(roots)
	}, func(r any) error {
		var err error
		out, err = r.(*kqueueWatcher).poll()
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func closeKqueue(r any) { r.(*kqueueWatcher).close() }

// kqueueConfig reads `files` in Salt's inotify shape: a mapping of path
// to `mask`, `recurse`, `auto_add` and `exclude`.
func kqueueConfig(in *Instance) ([]*kqueueRoot, error) {
	raw, ok := in.Arg("files")
	if !ok {
		return nil, fmt.Errorf("the kqueue beacon needs `files`, a mapping of path to its settings")
	}
	files, ok := raw.(*value.Map)
	if !ok || files.Len() == 0 {
		return nil, fmt.Errorf("`files` is a mapping of path to its settings, as `/etc/nginx: {mask: [write]}`")
	}
	var roots []*kqueueRoot
	for _, e := range files.Entries() {
		path := filepath.Clean(value.KeyString(e.Key))
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("%s: the kqueue beacon watches absolute paths", path)
		}
		root := &kqueueRoot{path: path, mask: map[string]bool{"create": true, "delete": true, "write": true}}
		settings, _ := e.Val.(*value.Map)
		if e.Val != nil && settings == nil {
			return nil, fmt.Errorf("%s: its settings are a mapping of mask, recurse, auto_add and exclude", path)
		}
		if settings != nil {
			if err := root.read(settings); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
		}
		roots = append(roots, root)
	}
	return roots, nil
}

func (r *kqueueRoot) read(settings *value.Map) error {
	for _, e := range settings.Entries() {
		switch key := value.KeyString(e.Key); key {
		case "mask":
			names, ok := e.Val.([]any)
			if !ok {
				return fmt.Errorf("`mask` is a list of %s", kqueueMaskNames())
			}
			r.mask = map[string]bool{}
			for _, n := range names {
				name := value.KeyString(n)
				if !kqueueMaskKnown(name) {
					return fmt.Errorf("%q is not a kqueue mask; the masks are %s", name, kqueueMaskNames())
				}
				r.mask[name] = true
			}
		case "recurse":
			r.recurse = value.Truthy(e.Val)
		case "auto_add":
			r.autoAdd = value.Truthy(e.Val)
		case "exclude":
			list, ok := e.Val.([]any)
			if !ok {
				return fmt.Errorf("`exclude` is a list of paths, globs, or `{pattern: {regex: true}}`")
			}
			for _, item := range list {
				if err := r.addExclude(item); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("%q is not a kqueue setting; the settings are mask, recurse, auto_add and exclude", key)
		}
	}
	return nil
}

// addExclude reads one `exclude` item as Salt does: a mapping whose
// `regex` is true is a regular expression, a string with `*` is a glob
// in which `*` crosses directories (fnmatch, not filepath.Match), and
// anything else is a path prefix.
func (r *kqueueRoot) addExclude(item any) error {
	if m, ok := item.(*value.Map); ok {
		for _, e := range m.Entries() {
			pattern := value.KeyString(e.Key)
			opts, _ := e.Val.(*value.Map)
			isRegex := false
			if opts != nil {
				if v, ok := opts.Get("regex"); ok {
					isRegex = value.Truthy(v)
				}
			}
			if !isRegex {
				return r.addExclude(pattern)
			}
			re, err := regexcompat.Compile(pattern)
			if err != nil {
				return fmt.Errorf("exclude %q: %w", pattern, err)
			}
			r.excludePatterns = append(r.excludePatterns, re)
		}
		return nil
	}
	s := value.KeyString(item)
	if !strings.Contains(s, "*") {
		r.excludePrefix = append(r.excludePrefix, s)
		return nil
	}
	// shortcut: only `*` and `?` are translated, not fnmatch's [seq]; add
	// it if a configuration needs it.
	quoted := regexp.QuoteMeta(s)
	quoted = strings.ReplaceAll(quoted, `\*`, ".*")
	quoted = strings.ReplaceAll(quoted, `\?`, ".")
	r.excludePatterns = append(r.excludePatterns, regexp.MustCompile("^"+quoted+"$"))
	return nil
}

func kqueueMaskKnown(name string) bool {
	if name == "create" {
		return true
	}
	for _, m := range kqueueMasks {
		if m.name == name {
			return true
		}
	}
	return false
}

func kqueueMaskNames() string {
	names := []string{"create"}
	for _, m := range kqueueMasks {
		names = append(names, m.name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func newKqueueWatcher(roots []*kqueueRoot) (*kqueueWatcher, error) {
	kq, err := syscall.Kqueue()
	if err != nil {
		return nil, fmt.Errorf("kqueue: %w", err)
	}
	syscall.CloseOnExec(kq)
	w := &kqueueWatcher{
		kq:      kq,
		roots:   roots,
		byFD:    map[int]*kqueueWatch{},
		byPath:  map[string]*kqueueWatch{},
		missing: map[*kqueueRoot]bool{},
		retry:   map[string]*kqueueRoot{},
	}
	for _, root := range roots {
		if !w.watchRoot(root) {
			w.missing[root] = true
		}
	}
	// What is there at setup is the baseline, as it is for an inotify
	// watch, and no event. A watch_limit raised here waits for the first
	// poll.
	return w, nil
}

// watchRoot watches one configured path, and reports whether it exists.
func (w *kqueueWatcher) watchRoot(root *kqueueRoot) bool {
	info, err := os.Stat(root.path)
	if err != nil {
		return false
	}
	if info.IsDir() {
		w.watchDir(root.path, root, root.path)
		return true
	}
	w.watch(root.path, root, root.path, false)
	return true
}

// watchDir watches a directory and the files directly in it, and its
// subdirectories when the root recurses.
func (w *kqueueWatcher) watchDir(path string, root *kqueueRoot, tag string) {
	wd := w.watch(path, root, tag, true)
	if wd == nil {
		return
	}
	wd.entries = listEntries(path)
	for name, isDir := range wd.entries {
		w.watchChild(wd, filepath.Join(path, name), isDir, true)
	}
}

// watchChild watches one entry of a watched directory: a file always,
// as inotify reports writes to a directory's files, and a directory
// when the root recurses (and, for one that appears later, auto_adds).
func (w *kqueueWatcher) watchChild(parent *kqueueWatch, path string, isDir, initial bool) {
	if parent.root.excluded(path) {
		return
	}
	if isDir {
		if parent.root.recurse && (initial || parent.root.autoAdd) {
			w.watchDir(path, parent.root, path)
		}
		return
	}
	w.watch(path, parent.root, parent.path, false)
}

// watch opens one descriptor and registers it.
func (w *kqueueWatcher) watch(path string, root *kqueueRoot, tag string, dir bool) *kqueueWatch {
	if existing, ok := w.byPath[path]; ok {
		return existing
	}
	if !dir {
		// A FIFO, socket or device would block or mean nothing; a link
		// is followed only when it is the configured path itself.
		info, err := os.Lstat(path)
		if err != nil || !(info.Mode().IsRegular() || (path == root.path && info.Mode()&os.ModeSymlink != 0)) {
			return nil
		}
	}
	fd, err := syscall.Open(path, kqueueOpenFlags|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
			w.retry[path] = root
			w.emit(root, tag, path, "watch_limit", map[string]any{"error": err.Error()})
		}
		return nil
	}
	var change [1]syscall.Kevent_t
	syscall.SetKevent(&change[0], fd, syscall.EVFILT_VNODE, syscall.EV_ADD|syscall.EV_CLEAR|syscall.EV_ENABLE)
	change[0].Fflags = kqueueWatched
	if _, err := syscall.Kevent(w.kq, change[:], nil, nil); err != nil {
		syscall.Close(fd)
		return nil
	}
	delete(w.retry, path)
	wt := &kqueueWatch{fd: fd, path: path, root: root, tag: tag, dir: dir}
	w.byFD[fd] = wt
	w.byPath[path] = wt
	return wt
}

// unwatch closes a watch, and every watch under it.
func (w *kqueueWatcher) unwatch(path string) {
	prefix := path + string(filepath.Separator)
	for p, wt := range w.byPath {
		if p == path || strings.HasPrefix(p, prefix) {
			syscall.Close(wt.fd)
			delete(w.byFD, wt.fd)
			delete(w.byPath, p)
		}
	}
}

func (w *kqueueWatcher) emit(root *kqueueRoot, tag, path, change string, extra map[string]any) {
	if change != "watch_limit" && !root.mask[change] {
		return
	}
	if change == "watch_limit" {
		// Once a poll, though setup and the retry pass may both try.
		for _, ev := range w.events {
			if ev.Data["change"] == change && ev.Data["path"] == path {
				return
			}
		}
	}
	data := map[string]any{"path": path, "change": change}
	for k, v := range extra {
		data[k] = v
	}
	w.events = append(w.events, Event{Suffix: pathSuffix(tag), Data: data})
}

// poll drains the queue and returns what changed since the last poll.
func (w *kqueueWatcher) poll() ([]Event, error) {
	for root := range w.missing {
		if w.watchRoot(root) {
			delete(w.missing, root)
			w.emit(root, root.path, root.path, "create", nil)
		}
	}
	for path, root := range w.retry {
		parentTag := filepath.Dir(path)
		if path == root.path {
			parentTag = path
		}
		info, err := os.Lstat(path)
		if err != nil {
			delete(w.retry, path)
			continue
		}
		if info.IsDir() {
			w.watchDir(path, root, path)
		} else {
			w.watch(path, root, parentTag, false)
		}
	}

	buf := make([]syscall.Kevent_t, 256)
	var zero syscall.Timespec
	for {
		n, err := syscall.Kevent(w.kq, nil, buf, &zero)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("kevent: %w", err)
		}
		for _, ev := range buf[:n] {
			w.handle(int(ev.Ident), ev.Fflags)
		}
		if n < len(buf) {
			break
		}
	}
	out := w.events
	w.events = nil
	return out, nil
}

// handle turns one note into events and keeps the watches in step.
func (w *kqueueWatcher) handle(fd int, notes uint32) {
	wt, ok := w.byFD[fd]
	if !ok {
		// Closed by an earlier note in this drain.
		return
	}
	isRoot := wt.path == wt.root.path
	for _, m := range kqueueMasks {
		if notes&m.note == 0 {
			continue
		}
		// A child's deletion and renaming are reported by its directory's
		// rescan, as create and delete, which is how inotify reports
		// them; reporting them here as well would say each twice.
		if !isRoot && (m.note == syscall.NOTE_DELETE || m.note == syscall.NOTE_RENAME) {
			continue
		}
		// A directory's write is its entries changing, which the rescan
		// reports as create and delete.
		if wt.dir && m.note == syscall.NOTE_WRITE {
			continue
		}
		w.emit(wt.root, wt.tag, wt.path, m.name, nil)
	}
	if wt.dir && notes&syscall.NOTE_WRITE != 0 {
		w.rescan(wt)
	}
	if notes&(syscall.NOTE_DELETE|syscall.NOTE_RENAME|syscall.NOTE_REVOKE) != 0 {
		w.unwatch(wt.path)
		if isRoot {
			w.missing[wt.root] = true
		}
	}
}

// rescan diffs a directory's listing against the last one.
func (w *kqueueWatcher) rescan(wt *kqueueWatch) {
	now := listEntries(wt.path)
	names := make([]string, 0, len(now)+len(wt.entries))
	for name := range now {
		names = append(names, name)
	}
	for name := range wt.entries {
		if _, ok := now[name]; !ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(wt.path, name)
		isDir, present := now[name]
		wasDir, was := wt.entries[name]
		switch {
		case present && !was:
			if !wt.root.excluded(path) {
				w.emit(wt.root, wt.path, path, "create", nil)
			}
			w.watchChild(wt, path, isDir, false)
		case was && !present:
			if !wt.root.excluded(path) {
				w.emit(wt.root, wt.path, path, "delete", nil)
			}
			w.unwatch(path)
		case present && was && isDir != wasDir:
			// Replaced by an entry of the other kind between polls.
			w.unwatch(path)
			w.watchChild(wt, path, isDir, false)
		}
	}
	wt.entries = now
}

func listEntries(dir string) map[string]bool {
	out := map[string]bool{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		out[e.Name()] = e.IsDir()
	}
	return out
}

func (w *kqueueWatcher) close() {
	for fd := range w.byFD {
		syscall.Close(fd)
	}
	w.byFD, w.byPath = nil, nil
	syscall.Close(w.kq)
}
