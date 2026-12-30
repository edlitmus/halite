//go:build linux

package beacon

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// The fanotify beacon: every change on a whole filesystem, from the
// kernel, on Linux (issue 1270).
//
// Each configured path's filesystem is marked with FAN_MARK_FILESYSTEM.
// A mount mark (FAN_MARK_MOUNT) is the older choice, and it cannot
// report the directory events, create, delete and the moves, which are
// most of what a watch is for. One mark covers the filesystem however
// many directories it has, which is where inotify, at a watch per
// directory, stops scaling. Events are reported for paths under the
// configured one, so `/srv` on the root filesystem reports /srv and
// not /etc.
//
// Notification events only. A permission event (FAN_OPEN_PERM and the
// rest) holds the process that caused it until the listener answers,
// and this beacon is read once an interval: a node that was slow, or
// stopped, would hang every process touching the filesystem. Whether
// to offer them at all is left to the owner (DIVERGENCE records it).
//
// FAN_REPORT_DFID_NAME names each event's directory by file handle and
// the entry by name, so a path is known without an open descriptor per
// file; it needs Linux 5.9. The handle is opened again with
// open_by_handle_at against a descriptor on the same filesystem, which
// this opens on each poll and closes after it: a descriptor held between
// polls would keep the filesystem from being unmounted.

var fanotifyMasks = []struct {
	name string
	bit  uint64
}{
	{"access", unix.FAN_ACCESS},
	{"modify", unix.FAN_MODIFY},
	{"close_write", unix.FAN_CLOSE_WRITE},
	{"close_nowrite", unix.FAN_CLOSE_NOWRITE},
	{"open", unix.FAN_OPEN},
	{"open_exec", unix.FAN_OPEN_EXEC},
	{"attrib", unix.FAN_ATTRIB},
	{"create", unix.FAN_CREATE},
	{"delete", unix.FAN_DELETE},
	{"delete_self", unix.FAN_DELETE_SELF},
	{"moved_from", unix.FAN_MOVED_FROM},
	{"moved_to", unix.FAN_MOVED_TO},
	{"move_self", unix.FAN_MOVE_SELF},
}

const fanotifyInitFlags = unix.FAN_CLASS_NOTIF | unix.FAN_CLOEXEC | unix.FAN_NONBLOCK | unix.FAN_REPORT_DFID_NAME

// fanotifyRoot is one configured path.
type fanotifyRoot struct {
	path string
	mask uint64
	pathExcludes
}

func (r *fanotifyRoot) covers(path string) bool {
	return r.path == "/" || path == r.path || strings.HasPrefix(path, r.path+"/")
}

// fanotifyFS is one marked filesystem and the roots on it.
type fanotifyFS struct {
	fsid  [2]int32
	roots []*fanotifyRoot
}

// fanotifyWatcher is what an instance holds between polls.
type fanotifyWatcher struct {
	fd          int
	filesystems []*fanotifyFS
	buf         []byte
	events      []Event
	// arrivals reads the queue as events are posted (issue 1278).
	arrivals *arrivals
}

func fanotifyBeacon(_ *exec.Context, in *Instance) ([]Event, error) {
	var out []Event
	err := in.Hold(func() (any, error) {
		roots, err := fanotifyConfig(in)
		if err != nil {
			return nil, err
		}
		a, err := newArrivals(in)
		if err != nil {
			return nil, err
		}
		w, err := newFanotifyWatcher(roots)
		if err != nil {
			a.stop()
			return nil, err
		}
		w.arrivals = a
		a.start(w.fd, w.poll)
		return w, nil
	}, func(r any) error {
		var err error
		out, err = r.(*fanotifyWatcher).arrivals.poll(in.available())
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func closeFanotify(r any) { r.(*fanotifyWatcher).close() }

// fanotifyUsable answers `beacons.list available=True`: it asks the
// kernel, so the reason is the real one, privilege or kernel version.
// It marks / and closes at once, reading nothing: since Linux 5.13 an
// unprivileged user may create a FID-reporting group, and it is the
// filesystem mark that needs CAP_SYS_ADMIN, so asking fanotify_init
// alone said yes to a node that cannot run the beacon.
func fanotifyUsable() error {
	fd, err := fanotifyInit()
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return fanotifyMark(fd, unix.FAN_CREATE, "/")
}

func fanotifyMark(fd int, mask uint64, path string) error {
	err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM, mask|unix.FAN_ONDIR, unix.AT_FDCWD, path)
	switch {
	case errors.Is(err, unix.EPERM):
		return fmt.Errorf("the fanotify beacon needs CAP_SYS_ADMIN to mark a filesystem, which a node running as root has: %w", err)
	case err != nil:
		return fmt.Errorf("%s: marking its filesystem: %w", path, err)
	}
	return nil
}

func fanotifyInit() (int, error) {
	fd, err := unix.FanotifyInit(fanotifyInitFlags, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_LARGEFILE)
	switch {
	case errors.Is(err, unix.EPERM):
		return -1, fmt.Errorf("the fanotify beacon needs CAP_SYS_ADMIN, which a node running as root has: %w", err)
	case errors.Is(err, unix.EINVAL):
		return -1, fmt.Errorf("the fanotify beacon needs Linux 5.9 or later, for FAN_REPORT_DFID_NAME; this kernel is %s: %w", kernelRelease(), err)
	case err != nil:
		return -1, fmt.Errorf("fanotify_init: %w", err)
	}
	return fd, nil
}

func kernelRelease() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return "unknown"
	}
	return unix.ByteSliceToString(u.Release[:])
}

// fanotifyConfig reads `mounts`: a mapping of path to `mask` and
// `exclude`.
func fanotifyConfig(in *Instance) ([]*fanotifyRoot, error) {
	raw, ok := in.Arg("mounts")
	if !ok {
		return nil, fmt.Errorf("the fanotify beacon needs `mounts`, a mapping of path to its settings")
	}
	mounts, ok := raw.(*value.Map)
	if !ok || mounts.Len() == 0 {
		return nil, fmt.Errorf("`mounts` is a mapping of path to its settings, as `/srv: {mask: [create, delete]}`")
	}
	var roots []*fanotifyRoot
	for _, e := range mounts.Entries() {
		path := filepath.Clean(value.KeyString(e.Key))
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("%s: the fanotify beacon watches absolute paths", path)
		}
		root := &fanotifyRoot{path: path, mask: unix.FAN_CREATE | unix.FAN_DELETE | unix.FAN_MODIFY}
		settings, _ := e.Val.(*value.Map)
		if e.Val != nil && settings == nil {
			return nil, fmt.Errorf("%s: its settings are a mapping of mask and exclude", path)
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

func (r *fanotifyRoot) read(settings *value.Map) error {
	for _, e := range settings.Entries() {
		switch key := value.KeyString(e.Key); key {
		case "mask":
			names, ok := e.Val.([]any)
			if !ok {
				return fmt.Errorf("`mask` is a list of %s", fanotifyMaskNames())
			}
			r.mask = 0
			for _, n := range names {
				bit, ok := fanotifyMaskBit(value.KeyString(n))
				if !ok {
					return fmt.Errorf("%q is not a fanotify mask; the masks are %s", value.KeyString(n), fanotifyMaskNames())
				}
				r.mask |= bit
			}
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
			return fmt.Errorf("%q is not a fanotify setting; the settings are mask and exclude", key)
		}
	}
	return nil
}

func fanotifyMaskBit(name string) (uint64, bool) {
	for _, m := range fanotifyMasks {
		if m.name == name {
			return m.bit, true
		}
	}
	return 0, false
}

func fanotifyMaskNames() string {
	var names []string
	for _, m := range fanotifyMasks {
		names = append(names, m.name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// newFanotifyWatcher marks each root's filesystem once, with every mask
// its roots ask for.
func newFanotifyWatcher(roots []*fanotifyRoot) (*fanotifyWatcher, error) {
	fd, err := fanotifyInit()
	if err != nil {
		return nil, err
	}
	w := &fanotifyWatcher{fd: fd, buf: make([]byte, 64*1024)}
	marks := map[[2]int32]uint64{}
	first := map[[2]int32]string{}
	for _, root := range roots {
		var st unix.Statfs_t
		if err := unix.Statfs(root.path, &st); err != nil {
			w.close()
			return nil, fmt.Errorf("%s: %w", root.path, err)
		}
		fsid := st.Fsid.Val
		fs := w.filesystem(fsid)
		if fs == nil {
			fs = &fanotifyFS{fsid: fsid}
			w.filesystems = append(w.filesystems, fs)
			first[fsid] = root.path
		}
		fs.roots = append(fs.roots, root)
		marks[fsid] |= root.mask
	}
	for _, fs := range w.filesystems {
		if err := fanotifyMark(fd, marks[fs.fsid], first[fs.fsid]); err != nil {
			w.close()
			return nil, err
		}
	}
	return w, nil
}

func (w *fanotifyWatcher) filesystem(fsid [2]int32) *fanotifyFS {
	for _, fs := range w.filesystems {
		if fs.fsid == fsid {
			return fs
		}
	}
	return nil
}

// poll drains the queue and returns what changed since the last poll.
func (w *fanotifyWatcher) poll() ([]Event, error) {
	w.events = nil
	resolvers := map[*fanotifyFS]int{}
	defer func() {
		for _, fd := range resolvers {
			unix.Close(fd)
		}
	}()
	for {
		n, err := unix.Read(w.fd, w.buf)
		if errors.Is(err, unix.EAGAIN) || n == 0 {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading the fanotify queue: %w", err)
		}
		w.parse(w.buf[:n], resolvers)
	}
	return w.events, nil
}

const fanotifyMetaSize = int(unsafe.Sizeof(unix.FanotifyEventMetadata{}))

func (w *fanotifyWatcher) parse(buf []byte, resolvers map[*fanotifyFS]int) {
	for off := 0; off+fanotifyMetaSize <= len(buf); {
		meta := (*unix.FanotifyEventMetadata)(unsafe.Pointer(&buf[off]))
		if meta.Event_len < uint32(fanotifyMetaSize) || off+int(meta.Event_len) > len(buf) {
			return
		}
		record := buf[off : off+int(meta.Event_len)]
		off += int(meta.Event_len)
		if meta.Vers != unix.FANOTIFY_METADATA_VERSION {
			continue
		}
		if meta.Mask&unix.FAN_Q_OVERFLOW != 0 {
			w.overflowed()
			continue
		}
		w.handle(meta.Mask, record[meta.Metadata_len:], resolvers)
	}
}

// overflowed reports the gap: the kernel dropped events, so every root
// may have missed some, and SPEC 16.2 has the loss said, not hidden.
func (w *fanotifyWatcher) overflowed() {
	for _, fs := range w.filesystems {
		for _, root := range fs.roots {
			w.events = append(w.events, Event{Suffix: pathSuffix(root.path),
				Data: map[string]any{"path": root.path, "change": "overflow"}})
		}
	}
}

// handle reads the event's directory file handle and entry name, from
// its FAN_EVENT_INFO_TYPE_DFID_NAME record.
func (w *fanotifyWatcher) handle(mask uint64, info []byte, resolvers map[*fanotifyFS]int) {
	// struct fanotify_event_info_fid: header (type, pad, len), fsid,
	// then struct file_handle (handle_bytes, handle_type, f_handle),
	// then the name, NUL-terminated.
	if len(info) < 4+8+8 || info[0] != unix.FAN_EVENT_INFO_TYPE_DFID_NAME {
		return
	}
	fsid := [2]int32{int32(binary.NativeEndian.Uint32(info[4:])), int32(binary.NativeEndian.Uint32(info[8:]))}
	handleBytes := int(binary.NativeEndian.Uint32(info[12:]))
	handleType := int32(binary.NativeEndian.Uint32(info[16:]))
	if 20+handleBytes > len(info) {
		return
	}
	name := unix.ByteSliceToString(info[20+handleBytes:])
	fs := w.filesystem(fsid)
	if fs == nil {
		return
	}
	dir, err := w.resolve(fs, unix.NewFileHandle(handleType, info[20:20+handleBytes]), resolvers)
	if err != nil {
		// The directory is gone before the poll read the event. The
		// event is still reported, to every root on the filesystem,
		// because silence would say nothing happened.
		for _, root := range fs.roots {
			w.emitMask(root, mask, name, map[string]any{"unresolved": err.Error()})
		}
		return
	}
	path := dir
	if name != "." && name != "" {
		path = filepath.Join(dir, name)
	}
	for _, root := range fs.roots {
		if root.covers(path) && !root.excluded(path) {
			w.emitMask(root, mask, path, nil)
		}
	}
}

func (w *fanotifyWatcher) emitMask(root *fanotifyRoot, mask uint64, path string, extra map[string]any) {
	for _, m := range fanotifyMasks {
		if mask&m.bit == 0 || root.mask&m.bit == 0 {
			continue
		}
		data := map[string]any{"path": path, "change": m.name}
		if mask&unix.FAN_ONDIR != 0 {
			data["dir"] = true
		}
		for k, v := range extra {
			data[k] = v
		}
		w.events = append(w.events, Event{Suffix: pathSuffix(root.path), Data: data})
	}
}

// resolve opens a directory handle against a descriptor on its
// filesystem, opened once a poll, and reads its path back.
func (w *fanotifyWatcher) resolve(fs *fanotifyFS, h unix.FileHandle, resolvers map[*fanotifyFS]int) (string, error) {
	mountFD, ok := resolvers[fs]
	if !ok {
		fd, err := unix.Open(fs.roots[0].path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return "", err
		}
		resolvers[fs] = fd
		mountFD = fd
	}
	fd, err := unix.OpenByHandleAt(mountFD, h, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return "", fmt.Errorf("open_by_handle_at: %w", err)
	}
	defer unix.Close(fd)
	dir, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(dir, " (deleted)"), nil
}

func (w *fanotifyWatcher) close() {
	if w.arrivals != nil {
		w.arrivals.stop()
		w.arrivals = nil
	}
	if w.fd >= 0 {
		unix.Close(w.fd)
		w.fd = -1
	}
}
