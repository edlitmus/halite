package beacon

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// openDirWatch is a variable so a test can stand in for the kernel.
var openDirWatch dirOpener = func(d watchedDir, feed *dirFeed) (dirWatch, error) {
	w, err := openKernelWatch(d, feed)
	if err != nil {
		// Not `return w, err`: a nil *kernelWatch in the interface is not
		// a nil interface.
		return nil, err
	}
	return w, nil
}

// notifyFilter is everything but the last access time, which a reactor
// reading the file it was told about would change.
const notifyFilter = windows.FILE_NOTIFY_CHANGE_FILE_NAME |
	windows.FILE_NOTIFY_CHANGE_DIR_NAME |
	windows.FILE_NOTIFY_CHANGE_ATTRIBUTES |
	windows.FILE_NOTIFY_CHANGE_SIZE |
	windows.FILE_NOTIFY_CHANGE_LAST_WRITE |
	windows.FILE_NOTIFY_CHANGE_CREATION |
	windows.FILE_NOTIFY_CHANGE_SECURITY

// shareAll lets anybody else read, write, rename and delete what is
// open here. A watcher that stopped a directory being removed would be a
// change to the machine it watches.
const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

// kernelBuffer is 64 KiB, the most a network redirector accepts, in
// uint32s because the call requires that alignment.
const kernelBuffer = 64 << 10 / 4

// kernelWatch is one directory handle with a read always outstanding.
type kernelWatch struct {
	dir  watchedDir
	feed *dirFeed
	id   fileID

	// These belong to the reader once it has started. The kernel writes
	// to buf and overlapped while a read is outstanding, so the reader
	// does not return before the kernel has finished with them.
	handle     windows.Handle
	overlapped windows.Overlapped
	buf        [kernelBuffer]uint32

	// stopMu guards stop, which is zero once the reader has gone: a
	// handle number is reused, and setting a stale one would signal
	// somebody else's event.
	stopMu sync.Mutex
	stop   windows.Handle
}

// openKernelWatch opens the directory and issues the first read before
// it returns, so there is no moment after it when a change is missed.
func openKernelWatch(d watchedDir, feed *dirFeed) (*kernelWatch, error) {
	handle, err := openDirectory(d.path, windows.FILE_LIST_DIRECTORY, windows.FILE_FLAG_OVERLAPPED)
	if err != nil {
		return nil, err
	}
	w := &kernelWatch{dir: d, feed: feed, handle: handle}
	if w.id, err = identify(handle); err != nil {
		w.release()
		return nil, err
	}
	if w.overlapped.HEvent, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		w.release()
		return nil, fmt.Errorf("creating an event: %w", err)
	}
	if w.stop, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		w.release()
		return nil, fmt.Errorf("creating an event: %w", err)
	}
	if err := w.read(); err != nil {
		w.release()
		return nil, fmt.Errorf("watching the directory: %w", err)
	}
	go w.run()
	return w, nil
}

func openDirectory(path string, access, flags uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	handle, err := windows.CreateFile(name, access, shareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|flags, 0)
	if err != nil {
		return 0, fmt.Errorf("opening the directory: %w", err)
	}
	return handle, nil
}

// fileID is what a path names, as opposed to what it is called.
type fileID struct{ volume, high, low uint32 }

func identify(handle windows.Handle) (fileID, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return fileID{}, fmt.Errorf("reading what the path names: %w", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fileID{}, errors.New("it is not a directory")
	}
	return fileID{info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow}, nil
}

// changed looks the path up again. A handle follows its directory
// through a rename and goes on reporting it without a word.
func (w *kernelWatch) changed() error {
	handle, err := openDirectory(w.dir.path, windows.FILE_READ_ATTRIBUTES, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	id, err := identify(handle)
	if err != nil {
		return err
	}
	if id != w.id {
		return errors.New("the path now names a different directory")
	}
	return nil
}

func (w *kernelWatch) close() {
	w.stopMu.Lock()
	defer w.stopMu.Unlock()
	if w.stop != 0 {
		_ = windows.SetEvent(w.stop)
	}
}

// read asks for the next notifications. The kernel keeps what happens
// between two reads on one handle, up to the size of the buffer.
func (w *kernelWatch) read() error {
	if err := windows.ResetEvent(w.overlapped.HEvent); err != nil {
		return err
	}
	err := windows.ReadDirectoryChanges(w.handle, (*byte)(unsafe.Pointer(&w.buf[0])),
		uint32(unsafe.Sizeof(w.buf)), w.dir.recurse, notifyFilter, nil, &w.overlapped, 0)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		return nil
	}
	return err
}

func (w *kernelWatch) run() {
	defer w.release()
	for {
		// The stop event first: the lowest index signalled is the one
		// returned, and a busy directory must not postpone the end.
		which, err := windows.WaitForMultipleObjects(
			[]windows.Handle{w.stop, w.overlapped.HEvent}, false, windows.INFINITE)
		if err != nil || which == windows.WAIT_OBJECT_0 {
			w.cancel()
			if err != nil {
				w.feed.failed(fmt.Errorf("waiting for a change: %w", err))
			}
			return
		}

		var n uint32
		err = windows.GetOverlappedResult(w.handle, &w.overlapped, &n, false)
		var records []notification
		lost := ""
		switch {
		case errors.Is(err, windows.ERROR_NOTIFY_ENUM_DIR), err == nil && n == 0:
			// More happened than the buffer holds, and none of it is
			// kept. Success with no bytes is how this was measured to
			// arrive; the error is how it is documented to.
			lost = "more changed at once than the kernel's buffer holds, and it discards them all"
		case err != nil:
			// A deleted directory ends the read with ERROR_ACCESS_DENIED.
			w.feed.failed(fmt.Errorf("the watch ended: %w", err))
			return
		default:
			records, err = decodeNotifications(unsafe.Slice((*byte)(unsafe.Pointer(&w.buf[0])), n))
			if err != nil {
				lost = "the kernel's notifications could not be read: " + err.Error()
			}
		}
		// Asked for before the last are dealt with, so that the time
		// spent on them is not time the kernel is filling up.
		again := w.read()

		w.lengthen(records)
		if len(records) > 0 {
			w.feed.deliver(records)
		}
		if lost != "" {
			w.feed.lost(lost)
		}
		if again != nil {
			w.feed.failed(fmt.Errorf("the watch ended: %w", again))
			return
		}
	}
}

// cancel ends the outstanding read and waits for the kernel to say so,
// because until then it may write to the buffer.
func (w *kernelWatch) cancel() {
	if err := windows.CancelIoEx(w.handle, &w.overlapped); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
		return
	}
	var n uint32
	_ = windows.GetOverlappedResult(w.handle, &w.overlapped, &n, true)
}

func (w *kernelWatch) release() {
	w.stopMu.Lock()
	defer w.stopMu.Unlock()
	for _, h := range []windows.Handle{w.handle, w.overlapped.HEvent, w.stop} {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
	}
	w.stop = 0
}

// lengthen replaces 8.3 names with the long ones. A program that opened
// `AVERYL~1.TEX` is reported by that name, and a reactor matching
// `*.text` would not know it.
//
// Only for a name that is still there; one that has been deleted cannot
// be looked up, and is reported as it came.
func (w *kernelWatch) lengthen(records []notification) {
	for i, r := range records {
		if !strings.Contains(r.name, "~") {
			continue
		}
		short, err := windows.UTF16PtrFromString(strings.TrimRight(w.dir.path, `\`) + `\` + r.name)
		if err != nil {
			continue
		}
		buf := make([]uint16, windows.MAX_LONG_PATH)
		n, err := windows.GetLongPathName(short, &buf[0], uint32(len(buf)))
		if err != nil || int(n) > len(buf) {
			continue
		}
		parts := strings.Split(windows.UTF16ToString(buf), `\`)
		if depth := strings.Count(r.name, `\`) + 1; depth <= len(parts) {
			records[i].name = strings.Join(parts[len(parts)-depth:], `\`)
		}
	}
}
