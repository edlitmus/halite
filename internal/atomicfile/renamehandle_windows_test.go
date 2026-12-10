package atomicfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// Between the moment a POSIX rename lands and the moment renamePOSIX
// closes its handle, the new file is readable by an opener that shares
// delete and refused to one that does not. renamePOSIX's comment used to
// say only the first half. A hub test met the second half: it read the
// new contents through Read, then wrote the file with os.WriteFile and was
// refused with a sharing violation (windows-2022 race leg, PR 991).
//
// The probe runs inside setRenameInfo, after the real rename has
// returned and while renamePOSIX still holds its handle. That is the
// window itself rather than a guess at its timing.
func TestTheRenameHandleRefusesOnlyOpenersThatDoNotShareDelete(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "n01.example.json")
	if err := Write(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	type seen struct {
		shared                string
		sharedErr             error
		readFileErr, writeErr error
	}
	var got *seen
	saved := setRenameInfo
	setRenameInfo = func(h windows.Handle, class uint32, buf *byte, size uint32) error {
		if err := saved(h, class, buf, size); err != nil {
			return err
		}
		if got != nil {
			return nil
		}
		got = &seen{}
		if f, err := openShared(path); err != nil {
			got.sharedErr = err
		} else {
			b, err := io.ReadAll(f)
			f.Close()
			got.shared, got.sharedErr = string(b), err
		}
		_, got.readFileErr = os.ReadFile(path)
		if f, err := os.OpenFile(path, os.O_WRONLY, 0); err != nil {
			got.writeErr = err
		} else {
			f.Close()
		}
		return nil
	}
	t.Cleanup(func() { setRenameInfo = saved })

	if err := Write(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("the POSIX rename was never called, so nothing was probed")
	}
	if got.sharedErr != nil || got.shared != "new" {
		t.Errorf("an opener sharing delete, inside the window, read %q, %v; want the new contents", got.shared, got.sharedErr)
	}
	violation := syscall.Errno(windows.ERROR_SHARING_VIOLATION)
	if !errors.Is(got.readFileErr, violation) {
		t.Errorf("os.ReadFile inside the window gave %v; want a sharing violation", got.readFileErr)
	}
	if !errors.Is(got.writeErr, violation) {
		t.Errorf("an os.OpenFile for writing inside the window gave %v; want a sharing violation", got.writeErr)
	}
}
