// Package atomicfile replaces a file's contents in one step, and reads a
// file that something else may be replacing at that moment.
//
// Six packages had their own copy of the same write-a-temp-file-and-
// rename helper. All six were correct on unix, where rename(2) is atomic
// and cannot fail because somebody has the destination open, and all six
// were wrong on Windows, where it can and does. The hub met it first:
// a delivery being recorded while the API served the same job produced
//
//	could not record a delivery  error=rename ...\.job.json.4094326449 ...\job.json: Access is denied.
//	reading the returns for ...  open ...\returns\web1.example.json: The process cannot access the file because it is being used by another process.
//
// which are the two sides of one race. MoveFileEx has to open the
// destination for delete with no sharing; a reader holding it open makes
// that fail, and while it holds it a reader's open fails instead. Neither
// error mentions the other party, and neither is recoverable by the
// caller, so both are handled here rather than at eighteen call sites.
package atomicfile

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Write replaces path with data, atomically as far as any reader is
// concerned: a reader sees either the old contents or the new, never a
// partial write and never an empty file.
//
// The temporary file is created in the destination's own directory,
// because a rename across filesystems is not atomic and on some is not
// permitted at all.
func Write(path string, data []byte, mode os.FileMode) error {
	return WritePrepared(path, data, mode, nil)
}

// WritePrepared is Write with one step inserted between the finished
// temporary file and the rename.
//
// It exists for one caller, and for a reason worth stating rather than
// generalising: internal/keystore has to hand its records to the account
// the store directory belongs to, and it has to do that *before* the
// rename, or the record is briefly reachable at its final path by the
// wrong account and is then left owned by the wrong one. There is no way
// to express that from outside this function, so keystore had its own
// copy of the whole helper -- and that copy had drifted in the two ways a
// copy does.
//
// It called `tmp.Chmod(mode)` rather than internal/fileperm, so on
// Windows a record written with mode 0600 got the read-only attribute and
// whatever ACL it inherited from its directory: the mode said private and
// the file was not. And it never synced the directory after the rename,
// so a power loss could leave a record with no name.
//
// `prepare` receives the temporary file, still open, and may be nil. Not
// its name: the directory may be an account's, which can put a link at
// that name (DIVERGENCE 5.887).
// DIVERGENCE 5.144.
//
// At most MaxConcurrentWrites of these run at once in a process, and
// the rest wait; see gate.go for why. `prepare` runs inside that bound,
// so it must not write through this package itself.
func WritePrepared(path string, data []byte, mode os.FileMode, prepare func(tmp *os.File) error) error {
	return Bounded(func() error { return writePrepared(path, data, mode, prepare) })
}

func writePrepared(path string, data []byte, mode os.FileMode, prepare func(tmp *os.File) error) error {
	return writeAll([]File{{Path: path, Data: data, Mode: mode, Prepare: prepare}})
}

// File is one file of a WriteAll: what Write takes, and WritePrepared's
// prepare, which may be nil.
type File struct {
	Path    string
	Data    []byte
	Mode    os.FileMode
	Prepare func(tmp *os.File) error
}

// WriteAll replaces several files that must agree -- a certificate and its
// key -- so that the moment a reader can see some replaced and others not
// is as short as this package can make it.
//
// # Why this exists
//
// `keys operator create` replaced an operator's key and then its
// certificate with two calls to Write, and between the key's rename and
// the certificate's sat a directory fsync, a whole temporary file created,
// written and fsynced, and its close. On a loaded FreeBSD VM that took more
// than the second loadPair waits for a pair to settle, and an operator
// command failed with "do not go together" on a pair that was sound a
// moment later: 1 of 26,312 loads, on CI's FreeBSD race leg (DIVERGENCE
// 5.866.1). The reader's retry was sized for a gap the writer did not keep.
//
// # What it does
//
// Two phases. Every file is prepared first, exactly as Write prepares one:
// a temporary file in its destination's directory, the mode, the data, the
// replaced file's extended attributes, Prepare, fsync, close. Only when
// every one of them is finished are they renamed, one after another with
// nothing between the renames, and then each distinct directory is
// fsynced once. Write is WriteAll of one file, so the two share one
// preparation and one commit and cannot drift apart, which is how
// internal/keystore's copy of this code went wrong (5.144).
//
// # What it cannot do
//
// Make two renames one. A reader can still find one file replaced and the
// next not, for the time between two rename(2) calls rather than the time
// of a synced write, so a reader of a pair keeps its retry. On Windows
// each rename is Rename, which waits up to retryWindow for a reader that
// holds that destination open, so there the gap can include that wait.
//
// # When it fails
//
//   - **A preparation fails:** nothing is renamed, every temporary file is
//     removed, and the error names the file whose preparation failed. The
//     files on disk are exactly what they were.
//   - **The first rename fails:** the same. Nothing was replaced.
//   - **A later rename fails:** the files before it are replaced and stay
//     replaced, and the error is a *PartialReplaceError that lists which
//     were and which were not. The temporary files not renamed are
//     removed. There is no rollback, because there is nothing to roll back
//     to: rename(2) unlinked each old file as it replaced it, and putting
//     one back would be another rename that can fail in the same way, with
//     less reason to think it would not. A caller that writes a key before
//     its certificate knows from the error that it holds the new key beside
//     the old certificate, and says so.
//
// So an error that is not a *PartialReplaceError means no file changed.
//
// # Durability
//
// Each temporary file is fsynced before any rename, so a crash never
// leaves a file of zeroes under a final name. The renames are made durable
// by the directory fsyncs at the end, after all of them, so a crash during
// the renames may keep any subset of them -- POSIX does not promise the
// order in which renames in one directory reach the disk. Write's
// sequence, one fsync per file, did promise an order, and a caller whose
// crash recovery depends on the last file being durable only if the
// earlier ones are must keep calling Write once per file:
// internal/treesign's Store.Save is one, where the record is the commit
// point.
//
// The whole call holds one MaxConcurrentWrites slot, not one per file, so a
// WriteAll of many files cannot wait on itself for a second slot.
func WriteAll(files ...File) error {
	return Bounded(func() error { return writeAll(files) })
}

// PartialReplaceError is a WriteAll whose renames stopped partway: Replaced
// hold the new contents, NotReplaced the old, in the order they were
// given. See WriteAll.
type PartialReplaceError struct {
	Replaced    []string
	NotReplaced []string
	Err         error
}

func (e *PartialReplaceError) Error() string {
	return fmt.Sprintf("writing %s: %v; %s replaced, and %s not",
		e.NotReplaced[0], e.Err, strings.Join(e.Replaced, ", "), strings.Join(e.NotReplaced, ", "))
}

func (e *PartialReplaceError) Unwrap() error { return e.Err }

func writeAll(files []File) error {
	temps := make([]string, 0, len(files))
	renamed := 0
	// A temporary name is removed only when the rename has not taken it.
	// It used to be removed unconditionally, by a defer that also ran
	// after a successful rename, when the name no longer exists: unlink
	// fails with ENOENT and Go's os.Remove then tries rmdir too, so every
	// successful write paid two lookups of its directory for nothing.
	//
	// That is cheap alone and expensive where it was measured: a hub files
	// every return of a job into one directory, and on FreeBSD a lookup
	// takes the directory vnode's lock shared, so those two lookups queued
	// behind every create and rename of 20,000 returns (`procstat -kk`
	// showed threads in `rmdir` waiting in `lockmgr_slock_hard`).
	// DIVERGENCE 5.659.
	defer func() {
		for _, name := range temps[renamed:] {
			_ = removeTemp(name)
		}
	}()
	for _, f := range files {
		name, err := prepareTemp(f)
		if name != "" {
			temps = append(temps, name)
		}
		if err != nil {
			return err
		}
	}
	// Nothing between these renames but the loop: no write, no fsync, no
	// close. That is the point of the function, and the gap test holds it.
	for i, f := range files {
		trace("rename", f.Path)
		if err := Rename(temps[i], f.Path); err != nil {
			syncDirs(files[:renamed])
			if renamed == 0 {
				return fmt.Errorf("writing %s: %w", f.Path, err)
			}
			return &PartialReplaceError{
				Replaced:    paths(files[:renamed]),
				NotReplaced: paths(files[renamed:]),
				Err:         err,
			}
		}
		renamed++
	}
	syncDirs(files)
	return nil
}

// prepareTemp does everything to one file of a WriteAll but rename it, and
// returns the temporary file's name, which is not empty once the file was
// created, whether or not the rest succeeded: the caller removes it.
func prepareTemp(f File) (string, error) {
	path := f.Path
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return "", fmt.Errorf("writing %s: %w", path, err)
	}
	name := tmp.Name()
	if err := chmodTemp(tmp, f.Mode); err != nil {
		tmp.Close()
		return name, fmt.Errorf("writing %s: %w", path, err)
	}
	if _, err := tmp.Write(f.Data); err != nil {
		tmp.Close()
		return name, fmt.Errorf("writing %s: %w", path, err)
	}
	if beforeAttributes != nil {
		beforeAttributes(name)
	}
	// A file that is being replaced hands its extended attributes -- SELinux
	// context, POSIX ACLs, user attributes -- to its successor, before
	// `prepare` so that prepare has the last word. DIVERGENCE 5.492.
	//
	// On the open file, not on its name, and before the close. The
	// directory may be an account's, and the account can rename the
	// temporary name away and put a link to another file there at any
	// moment; a copy by name after the close put the ACL it chose, and the
	// caller's mode, on that other file (DIVERGENCE 5.566). The descriptor
	// is the file this function created whatever its name now says.
	if err := keepExtendedAttributes(tmp, path, f.Mode); err != nil {
		tmp.Close()
		return name, fmt.Errorf("writing %s: %w", path, err)
	}
	// `prepare` gets the open file, not its name, for the reason the
	// attributes above do: the directory may be an account's, which can
	// rename the temporary name away and put a link to /etc/shadow there,
	// and a chown by name after the close gave that file to the account
	// (finding 64 of the 2026-12-10 audit, DIVERGENCE 5.887).
	if f.Prepare != nil {
		if err := f.Prepare(tmp); err != nil {
			tmp.Close()
			return name, fmt.Errorf("writing %s: %w", path, err)
		}
	}
	// Sync before the rename, so that a crash between the two leaves the
	// old file rather than a new one full of zeroes. After the attributes
	// and prepare, so that it covers them too.
	trace("sync", path)
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return name, fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return name, fmt.Errorf("writing %s: %w", path, err)
	}
	return name, nil
}

// syncDirs fsyncs each distinct directory of files once, so that the
// renames survive a power loss rather than leaving a file with no name.
// Best effort: a directory cannot be opened for reading on Windows, and a
// filesystem that refuses the sync is not a reason to report a write that
// succeeded as failed.
func syncDirs(files []File) {
	done := map[string]bool{}
	for _, f := range files {
		dir := filepath.Dir(f.Path)
		if done[dir] {
			continue
		}
		done[dir] = true
		trace("dirsync", dir)
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			d.Close()
		}
	}
}

func paths(files []File) []string {
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = f.Path
	}
	return out
}

// traceStep, when a test sets it, is told of every fsync and rename a
// write makes, in order: "sync" with the file's final path, "rename", and
// "dirsync" with the directory. It is how the gap test sees that nothing
// slow sits between a WriteAll's renames.
var traceStep func(step, path string)

func trace(step, path string) {
	if traceStep != nil {
		traceStep(step, path)
	}
}

// removeTemp and removeTempIn remove a temporary file that was not renamed
// into place. Variables so that a test can count the calls: a removal
// after a successful write is the cost this package must not pay.
var (
	removeTemp   = os.Remove
	removeTempIn = func(root *os.Root, name string) error { return root.Remove(name) }
)

// beforeAttributes, when a test sets it, runs with the temporary file's
// name after its contents are written and before the replaced file's
// attributes are copied onto it -- while it is still open. It stands in for the account that owns
// the directory, which can rename that name away and put something else
// there at that moment (DIVERGENCE 5.566).
var beforeAttributes func(tmpName string)
