package account

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Source is the account file as it is on disk now, for a service that
// runs for longer than one edit of it.
//
// halostat-api read the file once, at start. An operator who removed a
// person, or set `disabled: true`, changed nothing until the next
// restart: the person could still log in, and every token they held,
// and every one they minted after `token revoke --principal`, still
// worked (DIVERGENCE 5.842). The handbook's procedure for disabling
// somebody immediately has no restart in it, and should not need one.
//
// So Current looks at the file each time it is asked, and reads it again
// when it has changed: a different file at the path, or the same one
// with a new size or modification time. A stat is cheap enough to make
// on every request; a parse is not, so it is made only on a change.
//
// The answer for a file that will not parse is an error, not the last
// good copy. The last good copy is the one that still holds the person
// somebody was in the middle of removing, and "the edit had a typo" is
// not a reason to keep them in. A caller refuses every local login and
// local token while it errs, and says why; certificate, LDAP and OIDC
// principals are not affected. An absent file is an empty set, as it is
// at start (Load): an estate that deletes the file has no local
// accounts.
//
// Steady says whether an answer has held still, for a caller about to do
// something permanent with it. A parse cannot tell a file that removes
// somebody from one read part-way through being written, cut after the
// account before theirs (DIVERGENCE 5.858.1); time can, because a write
// finishes and an edit stays.
type Source struct {
	path string
	now  func() time.Time

	mu     sync.Mutex
	info   os.FileInfo // what the cached answer was read from; nil before the first read and while absent
	absent bool        // the cached answer is the file's absence
	cur    *File
	err    error
	seen   time.Time // when the file was first seen as it is now
}

// OpenSource reads the file at path once, so that a service with a bad
// file refuses to start, as it did when it read the file only then.
func OpenSource(path string) (*Source, error) {
	return OpenSourceWithClock(path, time.Now)
}

// OpenSourceWithClock is OpenSource with the clock Steady measures by,
// for a test that cannot wait for it.
func OpenSourceWithClock(path string, now func() time.Time) (*Source, error) {
	s := &Source{path: filepath.Clean(path), now: now}
	if _, err := s.Current(); err != nil {
		return nil, err
	}
	return s, nil
}

// Path is where the file is read from.
func (s *Source) Path() string { return s.path }

// Current is the account file as it is now.
func (s *Source) Current() (*File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	info, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		if !s.absent || s.cur == nil {
			s.info, s.err, s.absent = nil, nil, true
			s.cur = &File{Path: s.path, Accounts: map[string]*Account{}}
			s.seen = s.now()
		}
		return s.cur, nil
	}
	if err != nil {
		return nil, err
	}
	if !s.absent && s.unchanged(info) {
		return s.cur, s.err
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	f, err := Load(raw, s.path)
	s.info, s.cur, s.err, s.absent, s.seen = info, f, err, false, s.now()
	if err != nil {
		s.cur = nil
	}
	return s.cur, s.err
}

// unchanged says whether info is the file the cached answer was read
// from: the same file, the same size, the same modification time.
func (s *Source) unchanged(info os.FileInfo) bool {
	return s.info != nil && os.SameFile(s.info, info) &&
		info.Size() == s.info.Size() && info.ModTime().Equal(s.info.ModTime())
}

// Steady says whether f, an answer Current gave, is still the file at the
// path and has been for at least d; when it is not, wait is how long to
// leave it before asking again.
//
// The time is this Source's own: how long since it first saw the file as
// it is, not the file's modification time. That can be set to anything,
// by `cp -p`, `touch -d` or a clock that was wrong, and is as coarse as
// the filesystem's, and an answer that is too old says "steady" of a
// file somebody is writing now. Seen later than written only makes a
// caller wait longer.
//
// The file is looked at again here, not taken from the last Current, so
// a write finished since f was read makes f unsteady even if nobody has
// asked for the new one.
func (s *Source) Steady(f *File, d time.Duration) (steady bool, wait time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f == nil || f != s.cur {
		return false, d
	}
	info, err := os.Stat(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if !s.absent {
			return false, d
		}
	case err != nil:
		return false, d
	case s.absent || !s.unchanged(info):
		return false, d
	}
	held := s.now().Sub(s.seen)
	if held >= d {
		return true, 0
	}
	return false, d - held
}

// Current makes a File its own Source: one loaded once and never read
// again, which is what a test, or a one-shot command, wants.
func (f *File) Current() (*File, error) { return f, nil }
