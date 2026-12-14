package account

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// Source is the account file as it is on disk now, for a service that
// runs for longer than one edit of it.
//
// halite-api read the file once, at start. An operator who removed a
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
type Source struct {
	path string

	mu   sync.Mutex
	info os.FileInfo // what the cached answer was read from; nil before the first read
	cur  *File
	err  error
}

// OpenSource reads the file at path once, so that a service with a bad
// file refuses to start, as it did when it read the file only then.
func OpenSource(path string) (*Source, error) {
	s := &Source{path: filepath.Clean(path)}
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
		s.info, s.err = nil, nil
		if s.cur == nil || len(s.cur.Accounts) != 0 {
			s.cur = &File{Path: s.path, Accounts: map[string]*Account{}}
		}
		return s.cur, nil
	}
	if err != nil {
		return nil, err
	}
	if s.info != nil && os.SameFile(s.info, info) &&
		info.Size() == s.info.Size() && info.ModTime().Equal(s.info.ModTime()) {
		return s.cur, s.err
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	f, err := Load(raw, s.path)
	s.info, s.cur, s.err = info, f, err
	if err != nil {
		s.cur = nil
	}
	return s.cur, s.err
}

// Current makes a File its own Source: one loaded once and never read
// again, which is what a test, or a one-shot command, wants.
func (f *File) Current() (*File, error) { return f, nil }
