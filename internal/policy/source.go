package policy

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/yaml"
)

// DefaultSettle is how long a changed policy file must stay as it is
// before a Source adopts it; see Source.
const DefaultSettle = time.Second

// Source is the policy file as it is on disk now, for a service that runs
// for longer than one edit of it.
//
// halostat-api read `policy.yaml` once, at start, so taking a role away in
// it reached nothing until a restart: a login went on being given the
// role, for a token that lasts `token_lifetime` (DIVERGENCE 5.909). The
// account file has been read again on change since 5.842; this is the
// same for the policy (5.979).
//
// Current looks at the file each time it is asked and reads it again
// when it has changed: a different file at the path, or the same one with
// a new size or modification time. A stat is cheap enough for every
// request; a parse is made only on a change.
//
// Two things differ from the account file, and both are because a policy
// can grant:
//
//   - A changed file is adopted only once it has stayed as it is for the
//     settle time. A policy has deny lists (`deny_sls`, `deny_env`,
//     `deny_kwargs`), and a file read part-way through being written in
//     place can parse with a rule whose deny list was cut short, which
//     grants what the whole file refuses. Until the change settles, the
//     policy adopted before it is the answer. A write finishes in far
//     less than a second; an edit stays.
//   - A file that does not parse once settled is an error, not the last
//     good copy, as for accounts: the last good copy is the one that
//     still holds the grant somebody was removing. A caller authorizes
//     nothing while it errs, and says why.
//
// An absent file is a nil policy, which authorizes nothing, as at start.
type Source struct {
	path    string
	now     func() time.Time
	settle  time.Duration
	prepare func(*Policy)
	report  func(warnings []yaml.Warning, err error)

	mu      sync.Mutex
	info    os.FileInfo // what the adopted answer was read from; nil while absent
	absent  bool
	cur     *Policy
	err     error
	pending os.FileInfo // a change not yet settled
	since   time.Time   // when pending was first seen
}

// SourceOptions configures a Source. Prepare is applied to every policy
// adopted, before it is answered (halostat-api gives it the function
// catalog). Report is told of every read: its warnings, or why it failed.
// Now and Settle default to the clock and DefaultSettle.
type SourceOptions struct {
	Prepare func(*Policy)
	Report  func(warnings []yaml.Warning, err error)
	Now     func() time.Time
	Settle  time.Duration
}

// OpenSource reads the policy at path once, with no settle time, so that
// a service with a bad file refuses to start, as it did when it read the
// file only then.
func OpenSource(path string, opts SourceOptions) (*Source, error) {
	s := &Source{path: filepath.Clean(path), now: opts.Now, settle: opts.Settle,
		prepare: opts.Prepare, report: opts.Report}
	if s.now == nil {
		s.now = time.Now
	}
	if s.settle <= 0 {
		s.settle = DefaultSettle
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	info, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.absent = true
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := s.adopt(info); err != nil {
		return nil, err
	}
	return s, nil
}

// Path is where the policy is read from.
func (s *Source) Path() string { return s.path }

// Current is the policy as it is now: nil, with no error, when there is
// no file.
func (s *Source) Current() (*Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	info, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		// Taking the file away takes every grant away at once: there is
		// nothing half-written to wait out.
		s.info, s.cur, s.err, s.absent, s.pending = nil, nil, nil, true, nil
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !s.absent && same(s.info, info) {
		s.pending = nil
		return s.cur, s.err
	}
	if !same(s.pending, info) {
		s.pending, s.since = info, s.now()
	}
	if s.now().Sub(s.since) < s.settle {
		return s.cur, s.err
	}
	_ = s.adopt(info)
	return s.cur, s.err
}

// adopt reads the file described by info and makes it the answer. Called
// with mu held.
func (s *Source) adopt(info os.FileInfo) error {
	s.pending = nil
	s.info, s.absent = info, false
	raw, err := os.ReadFile(s.path)
	if err != nil {
		s.cur, s.err = nil, err
		s.tell(nil, err)
		return err
	}
	loaded, warnings, err := Load(raw, s.path)
	if err != nil {
		s.cur, s.err = nil, err
		s.tell(warnings, err)
		return err
	}
	if s.prepare != nil {
		s.prepare(loaded)
	}
	s.cur, s.err = loaded, nil
	s.tell(warnings, nil)
	return nil
}

func (s *Source) tell(warnings []yaml.Warning, err error) {
	if s.report != nil {
		s.report(warnings, err)
	}
}

// same says whether b is the file a was: the same file, the same size, the
// same modification time.
func same(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) &&
		a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}
