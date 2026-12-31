// Package keystore is the hub's record of who has asked to join and who
// has been let in: SPEC section 7.4's five states, on disk.
//
// One JSON file per node, named for the node, written atomically. A
// directory rather than a database because the thing an operator does at
// three in the morning is read it, and because a key store that cannot
// be recovered with `cat` is a key store that gets recovered by
// guessing.
package keystore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/pki"
)

// State is a key's position in the lifecycle of SPEC 7.4.
type State string

const (
	// Pending is a request received and not yet decided.
	Pending State = "pending"
	// Accepted is a certificate issued and valid.
	Accepted State = "accepted"
	// Rejected is an explicit refusal. The request is retained, because
	// the question an audit asks later is what was refused.
	Rejected State = "rejected"
	// Revoked is an acceptance withdrawn. The serial goes on the
	// denylist and stays in the record.
	Revoked State = "revoked"
	// Expired is a certificate past notAfter. It is derived from the
	// clock rather than stored, so a hub that was switched off does not
	// come back believing a year-old certificate is current.
	Expired State = "expired"
)

// States lists the lifecycle in the order an operator reads it.
var States = []State{Pending, Accepted, Rejected, Revoked, Expired}

// ValidState reports whether s is a state a record may be stored in.
// Expired is excluded: it is computed, never written.
func ValidState(s State) bool {
	switch s {
	case Pending, Accepted, Rejected, Revoked:
		return true
	}
	return false
}

// Source is how a node came to be enrolled, per SPEC 7.3.
type Source string

const (
	SourceManual   Source = "manual"
	SourceToken    Source = "token"
	SourceAttested Source = "attested"
)

// Record is one node's entry.
//
// The certificate request is kept whatever the outcome, so that a
// rejection can be explained and an acceptance can be re-derived.
type Record struct {
	NodeID      string    `json:"node_id"`
	State       State     `json:"state"`
	Source      Source    `json:"source"`
	Fingerprint string    `json:"fingerprint"`
	CSR         string    `json:"csr,omitempty"`
	Cert        string    `json:"cert,omitempty"`
	Serial      string    `json:"serial,omitempty"`
	NotAfter    time.Time `json:"not_after,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	FirstSeen   time.Time `json:"first_seen"`
	Updated     time.Time `json:"updated"`
	// TokenID names the bootstrap token that admitted this node, when
	// one did, so that revoking a leaked token can name what it let in.
	TokenID string `json:"token_id,omitempty"`
	// Superseded holds the serials renewals replaced, for as long as
	// their certificates would otherwise still be valid. The record
	// used to keep only the current serial, so the denylist entry a
	// renewal made for the old one lived in the hub's memory alone: a
	// restart forgot it, and a key rotated because it leaked worked
	// again for the rest of its life (issue 321, M-05). Keeping them
	// here is what lets LoadDenylist and the hub's reconcile loop put
	// them back. An entry is dropped once its certificate has expired,
	// because the handshake refuses it from then on regardless.
	Superseded []SupersededCert `json:"superseded,omitempty"`
	// CABundle is the fingerprint of each CA in the bundle the hub sent
	// with the certificate it last issued here: what the node was told to
	// trust. A CA rotation (SPEC 7.5) asks it of every record, because a
	// node that has not been sent the new CA will refuse the hub the
	// moment the hub's own certificate comes from it. Empty on a record
	// last issued to before rotations existed, which is read as "sent the
	// one CA there was".
	CABundle []string `json:"ca_bundle,omitempty"`

	// PQCSR, PQCert, PQSerial and PQNotAfter are the node's ML-DSA-87
	// certificate, issued beside the P-384 one under the ML-DSA-87 CA when
	// the node's request carried an ML-DSA-87 request bound to its P-384 key
	// (pki.CheckPQBinding). Empty for a node that sent none, and on a hub
	// without that CA. Each issue replaces both, so one record names at most
	// one live certificate of each kind (issue 1209, DIVERGENCE 5.804.3).
	PQCSR      string    `json:"pq_csr,omitempty"`
	PQCert     string    `json:"pq_cert,omitempty"`
	PQSerial   string    `json:"pq_serial,omitempty"`
	PQNotAfter time.Time `json:"pq_not_after,omitempty"`
}

// CurrentCert is a certificate a record holds now: its P-384 one, and its
// ML-DSA-87 one if it has one.
type CurrentCert struct {
	Serial   string
	NotAfter time.Time
	PEM      string
}

// Current lists the certificates the record holds now, P-384 first. Every
// place that denies, allows or lists a node's serial goes through this, so
// that the ML-DSA-87 serial cannot be left out of one of them.
func (r *Record) Current() []CurrentCert {
	var out []CurrentCert
	if r.Serial != "" {
		out = append(out, CurrentCert{Serial: r.Serial, NotAfter: r.NotAfter, PEM: r.Cert})
	}
	if r.PQSerial != "" {
		out = append(out, CurrentCert{Serial: r.PQSerial, NotAfter: r.PQNotAfter, PEM: r.PQCert})
	}
	return out
}

// Holds says whether serial is one of the certificates the record holds now.
func (r *Record) Holds(serial string) bool {
	for _, c := range r.Current() {
		if c.Serial == serial {
			return true
		}
	}
	return false
}

// SupersededCert is a certificate a renewal replaced before it expired.
type SupersededCert struct {
	Serial   string    `json:"serial"`
	NotAfter time.Time `json:"not_after"`
	// At is when it was replaced.
	At time.Time `json:"at"`
	// Issuer is pki.IssuerID of the certificate: which CA's revocation
	// list names it. Empty for one replaced before CA rotations existed,
	// when there was one CA (crlEntriesFor).
	Issuer string `json:"issuer,omitempty"`
	// Asked is true when the hub asked for the renewal that replaced it
	// (the node was behind the hub's CAs), so it does not count against
	// MaxSuperseded. It stays on the denylist like any other.
	Asked bool `json:"asked,omitempty"`
	// PQ is true for a replaced ML-DSA-87 certificate. It is denied like any
	// other, and does not count against MaxSuperseded: one renewal replaces
	// both of a node's certificates, and counts once.
	PQ bool `json:"pq,omitempty"`
}

// Live reports whether the certificate could still be presented at now:
// whether it still belongs on the denylist. An unknown notAfter is
// treated as live, so a record written without one fails closed.
func (s SupersededCert) Live(now time.Time) bool {
	return s.NotAfter.IsZero() || now.Before(s.NotAfter)
}

// Status is the record's state with the clock applied: an accepted
// certificate past its notAfter reports expired.
func (r *Record) Status(now time.Time) State {
	if r.State == Accepted && !r.NotAfter.IsZero() && now.After(r.NotAfter) {
		return Expired
	}
	return r.State
}

// ErrNotFound is returned for a node the hub has never heard from.
var ErrNotFound = errors.New("no such node in the key store")

// Store is a directory of records.
type Store struct {
	dir string
	// mu serialises this Store's own goroutines. It does nothing about
	// another process, and there always is one: `halostat-hub keys
	// accept|reject|revoke|delete` and `keys token` open the same
	// directory from the operator's shell while the hub is serving. This
	// comment used to say a lock file guarded against a second process.
	// There was no lock file, so a revocation from the CLI could be
	// overwritten by the hub renewing the same node a moment later, and
	// the node was left accepted with a fresh serial that no denylist
	// had ever seen. DIVERGENCE 5.323. Every read-modify-write now runs
	// inside locked, which takes mu and then an exclusive OS lock on
	// lockName, so the exclusion is the same between processes as
	// between goroutines.
	mu sync.Mutex

	// between, when set, runs inside each read-modify-write's critical
	// section, after the record is read and before it is written: the
	// window in which, before DIVERGENCE 5.323, another process's
	// decision could land and then be overwritten. It lets a test put a
	// second Store over the same directory -- which is what the hub and
	// `halostat-hub keys` are -- into exactly that window, instead of
	// hoping a loop finds it. Nil in production.
	between func(op, id string)

	// listed is the last List's records, kept while the directory has
	// not changed since. See List.
	listed *listSnapshot
	// listReads counts record files List has read, for the tests that
	// show it does not read them again. Guarded by mu.
	listReads int
	// listMargin is how long after the directory's mtime a List must
	// have looked for its snapshot to be kept. listCacheMargin, except
	// in the tests that turn it off to show what it is for.
	listMargin time.Duration
}

// listSnapshot is what List read, and the directory mtime it read it
// under.
type listSnapshot struct {
	mtime   time.Time
	records []*Record
}

// listCacheMargin is how far behind the clock the directory's mtime must
// be for a List to keep what it read. A file's timestamp is not
// precise: Linux takes it from a clock that moves every few
// milliseconds, and a filesystem may keep whole seconds. A write that
// lands in the same tick as the one List saw leaves the mtime as it
// was, and a snapshot kept then would hide that write until the next
// one. Read at least this long after the mtime, any later write
// carries a later mtime. Git's index has the same problem and the same
// answer.
const listCacheMargin = 2 * time.Second

func (s *Store) inWindow(op, id string) {
	if s.between != nil {
		s.between(op, id)
	}
}

// lockName is the file in the store's directory that every process
// writing the store locks. It is never written to: it exists to be
// locked, and the OS drops the lock when the holder exits, so a process
// that dies holding it leaves nothing to clean up.
const lockName = ".lock"

// locked runs fn holding the store against every other writer, in this
// process and in any other. fn may read and write records and tokens
// through the unexported get/put/getToken/putToken, which take no lock
// of their own.
//
// The lock covers the token directory as well as the records: it is
// one store to an operator, and SpendToken and RevokeToken have the
// same read-modify-write shape as Revoke and Renew.
// Locked runs fn holding the store's lock, which every issuance holds: what
// `keys rotate-ca` changes the hub's CA files under, so that no certificate
// is issued from a CA half-way through being replaced.
func (s *Store) Locked(fn func() error) error { return s.locked(fn) }

func (s *Store) locked(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.openLock()
	if err != nil {
		return err
	}
	defer f.Close()
	if err := lockFile(f); err != nil {
		return fmt.Errorf("locking the key store at %s: %w", s.dir, err)
	}
	defer unlockFile(f)
	return fn()
}

// tryLocked reports whether the store's lock could be taken at this
// moment, and releases it if it was. It is for the tests, which use it
// to show -- without timing anything -- that another Store, in this
// process or another, holds the lock.
func (s *Store) tryLocked() (bool, error) {
	f, err := s.openLock()
	if err != nil {
		return false, err
	}
	defer f.Close()
	ok, err := tryLockFile(f)
	if ok {
		unlockFile(f)
	}
	return ok, err
}

// openLock opens the lock file, creating it if this is the first write
// the store has seen. Read-write, because Solaris's fcntl lock needs a
// descriptor open for writing to take a write lock.
//
// It is handed to the directory's owner as every record is (#317,
// DIVERGENCE 5.285): `keys revoke` run as root is quite likely to be
// the first writer, and a root-owned 0600 lock file would make every
// write the hub's own account tried afterwards fail at the open.
//
// Through fileperm.OpenFile rather than os.OpenFile, so that 0600 is
// carried out as an ACL on Windows rather than becoming the read-only
// attribute; internal/fileperm's audit refused the os.OpenFile this
// first shipped with, on every CI leg.
func (s *Store) openLock() (*os.File, error) {
	path := filepath.Join(s.dir, lockName)
	f, err := fileperm.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening the key store's lock at %s: %w", path, err)
	}
	if err := fileperm.InheritOwnerOpen(f, path, s.dir); err != nil {
		f.Close()
		return nil, fmt.Errorf("handing the key store's lock at %s to its directory's owner: %w", path, err)
	}
	return f, nil
}

// Open prepares a store, creating the directory if it is absent.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, fmt.Errorf("the key store needs a directory")
	}
	// 0700: the requests are not secret, but who has asked to join is
	// not public either.
	if err := mkdirOwned(dir); err != nil {
		return nil, fmt.Errorf("creating the key store: %w", err)
	}
	return &Store{dir: dir}, nil
}

// mkdirOwned creates dir and any parents it is missing, each belonging to
// the account that owns the directory above it, and sets right a dir that
// an earlier run left owned by someone else.
//
// Files in the store already take their directory's owner (inheritOwner),
// which is correct, and is exactly what made a directory created wrongly
// into a trap: `halostat-hub keys token create` run as root made
// state_dir/keys/tokens as root:root 0700 inside the hub account's `keys`,
// every token file written into it then inherited root, and the hub could
// read none of them. Every token enrolment was refused with `permission
// denied` in the hub's log and nothing at all on the node. #317, DIVERGENCE
// 5.285.
//
// Parents are handled outermost first so each takes its owner from a parent
// that is already right. It changes nothing unless this process is root and
// the parent belongs to someone else.
func mkdirOwned(dir string) error {
	var made []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil {
			break
		}
		made = append(made, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	if err := fileperm.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for i := len(made) - 1; i >= 0; i-- {
		if err := fileperm.InheritOwner(made[i], filepath.Dir(made[i])); err != nil {
			return err
		}
	}
	if len(made) == 0 {
		return fileperm.InheritOwner(dir, filepath.Dir(dir))
	}
	return nil
}

// CheckTokens reports whether the token store can be read in full, which is
// what the hub needs before it can admit a node with a token. It returns nil
// when there are no tokens yet.
func (s *Store) CheckTokens() error {
	_, err := s.ListTokens()
	return err
}

// Dir is where the store lives, for a message that names it.
func (s *Store) Dir() string { return s.dir }

func (s *Store) path(nodeID string) (string, error) {
	if err := pki.ValidateNodeID(nodeID); err != nil {
		return "", err
	}
	return filepath.Join(s.dir, nodeID+".json"), nil
}

// Get returns one record.
func (s *Store) Get(nodeID string) (*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.get(nodeID)
}

func (s *Store) get(nodeID string) (*Record, error) {
	path, err := s.path(nodeID)
	if err != nil {
		return nil, err
	}
	raw, err := atomicfile.Read(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", nodeID, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("reading the record for %s: %w", nodeID, err)
	}
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("the record for %s at %s is not readable: %w", nodeID, path, err)
	}
	// A record whose file name and contents disagree is a record that
	// was moved by hand; the file name is the one the store indexes by.
	if rec.NodeID != nodeID {
		return nil, fmt.Errorf("the record at %s names %q, not %q", path, rec.NodeID, nodeID)
	}
	return &rec, nil
}

// Put writes a record, replacing any earlier one.
//
// It takes the store's lock, but only around the write: a caller that
// read the record first and decides from it has a read-modify-write
// that Put cannot protect. The Authority's decisions go through locked
// for that reason, and so should anything else that decides.
func (s *Store) Put(rec *Record) error {
	return s.locked(func() error { return s.put(rec) })
}

func (s *Store) put(rec *Record) error {
	if !ValidState(rec.State) {
		return fmt.Errorf("%q is not a state a record can be stored in", rec.State)
	}
	path, err := s.path(rec.NodeID)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding the record for %s: %w", rec.NodeID, err)
	}
	// The pending index's marker goes down before a pending record and
	// comes off after any other, so that a crash between the two can only
	// overcount. See pendingIndexName.
	if rec.State == Pending {
		if err := s.markPending(rec.NodeID); err != nil {
			return err
		}
	}
	if err := writeAtomic(path, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	if rec.State != Pending {
		s.unmarkPending(rec.NodeID)
	}
	return nil
}

// Delete removes a record entirely. SPEC 7.4 lists it as an operator
// action; it is the only one that loses the audit trail, so the caller
// is expected to have said so out loud.
//
// The serials the record names are written to the deleted certificates
// first, in the same critical section, so that no caller can delete a
// record and lose a certificate that still works. Authority.Delete is
// what the hub and the CLI call, because it also denylists them in this
// process; this is the floor under it.
func (s *Store) Delete(nodeID string) error {
	return s.locked(func() error {
		_, err := s.delete(nodeID, time.Now())
		return err
	})
}

// delete is Delete for a caller that holds the lock. It returns what it
// kept.
func (s *Store) delete(nodeID string, now time.Time) ([]DeletedCert, error) {
	path, err := s.path(nodeID)
	if err != nil {
		return nil, err
	}
	rec, err := s.get(nodeID)
	if err != nil {
		return nil, err
	}
	kept := tombstones(rec, now)
	if len(kept) > 0 {
		if err := mkdirOwned(s.deletedDir()); err != nil {
			return nil, fmt.Errorf("creating the deleted certificates directory: %w", err)
		}
	}
	for _, d := range kept {
		if err := s.putDeleted(d); err != nil {
			return nil, err
		}
	}
	if err := os.Remove(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%s: %w", nodeID, ErrNotFound)
		}
		return nil, fmt.Errorf("deleting the record for %s: %w", nodeID, err)
	}
	s.unmarkPending(nodeID)
	return kept, nil
}

// List returns every record, in node ID order.
//
// It keeps what it read while the store's directory is unchanged,
// because the hub calls it for every job it dispatches: targetableNodes
// resolves a target against it. Reading and parsing every record each
// time, holding mu, made each dispatch cost one file read per enrolled
// node and let only one dispatch at a time pay it. On a hub with 8,000
// nodes a reaction that dispatched a job took one to five seconds, and
// the reactor managed about eight a second (DIVERGENCE 5.669).
//
// The directory's mtime is the signal, because every change to a record
// is visible there: put writes a new file beside the record and renames
// it over, delete removes it, and so does `halostat-hub keys`, which
// writes this directory from another process while the hub serves. A
// record rewritten in place by hand would not be seen; nothing in this
// project writes one that way. A snapshot is kept only when it was read
// listCacheMargin after the mtime it saw, so that a coarse timestamp
// cannot hide a write (see listCacheMargin).
//
// The records are copies, so a caller that changes one does not change
// what the next caller is given.
func (s *Store) List() ([]*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	return copyRecords(records), nil
}

// Accepted is the IDs of the nodes whose records are accepted at now,
// in node ID order: a record accepted whose certificate has expired is
// not, as Record.Status says.
//
// It is List for a caller that needs only that, and it exists because
// the hub is one. Every job it dispatches resolves its target against
// the nodes it could send to, and through List that copied every
// node's record to read one field of each: 8,000 records a dispatch on
// the AWS lab, where a goroutine dump found reactor workers in
// copyRecords after 5.669 (DIVERGENCE 5.668.1). A string cannot be
// changed through the slice, so this hands out the IDs from the kept
// snapshot without copying the records, and a caller cannot alter what
// the next one sees.
func (s *Store) Accepted(now time.Time) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(records))
	for _, r := range records {
		if r.Status(now) == Accepted {
			out = append(out, r.NodeID)
		}
	}
	return out, nil
}

// snapshot is every record, from the kept snapshot while the directory
// is unchanged and read afresh otherwise; the records are the
// snapshot's own, so a caller must not change them or hand them out.
// The caller holds mu.
func (s *Store) snapshot() ([]*Record, error) {
	info, err := os.Stat(s.dir)
	if err != nil {
		return nil, fmt.Errorf("reading the key store at %s: %w", s.dir, err)
	}
	mtime := info.ModTime()
	if s.listed != nil && s.listed.mtime.Equal(mtime) {
		return s.listed.records, nil
	}
	looked := time.Now()
	records, err := s.list()
	if err != nil {
		s.listed = nil
		return nil, err
	}
	margin := s.listMargin
	if margin == 0 {
		margin = listCacheMargin
	}
	s.listed = nil
	if margin > 0 && looked.Sub(mtime) >= margin {
		s.listed = &listSnapshot{mtime: mtime, records: records}
	}
	return records, nil
}

func copyRecords(in []*Record) []*Record {
	out := make([]*Record, len(in))
	for i, r := range in {
		c := *r
		c.Superseded = append([]SupersededCert(nil), r.Superseded...)
		out[i] = &c
	}
	return out
}

// list is List for a caller that holds the lock.
func (s *Store) list() ([]*Record, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("reading the key store at %s: %w", s.dir, err)
	}
	var out []*Record
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		nodeID := e.Name()[:len(e.Name())-len(".json")]
		s.listReads++
		rec, err := s.get(nodeID)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out, nil
}

// writeAtomic writes a store record, owned by the account the store
// directory belongs to.
//
// The ownership step has to happen before the rename -- otherwise the
// record is briefly reachable at its final path by the wrong account, and
// is then left owned by the wrong one -- which is why this goes through
// atomicfile.WritePrepared rather than atomicfile.Write.
//
// It used to be a copy of the whole of atomicfile.Write with that one step
// added, and the copy had drifted: it chmod'd the temporary file directly
// instead of going through internal/fileperm, so a record written 0600 on
// Windows got the read-only attribute and its directory's inherited ACL,
// and it never synced the directory after the rename. DIVERGENCE 5.144.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	return atomicfile.WritePrepared(path, data, mode, func(tmp *os.File) error {
		return fileperm.InheritOwnerFile(tmp, filepath.Dir(path))
	})
}

// InheritOwner gives a file its directory's owner and group, when this
// process is root and the directory belongs to someone else. It is
// inheritOwner, for a file outside the store that a root command writes
// and the hub's own account must read: the policy that
// `keys operator create --admin` writes is the one there is.
func InheritOwner(path, dir string) error { return fileperm.InheritOwner(path, dir) }

// AcceptedAmong is Accepted for the ids asked about: those of them whose
// records are accepted at now, in the order asked.
//
// A dispatch to one named node listed and sorted every accepted node to
// find it. The snapshot is in node ID order, so each id is a binary
// search (DIVERGENCE 5.762).
func (s *Store) AcceptedAmong(now time.Time, ids []string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		i, found := slices.BinarySearchFunc(records, id, func(r *Record, id string) int {
			return strings.Compare(r.NodeID, id)
		})
		if found && records[i].Status(now) == Accepted {
			out = append(out, id)
		}
	}
	return out, nil
}
