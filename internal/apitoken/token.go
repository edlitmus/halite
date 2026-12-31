// Package apitoken is the token handling of SPEC section 23.6: what the
// API hands an operator in exchange for credentials.
//
// Named for what it is rather than `token`, because the enrollment
// bootstrap tokens of SPEC 7.3 already live in the key store and the
// two are not the same thing. One admits a machine to the estate once;
// this one carries an operator's authority for a working day.
package apitoken

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/fileperm"
)

// Token is one issued token, as it is stored.
//
// The secret is not here and never was: what is stored is its digest,
// so that a stolen token file is not a set of working credentials. The
// same reasoning as a password file, for the same reason.
type Token struct {
	// ID names the token for revocation and for the audit, and is not
	// secret.
	ID string `json:"id"`
	// Digest is SHA-256 of the secret, hex.
	Digest string `json:"digest"`
	// Principal is who the token speaks for.
	Principal string `json:"principal"`
	// Roles are frozen at issue. A role added to the principal
	// afterwards does not widen a token already in someone's hands,
	// and a role taken away is a reason to revoke rather than a change
	// that quietly applies. SPEC 23.6.
	Roles []string `json:"roles,omitempty"`

	Issued time.Time `json:"issued"`
	// Expires is the absolute expiry: the token stops at this moment
	// whatever it has been doing.
	Expires time.Time `json:"expires"`
	// IdleFor is how long the token may go unused before it stops.
	// Zero means only the absolute expiry applies.
	IdleFor time.Duration `json:"idle_for,omitempty"`
	// LastUsed moves as the token is used, for the idle expiry.
	//
	// In the record it is only ever the moment of issue. The moving
	// value lives beside the record, in `<id>.last_used`, and Get folds
	// it back in: see touch for why the record itself must not be
	// rewritten on every request.
	LastUsed time.Time `json:"last_used,omitempty"`

	// SourceCIDR binds the token to a network. Empty means anywhere.
	SourceCIDR string `json:"source_cidr,omitempty"`

	// Revoked records a withdrawal, kept rather than deleted so that an
	// audit can say what was withdrawn and when.
	Revoked   bool      `json:"revoked,omitempty"`
	RevokedAt time.Time `json:"revoked_at,omitempty"`
}

// ErrNotFound is returned for a token this store has never issued.
var ErrNotFound = errors.New("no such token")

// Live reports whether a token may be used at a moment.
func (t *Token) Live(now time.Time) bool { return t.Why(now) == "" }

// Why says why a token may not be used, or empty when it may.
//
// A sentence rather than a boolean, because "your token does not work"
// is the least useful thing an API can say to someone at three in the
// morning.
func (t *Token) Why(now time.Time) string {
	switch {
	case t.Revoked:
		return "this token was revoked"
	case !t.Expires.IsZero() && !now.Before(t.Expires):
		return "this token expired at " + t.Expires.UTC().Format(time.RFC3339)
	case t.IdleFor > 0 && !t.LastUsed.IsZero() && now.Sub(t.LastUsed) > t.IdleFor:
		return fmt.Sprintf("this token went unused for longer than %s", t.IdleFor)
	}
	return ""
}

// AllowsSource reports whether a token may be used from an address.
func (t *Token) AllowsSource(remote string) bool {
	if t.SourceCIDR == "" {
		return true
	}
	host := remote
	if h, _, err := net.SplitHostPort(remote); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	_, network, err := net.ParseCIDR(t.SourceCIDR)
	if err != nil {
		return false
	}
	return network.Contains(ip)
}

// Options are what to issue.
type Options struct {
	Principal string
	Roles     []string
	// Lifetime is the absolute expiry. Zero takes DefaultLifetime.
	Lifetime time.Duration
	// IdleFor is the idle expiry. Zero takes DefaultIdle.
	IdleFor time.Duration
	// SourceCIDR binds the token to a network.
	SourceCIDR string
}

// The defaults of SPEC 23.6: a working day, and an afternoon of not
// using it.
const (
	DefaultLifetime = 12 * time.Hour
	DefaultIdle     = 4 * time.Hour
)

// Store keeps issued tokens on disk.
type Store struct {
	dir string
	Now func() time.Time

	// between, when set, runs in the middle of a read-modify-write:
	// in Redeem after the record is read and checked and before the
	// idle clock is written, and in Revoke after the record is read and
	// before it is written back. It exists so a test can put another
	// writer -- another Store on the same directory, which is what a
	// second process is -- exactly into the window the race needs,
	// rather than hoping a tight loop finds it. Nil in production.
	between func(op string, id string)
}

// Open prepares the store.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, fmt.Errorf("the token store needs a directory")
	}
	// 0700: the digests are not credentials, but the set of live
	// principals is worth keeping to the service account.
	if err := fileperm.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the token store: %w", err)
	}
	return &Store{dir: dir}, nil
}

// Dir is where the tokens live.
func (s *Store) Dir() string { return s.dir }

func (s *Store) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Store) path(id string) (string, error) {
	if s == nil || s.dir == "" {
		return "", fmt.Errorf("this service keeps no tokens")
	}
	if !isHex(id) || len(id) != 32 {
		return "", fmt.Errorf("that is not a token identifier")
	}
	return filepath.Join(s.dir, id+".json"), nil
}

// Issue mints a token and returns the record and the secret.
//
// The secret is returned once, here, and never again: what is stored is
// its digest, so a store that is read cannot be replayed.
func (s *Store) Issue(opts Options) (*Token, string, error) {
	if opts.Principal == "" {
		return nil, "", fmt.Errorf("a token needs a principal")
	}
	if opts.SourceCIDR != "" {
		if _, _, err := net.ParseCIDR(opts.SourceCIDR); err != nil {
			return nil, "", fmt.Errorf("%q is not a network: %w", opts.SourceCIDR, err)
		}
	}

	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, "", err
	}
	// 256 bits, as SPEC 23.6 requires.
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return nil, "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)

	lifetime := opts.Lifetime
	if lifetime <= 0 {
		lifetime = DefaultLifetime
	}
	idle := opts.IdleFor
	if idle < 0 {
		idle = 0
	} else if idle == 0 {
		idle = DefaultIdle
	}

	now := s.now()
	t := &Token{
		ID:         hex.EncodeToString(idBytes),
		Digest:     Digest(secret),
		Principal:  opts.Principal,
		Roles:      append([]string(nil), opts.Roles...),
		Issued:     now,
		Expires:    now.Add(lifetime),
		IdleFor:    idle,
		LastUsed:   now,
		SourceCIDR: opts.SourceCIDR,
	}
	if err := s.put(t); err != nil {
		return nil, "", err
	}
	// After the record, so that an entry never names a record that is
	// not there yet. A failure here leaves a record nothing can redeem,
	// and the secret is not handed out.
	if err := s.index(t); err != nil {
		return nil, "", err
	}
	return t, secret, nil
}

// Digest is how a secret is stored and looked up.
func Digest(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// indexDir holds one file per token, named for the token's digest and
// holding its identifier, so that Redeem can go from a presented secret to
// its record without reading any other.
//
// The digest is SHA-256 of a 256-bit secret, and it is already in every
// record in the clear; a file named for it puts nothing in a directory
// listing that reading the records did not. The secret itself is still
// never a filename.
const indexDir = "by-digest"

func (s *Store) indexPath(digest string) (string, error) {
	if !isHex(digest) || len(digest) != sha256.Size*2 {
		return "", fmt.Errorf("that is not a token digest")
	}
	return filepath.Join(s.dir, indexDir, digest), nil
}

// index writes a token's entry in the digest index.
func (s *Store) index(t *Token) error {
	path, err := s.indexPath(t.Digest)
	if err != nil {
		return err
	}
	if err := fileperm.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("creating the token index: %w", err)
	}
	return writeAtomic(path, []byte(t.ID), 0o600)
}

// Reindex writes the index entry of every record that has none, and
// reports how many it wrote. The API runs it at start, so that a token
// issued before the index existed still works.
//
// It is the API's to run and not the command line's: the command line is
// usually root, and an entry it wrote would be root's, 0600, and
// unreadable to the API it was written for -- a working token refused.
func (s *Store) Reindex() (int, error) {
	tokens, err := s.List()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, t := range tokens {
		path, err := s.indexPath(t.Digest)
		if err != nil {
			continue
		}
		if _, err := os.Stat(path); err == nil {
			continue
		}
		if err := s.index(t); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// lookup returns the identifier the index holds for a digest.
func (s *Store) lookup(digest string) (string, error) {
	path, err := s.indexPath(digest)
	if err != nil {
		return "", err
	}
	raw, err := atomicfile.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func (s *Store) put(t *Token) error {
	path, err := s.path(t.ID)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return writeAtomic(path, raw, 0o600)
}

// Get reads one token by its identifier.
func (s *Store) Get(id string) (*Token, error) {
	path, err := s.path(id)
	if err != nil {
		return nil, err
	}
	raw, err := atomicfile.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	var t Token
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("the record for %s is unreadable: %w", id, err)
	}
	if at := s.lastUsed(id); at.After(t.LastUsed) {
		t.LastUsed = at
	}
	return &t, nil
}

// Redeem finds the token a secret belongs to, checks it, and moves its
// idle clock.
//
// The lookup goes through the digest index: one small file and one
// record, whatever the size of the store. It used to list and parse every
// token file in the store to find the one whose digest matched, on every
// request, and a request carrying a made-up token is one the API answers
// to anybody who can reach its port: 257 ms a request at 5,000 tokens on
// beastie, growing with the store (issue 321, M-07; DIVERGENCE 5.395).
// The record the index names is still checked against the digest, so an
// entry that is wrong -- edited, or naming a record since replaced --
// refuses the secret rather than admitting it as another token.
//
// Redeem never writes the token's record. It used to: it set LastUsed
// and wrote the whole record back, on every authenticated request. A
// revocation landing between that read and that write -- from
// `halostat-api token revoke`, a separate process, or from a logout in
// this one -- was then overwritten by the stale copy with Revoked
// false, and the revoked token worked again with nothing in any log to
// say so. DIVERGENCE 5.303. The idle clock now goes to its own file
// (touch), so the only writer of a record after Issue is Revoke, and the
// only thing Revoke writes is Revoked true. No interleaving of any
// number of processes can turn that back, which is why there is no lock
// here: a lock would have to be held by every writer in every process,
// and the one that forgot would reopen the hole.
func (s *Store) Redeem(secret, remote string) (*Token, error) {
	if secret == "" {
		return nil, fmt.Errorf("no token was presented")
	}
	if s == nil || s.dir == "" {
		return nil, fmt.Errorf("this service keeps no tokens")
	}
	notOurs := errors.New("that token is not one this service issued")
	want := Digest(secret)
	id, err := s.lookup(want)
	if errors.Is(err, ErrNotFound) {
		return nil, notOurs
	}
	if err != nil {
		return nil, err
	}
	t, err := s.Get(id)
	if errors.Is(err, ErrNotFound) {
		return nil, notOurs
	}
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(t.Digest), []byte(want)) != 1 {
		return nil, notOurs
	}
	now := s.now()
	if why := t.Why(now); why != "" {
		return nil, errors.New(why)
	}
	if !t.AllowsSource(remote) {
		return nil, fmt.Errorf("this token is bound to %s", t.SourceCIDR)
	}
	if s.between != nil {
		s.between("redeem", t.ID)
	}
	if err := s.touch(t.ID, now); err != nil {
		return nil, err
	}
	t.LastUsed = now
	return t, nil
}

// lastUsedSuffix names the file beside a record that carries its idle
// clock. Not ".json", so List does not take it for a token.
const lastUsedSuffix = ".last_used"

// touch records that a token was used at a moment.
//
// The file holds a timestamp and nothing else, so the worst a lost
// update can do is move the idle clock by the width of two concurrent
// requests. It cannot carry, and so cannot restore, anything a
// revocation changed.
func (s *Store) touch(id string, at time.Time) error {
	path, err := s.path(id)
	if err != nil {
		return err
	}
	path = strings.TrimSuffix(path, ".json") + lastUsedSuffix
	return writeAtomic(path, []byte(at.UTC().Format(time.RFC3339Nano)), 0o600)
}

// lastUsed reads a token's idle clock, or zero when it has none yet.
func (s *Store) lastUsed(id string) time.Time {
	path, err := s.path(id)
	if err != nil {
		return time.Time{}
	}
	raw, err := atomicfile.Read(strings.TrimSuffix(path, ".json") + lastUsedSuffix)
	if err != nil {
		return time.Time{}
	}
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(raw)))
	if err != nil {
		return time.Time{}
	}
	return at
}

// Revoke withdraws a token, keeping the record for the audit.
//
// This is still a read-modify-write of the record, and that is safe
// only because of the rule Redeem keeps: after Issue, nothing but Revoke
// writes a record, and Revoke writes only Revoked true. Two revocations
// racing write the same verdict; the loser's RevokedAt is the one kept,
// which is a difference of the width of the race.
func (s *Store) Revoke(id string) (*Token, error) {
	t, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	if t.Revoked {
		return t, nil
	}
	if s.between != nil {
		s.between("revoke", t.ID)
	}
	t.Revoked = true
	t.RevokedAt = s.now()
	if err := s.put(t); err != nil {
		return nil, err
	}
	return t, nil
}

// RevokePrincipal withdraws every token a principal holds, which is
// what an account being disabled means for the tokens already issued.
func (s *Store) RevokePrincipal(principal string) (int, error) {
	tokens, err := s.List()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, t := range tokens {
		if t.Principal != principal || t.Revoked {
			continue
		}
		if _, err := s.Revoke(t.ID); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// List reads every stored token, newest first.
func (s *Store) List() ([]*Token, error) {
	if s == nil || s.dir == "" {
		return nil, fmt.Errorf("this service keeps no tokens")
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []*Token
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		t, err := s.Get(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			// One unreadable record must not hide the rest.
			continue
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Issued.After(out[j].Issued) })
	return out, nil
}

// Prune deletes tokens that expired long enough ago to be of no
// interest to an audit, and reports how many went.
func (s *Store) Prune(keepAfterExpiry time.Duration) (int, error) {
	tokens, err := s.List()
	if err != nil {
		return 0, err
	}
	now := s.now()
	n := 0
	for _, t := range tokens {
		if t.Expires.IsZero() || now.Sub(t.Expires) < keepAfterExpiry {
			continue
		}
		path, err := s.path(t.ID)
		if err != nil {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return n, err
		}
		// The idle clock goes with its record. A Redeem that checked
		// the token a moment before it expired and touches it after this
		// can leave the clock behind with no record; that file holds a
		// timestamp and nothing else, List does not read it, and it is
		// not a reason to fail a prune.
		_ = os.Remove(strings.TrimSuffix(path, ".json") + lastUsedSuffix)
		// So does its index entry. One left behind names a record that
		// is gone, which Redeem refuses; it is not a reason to fail
		// either.
		if ipath, err := s.indexPath(t.Digest); err == nil {
			_ = os.Remove(ipath)
		}
		n++
	}
	return n, nil
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f':
		default:
			return false
		}
	}
	return true
}

// writeAtomic writes through a temporary file in the same directory.
//
// The idiom is one package rather than six copies of it, because all six
// were wrong on Windows in the same way: see internal/atomicfile.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	return atomicfile.Write(path, data, mode)
}
