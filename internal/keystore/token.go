package keystore

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/target"
)

// MaxTokenTTL is SPEC 7.3's ceiling. A token cannot be created without
// a TTL and cannot be created with one longer than this.
const MaxTokenTTL = 24 * time.Hour

// tokenBytes is 256 bits, per SPEC 7.3.
const tokenBytes = 32

// tokenPrefix begins every secret MintToken returns.
//
// It exists so that a secret never begins with a hyphen. The random part
// is unpadded base64url, whose alphabet includes `-`, so one token in 64
// began with one, and `halostat-node enroll --token SECRET` -- the form an
// operator, a cloud-init script and the rc script before 5.666 all write
// -- then read the secret as a flag and refused it (DIVERGENCE 5.429,
// 5.666, 5.674). The CLI is right to: a value after a space that begins
// with `-` is ambiguous in every parser, and guessing would turn a
// mistyped flag into a token.
//
// A prefix rather than drawing again until the first character is not
// `-`: redrawing leaves 63/64 of the space, a token of about 255.98
// bits, and SPEC 7.3 says 256. The prefix adds no secrecy and takes
// none; all 256 random bits follow it. It also makes a leaked token
// recognisable to a secret scanner, which an unadorned base64 string is
// not.
//
// Verification hashes whatever string the node presents (digestOf), so
// a token minted before the prefix existed still enrols; nothing parses
// the prefix, and nothing should.
const tokenPrefix = "hbt_"

// Token is a bootstrap token's record on the hub.
//
// The secret is not here and is not anywhere: only its digest is
// stored, so a hub's disk does not enrol anything.
type Token struct {
	ID       string    `json:"id"`
	Digest   string    `json:"digest"`
	NodeGlob string    `json:"node_glob,omitempty"`
	CIDR     string    `json:"cidr,omitempty"`
	MaxUses  int       `json:"max_uses"`
	Uses     int       `json:"uses"`
	Expires  time.Time `json:"expires"`
	Created  time.Time `json:"created"`
	Revoked  bool      `json:"revoked,omitempty"`
	// SpentBy names what the token admitted, so that a leaked token can
	// be answered with a list rather than with a guess.
	SpentBy []string `json:"spent_by,omitempty"`
	Comment string   `json:"comment,omitempty"`
}

// Live reports whether the token can still admit a node.
func (t *Token) Live(now time.Time) bool {
	return !t.Revoked && t.Uses < t.MaxUses && now.Before(t.Expires)
}

// Why says, for an operator, what is wrong with a token that is not
// live. It returns the empty string for a live one.
func (t *Token) Why(now time.Time) string {
	switch {
	case t.Revoked:
		return "revoked"
	case !now.Before(t.Expires):
		return fmt.Sprintf("expired at %s", t.Expires.UTC().Format(time.RFC3339))
	case t.Uses >= t.MaxUses:
		return fmt.Sprintf("spent (%d of %d uses)", t.Uses, t.MaxUses)
	}
	return ""
}

// TokenOptions is what an operator asks for when minting one.
type TokenOptions struct {
	// TTL is mandatory and is capped at MaxTokenTTL.
	TTL      time.Duration
	NodeGlob string
	CIDR     string
	// MaxUses defaults to 1: single-use, per SPEC 7.3.
	MaxUses int
	Comment string
}

// ErrNoToken is returned when a secret matches nothing on the hub.
var ErrNoToken = errors.New("the bootstrap token is not one this hub issued")

func (s *Store) tokenDir() string { return filepath.Join(s.dir, "tokens") }

func (s *Store) tokenPath(id string) (string, error) {
	if len(id) != tokenIDLen || !isHex(id) {
		return "", fmt.Errorf("%q is not a token identifier", id)
	}
	return filepath.Join(s.tokenDir(), id+".json"), nil
}

// tokenIDLen is enough of the digest to name a token without ambiguity
// and not enough to be worth attacking: it is public, and the secret is
// 256 bits regardless.
const tokenIDLen = 12

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

// digestOf is the stored form of a token secret.
func digestOf(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// MintToken creates a token and returns the record and the secret.
//
// The secret is returned once, here, and never again: it is not stored,
// so a hub cannot show it a second time and an operator who loses it
// mints another.
func (s *Store) MintToken(opts TokenOptions, now time.Time) (*Token, string, error) {
	if opts.TTL <= 0 {
		return nil, "", fmt.Errorf("a bootstrap token needs a lifetime; the maximum is %s", MaxTokenTTL)
	}
	if opts.TTL > MaxTokenTTL {
		return nil, "", fmt.Errorf("a bootstrap token may live at most %s, not %s", MaxTokenTTL, opts.TTL)
	}
	if opts.MaxUses < 0 {
		return nil, "", fmt.Errorf("a bootstrap token cannot have %d uses", opts.MaxUses)
	}
	if opts.MaxUses == 0 {
		opts.MaxUses = 1
	}
	if opts.CIDR != "" {
		if _, err := netip.ParsePrefix(opts.CIDR); err != nil {
			return nil, "", fmt.Errorf("the source restriction %q is not a CIDR: %w", opts.CIDR, err)
		}
	}
	if opts.NodeGlob != "" && !target.MatchGlob(opts.NodeGlob, opts.NodeGlob) && opts.NodeGlob != "*" {
		// A pattern that does not match itself is malformed --
		// path.Match reports an error and globMatch turns that into
		// "no", which would make the token admit nothing at all.
		return nil, "", fmt.Errorf("the node scope %q is not a usable pattern", opts.NodeGlob)
	}

	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", fmt.Errorf("generating a bootstrap token: %w", err)
	}
	secret := tokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	digest := digestOf(secret)

	tok := &Token{
		ID:       digest[:tokenIDLen],
		Digest:   digest,
		NodeGlob: opts.NodeGlob,
		CIDR:     opts.CIDR,
		MaxUses:  opts.MaxUses,
		Expires:  now.Add(opts.TTL),
		Created:  now,
		Comment:  opts.Comment,
	}
	err := s.locked(func() error {
		if err := mkdirOwned(s.tokenDir()); err != nil {
			return fmt.Errorf("creating the token store: %w", err)
		}
		return s.putToken(tok)
	})
	if err != nil {
		return nil, "", err
	}
	return tok, secret, nil
}

func (s *Store) putToken(tok *Token) error {
	path, err := s.tokenPath(tok.ID)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(tok, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding token %s: %w", tok.ID, err)
	}
	return writeAtomic(path, append(raw, '\n'), 0o600)
}

// GetToken returns one token record by its identifier.
func (s *Store) GetToken(id string) (*Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getToken(id)
}

func (s *Store) getToken(id string) (*Token, error) {
	path, err := s.tokenPath(id)
	if err != nil {
		return nil, err
	}
	raw, err := atomicfile.Read(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("token %s: %w", id, ErrNoToken)
	}
	if err != nil {
		return nil, fmt.Errorf("reading token %s: %w", id, err)
	}
	var tok Token
	if err := json.Unmarshal(raw, &tok); err != nil {
		return nil, fmt.Errorf("the token record at %s is not readable: %w", path, err)
	}
	return &tok, nil
}

// ListTokens returns every token record, newest first.
func (s *Store) ListTokens() ([]*Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listTokens()
}

func (s *Store) listTokens() ([]*Token, error) {
	entries, err := os.ReadDir(s.tokenDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the token store at %s: %w", s.tokenDir(), err)
	}
	var out []*Token
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		tok, err := s.getToken(e.Name()[:len(e.Name())-len(".json")])
		if err != nil {
			return nil, err
		}
		out = append(out, tok)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

// RevokeToken withdraws a token immediately.
//
// Under the store's lock, because the hub's SpendToken rewrites the same
// record to count a use: without it, `keys token revoke` landing between
// a spend's read and its write was overwritten by the spend, and the
// token went on admitting nodes. DIVERGENCE 5.323.
func (s *Store) RevokeToken(id string) error {
	return s.locked(func() error {
		tok, err := s.getToken(id)
		if err != nil {
			return err
		}
		s.inWindow("revoke-token", id)
		tok.Revoked = true
		return s.putToken(tok)
	})
}

// DeleteToken removes an expired or spent record.
func (s *Store) DeleteToken(id string) error {
	path, err := s.tokenPath(id)
	if err != nil {
		return err
	}
	return s.locked(func() error {
		if err := os.Remove(path); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("token %s: %w", id, ErrNoToken)
			}
			return fmt.Errorf("deleting token %s: %w", id, err)
		}
		return nil
	})
}

// SpendToken checks a presented secret against the scope it was minted
// with and records the use.
//
// Every failure returns the same shape of error to the caller that will
// put it on the wire; the detail is for the hub's own log, because a
// node that guesses should not learn whether it guessed a real token
// with the wrong scope or no token at all.
func (s *Store) SpendToken(secret, nodeID, remoteAddr string, now time.Time) (*Token, error) {
	if err := pki.ValidateNodeID(nodeID); err != nil {
		return nil, err
	}
	var spent *Token
	err := s.locked(func() error {
		var err error
		spent, err = s.spendToken(secret, nodeID, remoteAddr, now)
		return err
	})
	return spent, err
}

// spendToken is SpendToken for a caller already inside locked: an
// enrollment spends its token and writes its record in one critical
// section, so that neither can be undone between the two.
func (s *Store) spendToken(secret, nodeID, remoteAddr string, now time.Time) (*Token, error) {
	digest := digestOf(secret)
	tokens, err := s.listTokens()
	if err != nil {
		return nil, err
	}
	var found *Token
	for _, tok := range tokens {
		if subtle.ConstantTimeCompare([]byte(tok.Digest), []byte(digest)) == 1 {
			found = tok
			break
		}
	}
	if found == nil {
		return nil, ErrNoToken
	}
	if err := found.refuses(nodeID, remoteAddr, now); err != nil {
		return nil, err
	}

	s.inWindow("spend", found.ID)
	found.Uses++
	found.SpentBy = append(found.SpentBy, nodeID)
	if err := s.putToken(found); err != nil {
		return nil, err
	}
	return found, nil
}

// refuses says why t would not admit nodeID from remoteAddr at now, or
// nil if it would. It is the one statement of a token's scope, asked by
// spendToken and by Authority.TokenAdmits, because those two disagreeing is
// how the hub's enrollment limit would exempt a request whose token
// then does not spend.
func (t *Token) refuses(nodeID, remoteAddr string, now time.Time) error {
	if why := t.Why(now); why != "" {
		return fmt.Errorf("bootstrap token %s is %s", t.ID, why)
	}
	if t.NodeGlob != "" && !target.MatchGlob(t.NodeGlob, nodeID) {
		return fmt.Errorf("bootstrap token %s admits %s, and this node is %s", t.ID, t.NodeGlob, nodeID)
	}
	if t.CIDR != "" {
		ok, err := addrInCIDR(remoteAddr, t.CIDR)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("bootstrap token %s admits %s, and this request came from %s", t.ID, t.CIDR, remoteAddr)
		}
	}
	return nil
}

// presented is the token a secret names, found the cheap way, or nil.
// It is for the hub's enrollment limit, which asks before charging a
// request, so it is asked of callers nobody has authenticated and must
// be cheap for a made-up secret: it reads the one file a real token's
// digest names rather than listing the store, and a secret that names
// no file costs a hash and a failed open.
//
// The lookup differs from spendToken's, which lists every token and
// compares each. The two can disagree in one direction only: a token
// whose file is not at its digest's name (MintToken never writes one)
// is found by the spend and not here, and that request is charged when
// it need not have been. Never the other way, because the file read
// here is one the listing reads.
func (s *Store) presented(secret string) *Token {
	digest := digestOf(secret)
	s.mu.Lock()
	tok, err := s.getToken(digest[:tokenIDLen])
	s.mu.Unlock()
	if err != nil || subtle.ConstantTimeCompare([]byte(tok.Digest), []byte(digest)) != 1 {
		return nil
	}
	return tok
}

// addrInCIDR reports whether a remote address -- which arrives with a
// port on it -- is inside a prefix.
func addrInCIDR(remoteAddr, cidr string) (bool, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false, fmt.Errorf("the token's source restriction %q is not a CIDR: %w", cidr, err)
	}
	host := remoteAddr
	if h, _, splitErr := net.SplitHostPort(remoteAddr); splitErr == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false, fmt.Errorf("the request's source address %q is not an address: %w", remoteAddr, err)
	}
	// A v4-mapped v6 address and its v4 form are the same host, and a
	// listener on :: reports the mapped form.
	return prefix.Contains(addr.Unmap()), nil
}
