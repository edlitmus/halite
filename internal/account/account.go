// Package account is the local account file of SPEC section 23.2:
// break-glass operators and automation identities that authenticate
// without an external identity provider.
//
// Deliberately not the primary operator path. OIDC is that, and a local
// account exists for the morning the identity provider is the thing
// that is down.
package account

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/fips"
	"github.com/halostat/halostat/internal/value"
	"github.com/halostat/halostat/internal/yaml"
)

// MinIterations is the lowest PBKDF2 cost this build accepts.
//
// Raised on each release, per SPEC 23.2. A stored record carries its
// own parameters, so raising this does not invalidate an existing hash
// -- it means the next password change costs more, and that a record
// below the floor is refused rather than quietly accepted.
const MinIterations = 210000

// DefaultIterations is what a new hash costs.
const DefaultIterations = 600000

// saltLength and keyLength are in bytes.
const (
	saltLength = 16
	keyLength  = 64
)

// Account is one local identity.
type Account struct {
	Name string
	// Hash is the encoded PBKDF2 verifier, which carries its own
	// parameters so the cost can be raised without invalidating what is
	// already stored.
	Hash string
	// Roles are the roles this account is bound to, which the RBAC
	// policy of SPEC 23.5 resolves.
	Roles []string
	// TOTP is the shared secret for the second factor, base32 as every
	// authenticator app expects. Empty means no second factor.
	TOTP string
	// Disabled keeps a record for the audit while refusing it.
	Disabled bool
}

// Principal is how the policy names this account.
//
// Prefixed, so that an account called `ed` and a certificate whose
// common name is `ed` are different principals. They are different
// people as often as not, and a policy that could not tell them apart
// would be one grant for two identities.
func (a *Account) Principal() string { return "local:" + a.Name }

// File is a loaded account file.
type File struct {
	Path     string
	Accounts map[string]*Account
}

// Lookup finds an account by name.
func (f *File) Lookup(name string) (*Account, bool) {
	if f == nil {
		return nil, false
	}
	a, ok := f.Accounts[name]
	return a, ok
}

// Names lists the accounts, sorted.
func (f *File) Names() []string {
	if f == nil {
		return nil
	}
	out := make([]string, 0, len(f.Accounts))
	for n := range f.Accounts {
		out = append(out, n)
	}
	sortStrings(out)
	return out
}

// Load reads an account file.
//
// An absent file is an empty set rather than an error: an estate on
// OIDC alone has none, and refusing to start without one would make the
// break-glass path mandatory. That is the caller's to decide, because an
// absent file never reaches here.
//
// A present file names no accounts only by saying so, `accounts: {}`.
// An empty file, one of nothing but comments, one with no `accounts`
// key, and one whose `accounts` is null are each refused, because each
// is also what a reader sees of a file that is being written: os.WriteFile,
// `cat >` and an editor that saves in place all truncate first and write
// after, and the file starts with a comment header and then `accounts:`.
// Taken as "no accounts", a request that landed in that gap found its
// account gone, and the API revoked its token -- a permanent answer to a
// file that existed for a moment (DIVERGENCE 5.858). Refused, the
// gap refuses local principals while it lasts and decides nothing, as a
// typo does (Source). `accounts: {}` cannot be torn into: every prefix of
// it that parses is one of the refused forms.
//
// What this cannot close is a file torn after its first complete
// record: that parses as a smaller set of accounts, and nothing in the
// bytes tells it from a removal. The API answers that by time instead,
// revoking only a removal the file has held still (Source.Steady,
// DIVERGENCE 5.858.1).
func Load(src []byte, path string) (*File, error) {
	f := &File{Path: path, Accounts: map[string]*Account{}}
	doc, warnings, err := yaml.Parse(src, yaml.Options{File: path})
	if err != nil {
		return nil, err
	}
	for _, w := range warnings {
		// A YAML 1.1 boolean in an account file -- `disabled: no` --
		// means something other than it looks like, and this is not a
		// file to find that out in later.
		return nil, fmt.Errorf("%s: %s", path, w.String())
	}
	if doc == nil {
		return nil, fmt.Errorf("%s holds no YAML document, which is also what a file part-way through being written "+
			"looks like; a file with no accounts says `accounts: {}`, or is removed", path)
	}
	root, ok := doc.(*value.Map)
	if !ok {
		return nil, fmt.Errorf("%s: an account file is a mapping with `accounts`", path)
	}
	raw, ok := root.Get("accounts")
	if !ok || raw == nil {
		return nil, fmt.Errorf("%s: `accounts` is missing or empty, which is also what a file part-way through being "+
			"written looks like; a file with no accounts says `accounts: {}`, or is removed", path)
	}
	accounts, ok := raw.(*value.Map)
	if !ok {
		return nil, fmt.Errorf("%s: `accounts` is a mapping of name to record", path)
	}

	for _, e := range accounts.Entries() {
		name := value.KeyString(e.Key)
		body, ok := e.Val.(*value.Map)
		if !ok {
			return nil, fmt.Errorf("%s: account %s is a mapping", path, name)
		}
		a := &Account{Name: name}
		for _, field := range body.Entries() {
			key := value.KeyString(field.Key)
			switch key {
			case "hash", "password_hash":
				a.Hash = value.KeyString(field.Val)
			case "roles":
				list, ok := field.Val.([]any)
				if !ok {
					return nil, fmt.Errorf("%s: account %s: `roles` is a list", path, name)
				}
				for _, r := range list {
					a.Roles = append(a.Roles, value.KeyString(r))
				}
			case "totp", "totp_secret":
				a.TOTP = value.KeyString(field.Val)
			case "disabled":
				a.Disabled = value.Truthy(field.Val)
			default:
				return nil, fmt.Errorf("%s: account %s: %q is not an account field", path, name, key)
			}
		}
		if a.Hash == "" {
			return nil, fmt.Errorf("%s: account %s has no password hash", path, name)
		}
		if _, err := parseHash(a.Hash); err != nil {
			return nil, fmt.Errorf("%s: account %s: %w", path, name, err)
		}
		f.Accounts[name] = a
	}
	return f, nil
}

// Hash produces a verifier for a password.
func Hash(password string, iterations int) (string, error) {
	if iterations <= 0 {
		iterations = DefaultIterations
	}
	if iterations < MinIterations {
		return "", fmt.Errorf("%d iterations is below this build's floor of %d", iterations, MinIterations)
	}
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := derive(password, salt, iterations)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha512$%d$%s$%s",
		iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// verifier is a decoded hash.
type verifier struct {
	iterations int
	salt       []byte
	key        []byte
}

func parseHash(encoded string) (*verifier, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha512" {
		return nil, fmt.Errorf("the password hash is not in this build's format")
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations <= 0 {
		return nil, fmt.Errorf("the password hash has no iteration count")
	}
	if iterations < MinIterations {
		// Refused rather than accepted and re-hashed on the next
		// login: a record below the floor is one an operator has to
		// know about, and silently accepting it would keep it there.
		return nil, fmt.Errorf(
			"the password hash costs %d iterations and this build's floor is %d; "+
				"set the password again", iterations, MinIterations)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("the password hash's salt is not readable")
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return nil, fmt.Errorf("the password hash is not readable")
	}
	return &verifier{iterations: iterations, salt: salt, key: key}, nil
}

// derive is the one key derivation: what Hash stores and what Verify
// recomputes, for a known account and for an unknown one alike.
//
// A variable so that a test can count what each path asks of it. The
// amount of work for an unknown name is the claim in Verify, and
// measuring it would mean timing PBKDF2 runs against each other, which
// is slow, noisy and proves less than seeing the parameters handed over.
var derive = func(password string, salt []byte, iterations int) ([]byte, error) {
	return pbkdf2.Key(sha512.New, password, salt, iterations, keyLength)
}

// unknownAccount is what a login for a name with no account is checked
// against: a verifier of exactly the shape Hash produces by default --
// DefaultIterations, a salt of saltLength, a key of keyLength -- that no
// password matches, because its key is all zeroes and is never compared
// as a success (see Verify).
//
// It is built from the same constants Hash uses rather than from a copy
// of their values, so that raising DefaultIterations raises it too. It
// used MinIterations until DIVERGENCE 5.305, while every hash `halostat-api
// account hash` writes uses DefaultIterations: an unknown name cost
// 210,000 iterations against a real one's 600,000, measured at about
// 45 ms against 121 ms, and the difference named which accounts exist.
var unknownAccount = &verifier{
	iterations: DefaultIterations,
	salt:       make([]byte, saltLength),
	key:        make([]byte, keyLength),
}

// Verify reports whether a password matches an account.
//
// Constant time, and for an unknown account the same work as for an
// account hashed at DefaultIterations, which is what `halostat-api account
// hash` writes unless told otherwise: a login endpoint that answers
// faster for an unknown name is one that enumerates accounts. Both run
// the same derivation and the same comparison below; only the verifier
// differs.
//
// It is not the same work as an account hashed at some other count --
// one set with `--iterations`, or written before DefaultIterations was
// raised. A record carries its own count, and the unknown name cannot
// know which count the name it is pretending to be would have had. Such
// an account answers in a time of its own, and so is distinguishable
// from an unknown name by timing; setting its password again at the
// default puts it back in the crowd.
func (a *Account) Verify(password string) bool {
	v := unknownAccount
	if a != nil {
		parsed, err := parseHash(a.Hash)
		if err != nil {
			return false
		}
		v = parsed
	}
	got, err := derive(password, v.salt, v.iterations)
	if err != nil {
		return false
	}
	// Compared for the unknown name too, so that both paths do every
	// step; the result is thrown away there.
	match := subtle.ConstantTimeCompare(got, v.key) == 1
	return a != nil && match
}

// LockedOut names the accounts that require a second factor this build
// cannot check.
//
// A FIPS build has no TOTP, and an account configured with one cannot
// log in. That is the right refusal and the wrong thing to discover at
// a login prompt, so the service says it at startup instead.
func (f *File) LockedOut() []string {
	if f == nil || TOTPAvailable() {
		return nil
	}
	var out []string
	for name, a := range f.Accounts {
		if a.NeedsSecondFactor() {
			out = append(out, name)
		}
	}
	sortStrings(out)
	return out
}

// NeedsSecondFactor reports whether this account requires a TOTP code.
//
// Still true when TOTP is unavailable. The account requires a second
// factor that this build cannot check, which locks it out — the safe
// direction, and the one an operator has to be told about before the
// first login rather than at it. See File.LockedOut.
func (a *Account) NeedsSecondFactor() bool { return a != nil && a.TOTP != "" }

// TOTPAvailable reports whether this build can check a TOTP code.
//
// SPEC 27.4: SHA-1 is unavailable in FIPS mode, and RFC 6238 is defined
// on HMAC-SHA-1, so the path is disabled rather than reimplemented on
// another hash — a TOTP that agreed with no authenticator app would be
// worse than one that is absent.
func TOTPAvailable() bool { return !fips.Restricted() }

// VerifyTOTP checks a time-based one-time code, per RFC 6238.
//
// One step either side is accepted, which is the standard allowance for
// a clock that is slightly out. More than that turns a thirty-second
// code into a minute-and-a-half one.
func (a *Account) VerifyTOTP(code string, now time.Time) bool {
	_, ok := a.MatchTOTP(code, now)
	return ok
}

// MatchTOTP is VerifyTOTP, saying which time step the code was for, so a
// caller can refuse a step it has already accepted (TOTPSteps).
func (a *Account) MatchTOTP(code string, now time.Time) (int64, bool) {
	if a == nil || a.TOTP == "" {
		return 0, false
	}
	if !TOTPAvailable() {
		// Refused, not downgraded. RFC 6238 is HMAC-SHA-1 and SPEC 27.4
		// disables the path in FIPS mode; under GODEBUG=fips140=only
		// the module panics rather than returning an error, so without
		// this the second factor crashes the login handler instead of
		// failing it.
		//
		// It must fail closed. Reporting that the account no longer
		// needs a second factor would let a password alone through on
		// exactly the accounts that asked for two.
		return 0, false
	}
	secret, err := decodeBase32(a.TOTP)
	if err != nil {
		return 0, false
	}
	counter := now.Unix() / 30
	match, step := 0, int64(0)
	for _, skew := range []int64{-1, 0, 1} {
		want := totpCode(secret, counter+skew)
		// Every candidate is compared, and in constant time, and the step
		// is chosen without a branch, so the time taken does not say
		// which step matched.
		eq := subtle.ConstantTimeCompare([]byte(want), []byte(code))
		step = int64(eq)*(counter+skew) + int64(1-eq)*step
		match |= eq
	}
	return step, match == 1
}

// TOTPSteps remembers, per account, the last time step a code was
// accepted for, and refuses that step and every earlier one.
//
// RFC 6238 5.2: "the verifier MUST NOT accept the second attempt of the
// OTP after the successful validation has been issued for the first OTP".
// Nothing did, so a code seen over a shoulder or in a proxy's log logged
// in again for as long as its window lasted -- with the one step of skew
// either side, up to ninety seconds (issue 321, section 5). It is kept in
// memory, so a restart forgets it: a code accepted in the ninety seconds
// before a restart can be used once more after it.
type TOTPSteps struct {
	mu   sync.Mutex
	last map[string]int64
}

// Use reports whether step is later than any accepted for name, and
// records it if so. It is one decision under the lock, so two logins
// racing with the same code cannot both have it.
func (g *TOTPSteps) Use(name string, step int64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.last == nil {
		g.last = map[string]int64{}
	}
	if prev, seen := g.last[name]; seen && step <= prev {
		return false
	}
	g.last[name] = step
	return true
}

// totpCode is HMAC-SHA-1 over the counter, truncated as RFC 4226 says.
func totpCode(secret []byte, counter int64) string {
	var buf [8]byte
	for i := 7; i >= 0; i-- {
		buf[i] = byte(counter)
		counter >>= 8
	}
	mac := hmac.New(sha1New, secret)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	truncated := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", truncated%1000000)
}
