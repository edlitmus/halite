package keystore

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// DefaultLifetime is SPEC 7.4's ninety days.
const DefaultLifetime = 90 * 24 * time.Hour

// RenewalFraction is the point in a certificate's life at which a node
// renews, per SPEC 7.4. Short credentials only bound a stolen key's use
// if renewal actually happens, so it happens early and often.
const RenewalFraction = 0.5

// Mode is the enrollment mode of SPEC 7.3.
type Mode string

const (
	// ModeManual holds a request in pending until an operator accepts
	// it. The default, and the reason there is no auto_accept.
	ModeManual Mode = "manual"
	// ModeToken issues on a valid, unexpired, unspent bootstrap token.
	ModeToken Mode = "token"
	// ModeAttested issues on a verified cloud or TPM attestation.
	ModeAttested Mode = "attested"
)

// ParseMode reads a configured enrollment mode.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case ModeManual, ModeToken:
		return Mode(s), nil
	case "":
		return ModeManual, nil
	case ModeAttested:
		// Refused rather than accepted, because accepting it would be a
		// lie of exactly the kind this mode exists to prevent. There is
		// no attestation verification in this build — no instance
		// identity document, no TPM, no metadata service — so a hub
		// configured this way took every request through the manual
		// path while the operator believed a machine identity was being
		// checked. Failing safe is not the same as doing what was
		// asked.
		return "", fmt.Errorf("enrollment mode %q is not built: this build verifies no "+
			"attestation of any kind, so it would hold every request for an operator "+
			"while appearing not to. Use %q, or %q with a bootstrap token",
			ModeAttested, ModeManual, ModeToken)
	}
	// Named explicitly, because an operator migrating from Salt will
	// look for this setting and there is deliberately not one.
	if s == "auto" || s == "auto_accept" {
		return "", fmt.Errorf("there is no automatic acceptance mode; use %q, which is accountable", ModeToken)
	}
	return "", fmt.Errorf("%q is not an enrollment mode; use %q or %q", s, ModeManual, ModeToken)
}

// Revoker is the handshake-time denylist of SPEC 7.4, as the authority
// needs it. The transport supplies one.
//
// Revoked is on it because a handshake is not the only moment that
// matters: an HTTP/2 connection established before a revocation stays
// up and carries requests, so whatever serves those requests has to be
// able to ask.
type Revoker interface {
	Revoke(serial, reason string)
	Allow(serial string)
	Revoked(serial string) (string, bool)
}

// Authority decides who joins. It owns the store, the CA, and the
// denylist together, because those three going out of step is what a
// revocation that does not take effect is made of.
type Authority struct {
	Store *Store
	// CA is the one CA of an authority that does not read its CAs from
	// disk: a test's, or a tool's. A hub sets CAFiles instead, and CA is
	// then only the CA it started with.
	CA *pki.CA
	// CAFiles is the hub's PKI directory, read again by every issuance and
	// by ReloadCAs, so that a CA rotation (SPEC 7.5) made by `keys
	// rotate-ca` in another process is what the running hub issues from.
	CAFiles  *pki.Files
	Mode     Mode
	Lifetime time.Duration
	Revoker  Revoker
	// Now is the clock, so a test can watch a certificate expire.
	Now func() time.Time
	// MaxPending bounds the pending records an unauthenticated caller
	// can create; zero means DefaultMaxPending. See Enroll.
	MaxPending int

	caMu  sync.Mutex
	caSet *pki.CASet
}

// CAs is the CA set the authority last read: what the hub trusts, sends,
// and issues from. Cheap, for a caller that runs often -- a handshake, a
// metrics scrape, a receipt -- and may be up to one ReloadCAs out of date.
// Issuance does not use it: it reads the files under the store's lock.
func (a *Authority) CAs() (*pki.CASet, error) {
	a.caMu.Lock()
	set := a.caSet
	a.caMu.Unlock()
	if set != nil {
		return set, nil
	}
	set, _, err := a.ReloadCAs()
	return set, err
}

// ReloadCAs reads the CA set again, and reports whether it differs from
// the one CAs held: whether a rotation phase has happened since.
func (a *Authority) ReloadCAs() (*pki.CASet, bool, error) {
	var set *pki.CASet
	if a.CAFiles == nil {
		if a.CA == nil {
			return nil, false, errors.New("the authority holds no CA")
		}
		set = &pki.CASet{Issuer: a.CA, Trusted: []*x509.Certificate{a.CA.Cert}, Signers: []*pki.CA{a.CA}}
	} else {
		var err error
		if set, err = a.CAFiles.LoadCASet(a.Now); err != nil {
			return nil, false, err
		}
	}
	a.caMu.Lock()
	defer a.caMu.Unlock()
	changed := a.caSet != nil && !a.caSet.Same(set)
	if a.caSet == nil || changed {
		a.caSet = set
	}
	return a.caSet, changed, nil
}

// MaxCSRBytes bounds the PEM CSR Enroll will read. A node's CSR here is
// an ECDSA key, a subject and one SAN, and halostat-node's are about 500
// bytes at P-256 and 600 at P-384; 16 KiB leaves room for a CSR another
// tool made and none for the 8 MiB extension issue 321's M-06 stored.
//
// Enroll and Renew both store the CSR they are given, so both ask
// checkCSRSize. Renew used to ask nothing, and a node holding a
// certificate could write a CSR of any size into its record by renewing:
// issue 321's close-out stored one of 2.84 MB, under the 64 MiB the
// request body allows. DIVERGENCE 5.573.
const MaxCSRBytes = 16 << 10

// checkCSRSize is the one size check for a CSR the hub will keep, made
// before it is parsed. It is a function rather than a comparison written
// twice because the two copies were already one and zero.
func checkCSRSize(csrPEM []byte) error {
	if len(csrPEM) > MaxCSRBytes {
		return fmt.Errorf("%w: the CSR is %d bytes, and a node's is under %d", ErrMalformed, len(csrPEM), MaxCSRBytes)
	}
	return nil
}

// MaxSuperseded bounds how many superseded serials whose certificates
// have not yet expired one record may hold, and so how often a node may
// renew. A renewal at the limit is refused. DIVERGENCE 5.573.
//
// Nothing bounded renewal before. Each one keeps the serial it replaced
// until that certificate expires -- 90 days at the default -- and
// rewrites the whole record, so a node renewing in a loop grew its record
// by a serial a time and paid for each write with all the earlier ones.
//
// The other bound on offer was a floor on when a renewal may come, at
// the certificate's half-life, as pki.DueForRenewal has the node do. It
// is the wrong one, because it strands exactly the node that most needs
// to renew: `halostat-node renew --force` exists to rotate a key before
// it is due, after a compromise, and a floor would have refused that for
// up to 45 days, leaving the leaked key working for the whole of them.
// A count does not care when a renewal comes, only how many are still
// outstanding. A node on schedule holds at most two live superseded
// serials -- renewed at half-life, the one before has at most half its
// life left -- so eight leaves room for six rotations inside one
// certificate's life before anything is refused.
//
// Refusing is the only safe way to bound the list. Dropping the oldest
// serial to make room would take a certificate that has not expired off
// the denylist the next time the hub starts (LoadDenylist reads the
// record) and off the CRL at once, which is how a leaked key gets back in.
// A refused node keeps the certificate it has, which still works; the
// refusal lifts as the oldest superseded one expires, and an operator
// who cannot wait runs `halostat-hub keys reset-renewals`, which moves the
// counted serials to the deleted certificates and records that it did
// (Authority.ResetRenewals), or deletes the key (`halostat-hub keys
// delete`, which keeps every live serial denied as a tombstone) and
// enrolls the node again. Revoking does not do it: a revoked record is
// never issued to again.
const MaxSuperseded = 8

// liveSuperseded counts rec's superseded serials still live at now.
func liveSuperseded(rec *Record, now time.Time) int {
	n := 0
	for _, s := range rec.Superseded {
		if s.Live(now) && !s.Asked && !s.PQ {
			n++
		}
	}
	return n
}

// whenRenewalIsAllowed finishes the refusal at the limit: when it lifts,
// and what to do if waiting is no use. Renewal is allowed once enough
// live serials have expired to bring the count below the limit, so the
// date is the NotAfter of the (count-limit+1)th soonest to expire: the
// oldest, when the count is at the limit.
//
// A node that renewed in a loop holds a certificate issued after every
// serial it replaced, so at the default lifetime that date falls minutes
// before the certificate it holds expires, not weeks. DIVERGENCE 5.841.
func whenRenewalIsAllowed(rec *Record, now time.Time) string {
	const wayOut = "run `halostat-hub keys reset-renewals`, which keeps the certificate, or delete the key, `halostat-hub keys delete`, and enroll again"
	var expiries []time.Time
	for _, s := range rec.Superseded {
		if s.Live(now) && !s.Asked && !s.PQ {
			expiries = append(expiries, s.NotAfter)
		}
	}
	sort.Slice(expiries, func(i, j int) bool { return expiries[i].Before(expiries[j]) })
	// A serial recorded without an expiry is live for ever
	// (SupersededCert.Live), so there is no date to give.
	if len(expiries) < MaxSuperseded || expiries[len(expiries)-MaxSuperseded].IsZero() {
		return "the certificate it holds still works, and renewal is allowed again as the oldest replaced one expires (or " + wayOut + ")"
	}
	again := expiries[len(expiries)-MaxSuperseded].UTC()
	text := "the certificate it holds still works, and renewal is allowed again at " +
		again.Format(time.RFC3339) + ", when the oldest replaced one expires"
	if !again.Before(rec.NotAfter) {
		return text + ", which is not before the certificate it holds expires (" +
			rec.NotAfter.UTC().Format(time.RFC3339) + "), so waiting alone would leave it without a working one: " + wayOut
	}
	return text + " (or " + wayOut + ")"
}

// DefaultMaxPending is how many pending records may exist before a new
// name is refused. Every new name on /v1/enroll wrote one, and nothing
// bounded how many: the endpoint takes no credential, because it is how
// a node with none gets one (issue 321, M-06). An estate enrolling more
// than this at once in manual mode accepts in batches, which `keys
// accept --all` does.
const DefaultMaxPending = 1024

func (a *Authority) maxPending() int {
	if a.MaxPending > 0 {
		return a.MaxPending
	}
	return DefaultMaxPending
}

func (a *Authority) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Authority) lifetime() time.Duration {
	if a.Lifetime > 0 {
		return a.Lifetime
	}
	return DefaultLifetime
}

// ErrPending is returned to a node whose request has not been decided.
// It is not a failure: the node waits and asks again.
var ErrPending = errors.New("the enrollment request is waiting for an operator")

// ErrRefused is returned to a node the hub will not issue to. It is
// deliberately the same error for rejected, revoked, and "a different
// key already holds this name": a node that is not getting in learns
// that it is not getting in.
var ErrRefused = errors.New("enrollment refused")

// ErrMalformed marks a request the hub could not read: a CSR too large,
// not PEM, not a CSR, unsigned, or naming no node. It is the caller's own
// bytes described back to it, so the hub sends the text to the node.
//
// Every other error out of Enroll is the hub's own -- a record it cannot
// read, a disk it cannot write, a CA that will not sign -- and the hub
// must not send that text to a caller nobody has authenticated: it names
// paths under the key store and how they failed. It did, as a 400, and a
// 400 also told `enroll --force` the hub had refused its new key for
// good, so the node deleted it (DIVERGENCE 5.400).
var ErrMalformed = errors.New("the enrollment request is malformed")

// Request is what arrives at /v1/enroll.
type Request struct {
	// CSR is PEM.
	CSR []byte
	// PQCSR is PEM: an ML-DSA-87 request whose key CSR names (pki.PQKeyURI).
	// Empty from a node that holds no ML-DSA-87 key.
	PQCSR []byte
	// Token is a bootstrap token secret, for ModeToken.
	Token string
	// RemoteAddr is the peer address, for a token's source scope.
	RemoteAddr string
	// Admit, when set, is asked under the store's lock immediately
	// before a token request whose token did not spend writes a pending
	// record for a name not seen before. An error from it is returned
	// from Enroll as it is, and nothing is written. It is not asked for
	// a request with no token: the hub sets it only on a request it let
	// in on the strength of one.
	//
	// It is how the hub charges a request it let in uncharged because
	// its token would spend (DIVERGENCE 5.658), and that then did not
	// spend: the token's last use went to another request between
	// TokenAdmits and here. Charging it after Enroll returned left the
	// record already written, so a burst of such requests left more
	// pending records than the hub's per-source limit allows (5.672).
	// Asked here, the charge and the record are one decision.
	Admit func() error
}

// Result is what the hub answers with.
type Result struct {
	NodeID string
	State  State
	// Cert is PEM, present once the request is accepted.
	Cert []byte
	// PQCert is PEM, the ML-DSA-87 certificate, when the request carried an
	// ML-DSA-87 request and the hub has the ML-DSA-87 CA.
	PQCert []byte
	// CABundle is PEM, so a node can pin what issued to it.
	CABundle []byte
	// Fingerprint is the request's public key digest, which is what an
	// operator compares out of band.
	Fingerprint string
	// Superseded is the fingerprint of a pending request for the same
	// name that a spent token replaced, so the hub can say so. Empty
	// otherwise.
	Superseded string
	// Recorded is true when this request wrote a pending record that was
	// not there before, which is what the hub's per-source enrollment
	// limit charges for; asking again about one is not.
	Recorded bool
}

// Enroll records a request and, in an automatic mode, issues.
//
// It is idempotent for the same key: a node that retries because it
// lost the answer gets the same answer, and does not spend a second
// token doing it.
func (a *Authority) Enroll(req Request) (*Result, error) {
	if err := checkCSRSize(req.CSR); err != nil {
		return nil, err
	}
	csr, err := pki.DecodeCSR(req.CSR)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	nodeID, err := pki.NodeIDFromCSR(csr)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	fingerprint, err := pki.FingerprintCSR(csr)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	pq, err := decodePQ(csr, req.PQCSR)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	now := a.now()

	// One critical section from the read to the write, spending the
	// token inside it, so that an operator's decision on this node from
	// another process lands wholly before or wholly after.
	var res *Result
	err = a.Store.locked(func() error {
		var err error
		res, err = a.enroll(nodeID, fingerprint, csr, pq, req, now)
		return err
	})
	return res, err
}

// TokenAdmits reports whether req, in token mode, carries a token that
// would spend for the node its CSR names, from req.RemoteAddr, at this
// moment, and if so the token's identifier and how many uses it has
// left. It spends nothing and writes nothing.
//
// It is the hub's enrollment limit asking, before it charges a request,
// whether this one is the operator's decision made in advance
// (DIVERGENCE 5.658). It is only an answer for this moment: another
// request may spend the last use before this one reaches Enroll, which
// is why the hub holds a use for each request it lets through on the
// strength of this, and does not take "would spend" as "will".
//
// The token is looked up before the CSR is parsed, so a request with a
// made-up token costs a hash and a failed open, not a signature check.
func (a *Authority) TokenAdmits(req Request) (tokenID string, left int, ok bool) {
	if a.Mode != ModeToken || req.Token == "" || checkCSRSize(req.CSR) != nil {
		return "", 0, false
	}
	// The token before the CSR, so that only a secret naming a live
	// token costs a parse and a signature check.
	now := a.now()
	tok := a.Store.presented(req.Token)
	if tok == nil || !tok.Live(now) {
		return "", 0, false
	}
	csr, err := pki.DecodeCSR(req.CSR)
	if err != nil {
		return "", 0, false
	}
	nodeID, err := pki.NodeIDFromCSR(csr)
	if err != nil || tok.refuses(nodeID, req.RemoteAddr, now) != nil {
		return "", 0, false
	}
	return tok.ID, tok.MaxUses - tok.Uses, true
}

// enroll is Enroll's decision, run under the store's lock.
func (a *Authority) enroll(nodeID, fingerprint string, csr *x509.CertificateRequest, pq string, req Request, now time.Time) (*Result, error) {
	rec, err := a.Store.get(nodeID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	a.Store.inWindow("enroll", nodeID)

	if rec != nil && rec.Fingerprint != fingerprint && rec.State == Pending &&
		a.Mode == ModeToken && req.Token != "" {
		// **A spent token outranks a pending request.** Nobody has
		// decided a pending record, and anybody can make one: a request
		// for web1 with a bogus token used to leave web1 pending under
		// the caller's key, and then the real web1, arriving with a
		// valid token scoped to it, was refused as "a different key"
		// until an operator deleted the record (issue 321, M-06). A
		// token that spends for this name is the operator's decision
		// made in advance, so it takes the name, and the record it
		// replaces is named by its fingerprint in the hub's log. A token that does not
		// spend changes nothing: the pending record stays.
		tok, spendErr := a.Store.spendToken(req.Token, nodeID, req.RemoteAddr, now)
		if spendErr != nil {
			return nil, fmt.Errorf("%w: %s is pending under a different key (%s), and this request's token does not admit it: %v",
				ErrRefused, rec.NodeID, rec.Fingerprint, spendErr)
		}
		superseded := rec.Fingerprint
		rec = &Record{
			NodeID:      nodeID,
			State:       Pending,
			Source:      SourceToken,
			TokenID:     tok.ID,
			Fingerprint: fingerprint,
			CSR:         string(pki.EncodeCSR(csr.Raw)),
			PQCSR:       pq,
			FirstSeen:   now,
			Updated:     now,
		}
		res, err := a.issue(rec, csr, now)
		if res != nil {
			res.Superseded = superseded
		}
		return res, err
	}

	isNew := rec == nil
	if rec != nil {
		// A different key presenting an established name is the attack
		// this section exists to stop, and it is refused in every
		// state rather than treated as a new request -- except the one
		// above, a pending record and a token that spends.
		if rec.Fingerprint != fingerprint {
			return nil, fmt.Errorf("%w: %s is already known by a different key (%s); delete the record first if the node was rebuilt",
				ErrRefused, rec.NodeID, rec.Fingerprint)
		}
		switch rec.Status(now) {
		case Accepted:
			return a.accepted(rec), nil
		case Expired:
			// The key is the same and the record was accepted once, but
			// nothing here shows that the caller is that node: this
			// endpoint takes no client certificate, so anybody holding the
			// key -- from a decommissioned host, a disk image, a backup --
			// can send it. It used to be issued at once, as a renewal, in
			// every mode, which made a stolen node key good for ever: let
			// the certificate lapse, and ask. SPEC 7.4 renews without an
			// operator only for a node that presents its current
			// certificate (Renew), and that is what bounds a stolen key's
			// useful life. Security audit finding 50; DIVERGENCE 5.865.
			//
			// So it is decided as a new request is: a token that spends
			// issues below, and otherwise it waits for an operator, whose
			// `keys accept` issues to an expired record from the request
			// it holds. That request is this one, so what is accepted is
			// what the node will collect with. The record keeps its state
			// and its serial until then.
			rec.CSR = string(pki.EncodeCSR(csr.Raw))
			rec.PQCSR = pq
			rec.Updated = now
		case Pending:
			// Fall through: a pending request may still be carrying a
			// token, and a first attempt refused for its source or its
			// scope must not bar the retry that gets it right.
			rec.Updated = now
		default:
			return nil, fmt.Errorf("%w: %s is %s", ErrRefused, rec.NodeID, rec.State)
		}
	} else {
		// A new name, from a caller nobody has authenticated. A token
		// that spends issues below without counting; anything that would
		// stay pending is bounded, so the store cannot be filled.
		if !(a.Mode == ModeToken && req.Token != "") {
			if err := a.roomForPending(); err != nil {
				return nil, err
			}
		}
		rec = &Record{
			NodeID:      nodeID,
			State:       Pending,
			Source:      SourceManual,
			Fingerprint: fingerprint,
			CSR:         string(pki.EncodeCSR(csr.Raw)),
			PQCSR:       pq,
			FirstSeen:   now,
			Updated:     now,
		}
	}

	if a.Mode == ModeToken && req.Token != "" {
		tok, spendErr := a.Store.spendToken(req.Token, nodeID, req.RemoteAddr, now)
		if spendErr == nil {
			rec.Source = SourceToken
			rec.TokenID = tok.ID
			return a.issue(rec, csr, now)
		}
		// The request is still recorded as pending, so that a failed
		// automatic enrollment leaves something for an operator to
		// accept by hand rather than vanishing -- within the bound, for
		// a new name, since a bad token costs the caller nothing.
		if isNew {
			if err := a.roomForPending(); err != nil {
				return nil, fmt.Errorf("%w; and %v", err, spendErr)
			}
			if req.Admit != nil {
				if err := req.Admit(); err != nil {
					return nil, err
				}
			}
		}
		if err := a.Store.put(rec); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrRefused, spendErr)
	}

	if err := a.Store.put(rec); err != nil {
		return nil, err
	}
	return &Result{NodeID: nodeID, State: Pending, Fingerprint: fingerprint, Recorded: isNew}, ErrPending
}

// roomForPending refuses a new pending record once there are
// maxPending. It is asked for every name not seen before, which is what
// an enrolment storm and a growing fleet are made of, so it must not
// cost the store's size: it counts the pending index, reading at most
// maxPending names, and reads records only when the count reaches the
// limit, and then only the pending ones. It used to read every record
// in the store, and said the cost was "paid only for a name not seen
// before" as though that made it rare (DIVERGENCE 5.635).
func (a *Authority) roomForPending() error {
	n, err := a.Store.countPending(a.maxPending())
	if err != nil {
		return err
	}
	if n >= a.maxPending() {
		return fmt.Errorf("%w: %d enrollment requests are already pending, which is the limit; accept or reject some (`halostat-hub keys list --state pending`)",
			ErrRefused, n)
	}
	return nil
}

// decodePQ checks a node's ML-DSA-87 request against the P-384 one it
// arrives with, and gives it back as the PEM a record keeps: "" when there
// is none. Bound or refused, never stored loose: the operator accepts the
// P-384 key, and only that key's own request can say which ML-DSA-87 key
// goes with it (pki.CheckPQBinding).
func decodePQ(csr *x509.CertificateRequest, pqPEM []byte) (string, error) {
	if len(pqPEM) == 0 {
		return "", nil
	}
	if err := checkCSRSize(pqPEM); err != nil {
		return "", err
	}
	pq, err := pki.DecodePQCSR(pqPEM)
	if err != nil {
		return "", err
	}
	if err := pki.CheckPQBinding(csr, pq); err != nil {
		return "", err
	}
	return string(pki.EncodeCSR(pq.Raw)), nil
}

// accepted is the answer to a node collecting what it has been granted.
func (a *Authority) accepted(rec *Record) *Result {
	return &Result{
		NodeID:      rec.NodeID,
		State:       Accepted,
		Cert:        []byte(rec.Cert),
		PQCert:      []byte(rec.PQCert),
		CABundle:    a.bundle(),
		Fingerprint: rec.Fingerprint,
	}
}

// issue signs and stores. It is the only place a certificate is made.
//
// The caller holds the store's lock and read rec under it, so rec is
// what is on disk now. A revoked record is refused here as well as by
// every caller: revocation is the one decision that must never be
// undone by a later one, and this is the last point at which a new
// serial could be minted for it. DIVERGENCE 5.323.
func (a *Authority) issue(rec *Record, csr *x509.CertificateRequest, now time.Time) (*Result, error) {
	return a.issueAs(rec, csr, now, false)
}

// issueAs is issue, and records on the serial it replaces whether the
// hub asked for this renewal (SupersededCert.Asked).
func (a *Authority) issueAs(rec *Record, csr *x509.CertificateRequest, now time.Time, asked bool) (*Result, error) {
	if rec.State == Revoked {
		return nil, fmt.Errorf("%w: %s was revoked (%s)", ErrRefused, rec.NodeID, rec.Reason)
	}
	// Read again here, under the store's lock, which `keys rotate-ca`
	// holds while it changes the CA files: the issuer is whichever CA the
	// files name at this moment, never one a moment out of date.
	set, _, err := a.ReloadCAs()
	if err != nil {
		return nil, err
	}
	der, err := set.Issuer.IssueNode(csr, rec.NodeID, a.lifetime())
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("the certificate just issued for %s does not parse: %w", rec.NodeID, err)
	}
	// Before anything is revoked: a failure here must leave the node holding
	// what it holds, not with its current serial denied and nothing stored.
	pqDER, err := a.issuePQ(rec, csr, set)
	if err != nil {
		return nil, err
	}
	// A reissue leaves the old serial valid until it expires, so it is
	// revoked here: a node holds one certificate at a time. It is also
	// written into the record, or the revocation lasts only as long as
	// this process (issue 321, M-05): the denylist is memory, and
	// LoadDenylist rebuilds it from the store at every start.
	var kept []SupersededCert
	for _, s := range rec.Superseded {
		if s.Live(now) {
			kept = append(kept, s)
		}
	}
	if rec.Serial != "" && rec.Serial != pki.SerialString(cert) {
		old := SupersededCert{Serial: rec.Serial, NotAfter: rec.NotAfter, At: now,
			Issuer: pki.IssuerIDOfPEM(rec.Cert), Asked: asked}
		if old.Live(now) {
			kept = append(kept, old)
		}
		if a.Revoker != nil {
			a.Revoker.Revoke(rec.Serial, ReasonSuperseded)
		}
	}
	// The ML-DSA-87 certificate is replaced with the P-384 one, and by
	// nothing when this issue makes none: a node holds one of each at
	// most, so the one it held is denied as the P-384 one is above.
	if rec.PQSerial != "" {
		old := SupersededCert{Serial: rec.PQSerial, NotAfter: rec.PQNotAfter, At: now,
			Issuer: pki.IssuerIDOfPEM(rec.PQCert), Asked: asked, PQ: true}
		if old.Live(now) {
			kept = append(kept, old)
		}
		if a.Revoker != nil {
			a.Revoker.Revoke(rec.PQSerial, ReasonSuperseded)
		}
		rec.PQCert, rec.PQSerial, rec.PQNotAfter = "", "", time.Time{}
	}
	if pqDER != nil {
		pqCert, err := x509.ParseCertificate(pqDER)
		if err != nil {
			return nil, fmt.Errorf("the ML-DSA-87 certificate just issued for %s does not parse: %w", rec.NodeID, err)
		}
		rec.PQCert = string(pki.EncodeCert(pqDER))
		rec.PQSerial = pki.SerialString(pqCert)
		rec.PQNotAfter = pqCert.NotAfter
	}
	rec.Superseded = kept
	rec.State = Accepted
	rec.Cert = string(pki.EncodeCert(der))
	rec.Serial = pki.SerialString(cert)
	rec.NotAfter = cert.NotAfter
	rec.Reason = ""
	rec.Updated = now
	rec.CABundle = set.Fingerprints()
	if err := a.Store.put(rec); err != nil {
		return nil, err
	}
	return &Result{
		NodeID:      rec.NodeID,
		State:       Accepted,
		Cert:        []byte(rec.Cert),
		PQCert:      []byte(rec.PQCert),
		CABundle:    pki.EncodeCerts(set.Bundle()),
		Fingerprint: rec.Fingerprint,
	}, nil
}

// issuePQ makes the node's ML-DSA-87 certificate from the request the
// record holds, or nothing: when the node sent none, or the hub has no
// ML-DSA-87 CA. The binding is checked again here, from what is on disk,
// because this is where the signature is made.
func (a *Authority) issuePQ(rec *Record, csr *x509.CertificateRequest, set *pki.CASet) ([]byte, error) {
	if rec.PQCSR == "" || set.PQ == nil {
		return nil, nil
	}
	pq, err := pki.DecodePQCSR([]byte(rec.PQCSR))
	if err != nil {
		return nil, fmt.Errorf("%s's ML-DSA-87 request: %w", rec.NodeID, err)
	}
	if err := pki.CheckPQBinding(csr, pq); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrRefused, rec.NodeID, err)
	}
	return set.PQ.IssueNodePQ(pq, rec.NodeID, a.lifetime())
}

// bundle is the CAs a node is sent with its certificate: every one the
// hub trusts, so that through a rotation the node learns the new CA under
// the old one (pki.AdoptCABundle) before anything it is sent is signed by
// the new; and the ML-DSA-87 CA, learned the same way (pki.CASet.Bundle).
func (a *Authority) bundle() []byte {
	set, err := a.CAs()
	if err != nil {
		return nil
	}
	return pki.EncodeCerts(set.Bundle())
}

// Accept issues to a pending request. This is what an operator runs
// after comparing the fingerprint out of band.
func (a *Authority) Accept(nodeID string) (*Record, error) {
	var out *Record
	err := a.Store.locked(func() error {
		rec, err := a.Store.get(nodeID)
		if err != nil {
			return err
		}
		a.Store.inWindow("accept", nodeID)
		now := a.now()
		switch rec.Status(now) {
		case Accepted:
			out = rec
			return nil
		case Revoked:
			return fmt.Errorf("%s was revoked (%s); delete the record to let it enrol again", nodeID, rec.Reason)
		}
		if rec.CSR == "" {
			return fmt.Errorf("%s has no certificate request on file to accept", nodeID)
		}
		csr, err := pki.DecodeCSR([]byte(rec.CSR))
		if err != nil {
			return fmt.Errorf("the stored request for %s: %w", nodeID, err)
		}
		if _, err := a.issue(rec, csr, now); err != nil {
			return err
		}
		out = rec
		return nil
	})
	return out, err
}

// Reject refuses a request and keeps it, for the audit.
//
// A revoked node is refused too. Rejected is a weaker word for the same
// outcome to the node, but not to the hub: LoadDenylist puts only
// revoked serials back on the denylist at start-up, so rejecting a
// revoked record would quietly let its certificate back in at the next
// restart. Revoked is sticky; delete is the way out of it.
func (a *Authority) Reject(nodeID, reason string) (*Record, error) {
	var out *Record
	err := a.Store.locked(func() error {
		rec, err := a.Store.get(nodeID)
		if err != nil {
			return err
		}
		a.Store.inWindow("reject", nodeID)
		switch rec.Status(a.now()) {
		case Accepted:
			return fmt.Errorf("%s is accepted; revoke it rather than rejecting it, so the serial reaches the denylist", nodeID)
		case Revoked:
			return fmt.Errorf("%s was revoked (%s); it stays revoked, so that its serial stays on the denylist", nodeID, rec.Reason)
		}
		rec.State = Rejected
		rec.Reason = reason
		rec.Updated = a.now()
		if err := a.Store.put(rec); err != nil {
			return err
		}
		out = rec
		return nil
	})
	return out, err
}

// Revoke withdraws an acceptance. The serial reaches the handshake
// denylist before the record is written, so the window in which a
// revoked certificate still works is not one that involves a disk.
//
// The serial is the one on disk under the store's lock, so it is the
// node's current certificate and not one a renewal has just replaced.
// Before DIVERGENCE 5.323 a renewal from the hub could write between
// this read and this write -- or after it -- and leave the node accepted
// with a fresh serial that nothing had denylisted.
func (a *Authority) Revoke(nodeID, reason string) (*Record, error) {
	var out *Record
	err := a.Store.locked(func() error {
		rec, err := a.Store.get(nodeID)
		if err != nil {
			return err
		}
		if rec.Serial == "" {
			return fmt.Errorf("%s holds no certificate to revoke", nodeID)
		}
		a.Store.inWindow("revoke", nodeID)
		if a.Revoker != nil {
			for _, c := range rec.Current() {
				a.Revoker.Revoke(c.Serial, reason)
			}
		}
		rec.State = Revoked
		rec.Reason = reason
		rec.Updated = a.now()
		if err := a.Store.put(rec); err != nil {
			return err
		}
		out = rec
		return nil
	})
	return out, err
}

// Delete removes a node's record and denies every certificate it named
// that has not yet expired: the current one, whatever the record's state,
// and the ones its renewals replaced. They are kept on disk apart from
// the records (DeletedCert), which is what lets a restart, and a hub
// that did not do the deleting, deny them too.
//
// This replaces a revoke-then-delete in each caller. The revocation was
// a state on the record that the delete then removed, so it lasted as
// long as the denylist of whichever process ran it: for the CLI, until
// the command exited, which meant a running hub never heard of it at all.
//
// Entries already expired are pruned here, because a delete is the one
// operation that adds to them.
func (a *Authority) Delete(nodeID string) ([]DeletedCert, error) {
	var kept []DeletedCert
	err := a.Store.locked(func() error {
		now := a.now()
		var err error
		kept, err = a.Store.delete(nodeID, now)
		if err != nil {
			return err
		}
		if a.Revoker != nil {
			for _, d := range kept {
				if d.Live(now) {
					a.Revoker.Revoke(d.Serial, d.Reason)
				}
			}
		}
		return a.Store.pruneDeleted(now)
	})
	return kept, err
}

// Renew reissues to a node that already holds a valid certificate,
// without an operator. SPEC 7.4: renewal needs no token and no
// decision, because the node has already authenticated as itself.
//
// The caller passes the certificate the peer authenticated with, not
// one from the request body.
//
// The check that the record is still accepted and the write of the new
// serial are one critical section, against the CLI as well as the hub's
// own goroutines, so a revocation lands wholly before it (and the renewal
// is refused) or wholly after it (and revokes the new serial).
// DIVERGENCE 5.323.
//
// It is RenewPQ for a node that sends no ML-DSA-87 request.
func (a *Authority) Renew(peer *x509.Certificate, csrPEM []byte) (*Result, error) {
	return a.RenewPQ(peer, csrPEM, nil)
}

// RenewPQ renews a node's certificate, and its ML-DSA-87 one when pqPEM
// carries a request bound to csrPEM's key. A renewal without one ends the
// ML-DSA-87 certificate the node held (issueAs).
func (a *Authority) RenewPQ(peer *x509.Certificate, csrPEM, pqPEM []byte) (*Result, error) {
	nodeID, err := pki.NodeIDFromCert(peer)
	if err != nil {
		return nil, err
	}
	// The same bound as Enroll, by the same check: this CSR is stored too.
	if err := checkCSRSize(csrPEM); err != nil {
		return nil, err
	}
	csr, err := pki.DecodeCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	// The renewal may carry a new key -- that is most of the point --
	// but it may not carry a new name.
	asked, err := pki.NodeIDFromCSR(csr)
	if err != nil {
		return nil, err
	}
	if asked != nodeID {
		return nil, fmt.Errorf("%w: %s asked to renew as %s", ErrRefused, nodeID, asked)
	}
	pq, err := decodePQ(csr, pqPEM)
	if err != nil {
		return nil, err
	}
	fingerprint, err := pki.FingerprintCSR(csr)
	if err != nil {
		return nil, err
	}
	var res *Result
	err = a.Store.locked(func() error {
		rec, err := a.Store.get(nodeID)
		if err != nil {
			return err
		}
		a.Store.inWindow("renew", nodeID)
		if rec.State != Accepted {
			return fmt.Errorf("%w: %s is %s", ErrRefused, nodeID, rec.State)
		}
		// Either of the node's current certificates may ask: a node that
		// connected on the ML-DSA-87 chain presents its ML-DSA-87 one.
		if !rec.Holds(pki.SerialString(peer)) {
			return fmt.Errorf("%w: %s presented serial %s and the hub issued %s",
				ErrRefused, nodeID, pki.SerialString(peer), rec.Serial)
		}
		// After the serial check, so that a stale certificate is told
		// it is stale rather than that it renews too often. Only Renew
		// is bounded: a reissue through Enroll is an operator's
		// decision or a spent token, and the node asked for neither.
		now := a.now()
		// A renewal is the hub's own ask when the hub's record says the
		// node was not yet sent the bundle it trusts now, or holds a
		// certificate from a CA it no longer issues from (the reconcile
		// loop's test, keystore.Behind). It is read from the record and
		// the CA files under the store's lock, never from the request,
		// so a node cannot claim it. The renewal that brings the node
		// level makes the record level, so the next one counts.
		// DIVERGENCE 5.838.
		set, _, err := a.ReloadCAs()
		if err != nil {
			return err
		}
		unsent, oldIssuer := Behind(rec, set, set.Fingerprints(), pki.IssuerIDOfPEM(rec.Cert))
		asked := unsent || oldIssuer
		if n := liveSuperseded(rec, now); n >= MaxSuperseded && !asked {
			return fmt.Errorf("%w: %s has renewed %d times within its certificates' lives, which is the limit; %s",
				ErrRefused, nodeID, n, whenRenewalIsAllowed(rec, now))
		}
		rec.Fingerprint = fingerprint
		rec.CSR = string(pki.EncodeCSR(csr.Raw))
		rec.PQCSR = pq
		res, err = a.issueAs(rec, csr, now, asked)
		return err
	})
	return res, err
}

// ReasonSuperseded is the denylist's reason for a serial a renewal
// replaced.
const ReasonSuperseded = "superseded by a renewal"

// AllowAccepted takes serial off the denylist if nodeID's record, read
// now and under the store's lock, is accepted and holds that serial, and
// the serial is neither superseded in it nor a deleted certificate.
//
// For a caller deciding from a snapshot. Reconcile reads every record and
// then walks them, and a revoke, delete or renewal made in this process
// between the read and the walk had denied the serial already, under this
// lock; allowing it from the snapshot undid that for a tick, during which
// the withdrawn certificate could connect, and a stream it opened then
// was not ended by the next denial (finding 134 of the 2026-12-10 audit,
// DIVERGENCE 5.948). Every one of those denies while holding this lock,
// so a decision made under it sees either none of a change or all of it.
func (a *Authority) AllowAccepted(nodeID, serial string) error {
	if a.Revoker == nil || serial == "" {
		return nil
	}
	return a.Store.locked(func() error {
		rec, err := a.Store.get(nodeID)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if rec.State != Accepted || !rec.Holds(serial) {
			return nil
		}
		for _, sup := range rec.Superseded {
			if sup.Serial == serial {
				return nil
			}
		}
		if path, err := a.Store.deletedPath(serial); err == nil {
			if _, err := os.Stat(path); err == nil {
				return nil
			}
		}
		a.Revoker.Allow(serial)
		return nil
	})
}

// LoadDenylist puts every revoked serial on the handshake denylist, and
// every superseded or deleted one whose certificate has not yet expired.
// A hub that restarts and forgets what it revoked is a hub that lets a
// revoked node back in, so this runs before the listener opens.
func (a *Authority) LoadDenylist() (int, error) {
	if a.Revoker == nil {
		return 0, nil
	}
	records, err := a.Store.List()
	if err != nil {
		return 0, err
	}
	deleted, err := a.Store.ListDeleted()
	if err != nil {
		return 0, err
	}
	now := a.now()
	n := 0
	for _, d := range deleted {
		if d.Live(now) {
			a.Revoker.Revoke(d.Serial, d.Reason)
			n++
		}
	}
	for _, rec := range records {
		for _, s := range rec.Superseded {
			if s.Live(now) {
				a.Revoker.Revoke(s.Serial, ReasonSuperseded)
				n++
			}
		}
		if rec.State == Revoked && rec.Serial != "" {
			reason := rec.Reason
			if reason == "" {
				reason = "revoked"
			}
			for _, c := range rec.Current() {
				a.Revoker.Revoke(c.Serial, reason)
				n++
			}
		}
	}
	return n, nil
}

// NeedsRenewal reports whether a certificate has passed the halfway
// point of its life.
func NeedsRenewal(cert *x509.Certificate, now time.Time) bool {
	life := cert.NotAfter.Sub(cert.NotBefore)
	if life <= 0 {
		return true
	}
	return !now.Before(cert.NotBefore.Add(time.Duration(float64(life) * RenewalFraction)))
}
