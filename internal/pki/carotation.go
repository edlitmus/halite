package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
)

// The files a CA rotation adds to the hub's PKI directory (SPEC 7.5).
//
// The rotation is held on disk, not in the running hub, because
// `halostat-hub keys rotate-ca` is a separate process from `serve`, as every
// `keys` subcommand is. The running hub reads these files again on every
// issuance and on its reconcile tick (keystore.Authority.CAs), so a phase
// the command line completes is the hub's within seconds, and a hub
// restarted half-way through a rotation resumes it from the same files.
const (
	// CANextKeyFile and CANextCertFile are the new CA while nodes are
	// learning to trust it, between `begin` and `switch`.
	CANextKeyFile  = "ca-next.key"
	CANextCertFile = "ca-next.crt"
	// CAPrevKeyFile is the old CA's key after `switch`, kept so the hub
	// can still sign a revocation list for what the old CA issued until
	// `finish`, and deleted then.
	CAPrevKeyFile = "ca-prev.key"
	// CARotationFile records the phase. Its absence is the ordinary state:
	// one CA, no rotation.
	CARotationFile = "ca-rotation.json"
)

// The phases of a rotation.
const (
	// RotationTrust is from `begin` to `switch`: ca.crt holds both CAs, the
	// hub issues from the old one, and every certificate it issues goes
	// out with the bundle, so the nodes learn the new CA under the old.
	RotationTrust = "trust"
	// RotationSwitched is from `switch` to `finish`: ca.key is the new CA's
	// key and everything the hub issues is the new CA's, while the old CA
	// is still trusted so that what it issued keeps working until it is
	// replaced.
	RotationSwitched = "switched"
)

// Rotation is the content of CARotationFile.
type Rotation struct {
	Phase string `json:"phase"`
	// From and To are the fingerprints (FingerprintCert) of the CA being
	// replaced and the CA replacing it.
	From     string    `json:"from"`
	To       string    `json:"to"`
	Began    time.Time `json:"began"`
	Switched time.Time `json:"switched,omitzero"`
}

// CASet is every CA the hub holds, as LoadCASet reads them.
type CASet struct {
	// Issuer is the CA that signs what the hub issues now: the one in
	// ca.crt whose key is ca.key.
	Issuer *CA
	// Trusted is ca.crt, in its order: the CAs the hub verifies a client
	// against and sends a node with every certificate it issues.
	Trusted []*x509.Certificate
	// Signers is every CA in Trusted whose key the hub holds, Issuer
	// first: what a revocation list is signed by, one each.
	Signers []*CA
	// Rotation is the rotation in progress, or nil.
	Rotation *Rotation
	// PQ is the ML-DSA-87 CA (pqca.go), or nil on a hub that has none. It
	// is not in Trusted, which is ca.crt and what a rotation rewrites: this
	// CA is replaced by its own files, not by a rotation. It is in Bundle,
	// which is what a node is sent, and the hub's listener verifies a client
	// against it beside Trusted, because it certifies nodes' ML-DSA-87
	// certificates since issue 1209 (DIVERGENCE 5.804.3).
	PQ *CA
	// Ignored is what ca.crt held that is not a classical CA, left out of
	// Trusted. The ML-DSA-87 CA got there when a node's bundle was written
	// over the hub's ca.crt (issue 997), and in Trusted it made a hub with
	// one CA look like one mid-rotation: `rotate-ca begin` refused with
	// "holds 2 CAs". Left out rather than refused, so the hub still starts;
	// the hub logs it and `rotate-ca status` lists it (DIVERGENCE 5.864).
	Ignored []*x509.Certificate
}

// isClassicalCA is whether a certificate's key is one the hub's enrollment
// CA can be: ECDSA, RSA or Ed25519. Anything else, the ML-DSA-87 CA
// included, is kept out of Trusted, which a rotation rewrites.
func isClassicalCA(c *x509.Certificate) bool {
	switch c.PublicKey.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey, ed25519.PublicKey:
		return true
	}
	return false
}

// Bundle is what a node is sent with every certificate it is issued: the
// trusted CAs, in order, and then the ML-DSA-87 CA. A node keeps them all
// in its ca.crt (pki.AdoptCABundle), verifies the hub against whichever
// chain it is shown, and offers transport.ALPNMLDSA87 once the ML-DSA CA
// is among them, which is what tells the hub that chain is one it can
// verify.
func (s *CASet) Bundle() []*x509.Certificate {
	if s.PQ == nil {
		return s.Trusted
	}
	// A ca.crt that already holds the ML-DSA-87 CA would send it twice,
	// and a node adopts the bundle verbatim (AdoptCABundle). The hub
	// writes none there, but a node's bundle written over the hub's
	// ca.crt did (#997), so compare the certificates, not the names.
	for _, c := range s.Trusted {
		if c.Equal(s.PQ.Cert) {
			return s.Trusted
		}
	}
	return append(append([]*x509.Certificate(nil), s.Trusted...), s.PQ.Cert)
}

// Fingerprints is the fingerprint of each CA in Bundle, in order: what a
// record keeps to say which bundle a node was last sent.
//
// The ML-DSA CA is in it, so the hub's first start with one makes every
// node's record differ from what it trusts now (keystore.Behind), and
// the reconcile loop asks each node to renew, which is how the node is
// sent the CA -- the path a rotation's new CA takes, for the same reason.
func (s *CASet) Fingerprints() []string {
	bundle := s.Bundle()
	out := make([]string, 0, len(bundle))
	for _, c := range bundle {
		fp, err := FingerprintCert(c)
		if err != nil {
			fp = "?"
		}
		out = append(out, fp)
	}
	return out
}

// ClientCAs is what a client certificate may chain to: Trusted, and the
// ML-DSA-87 CA when there is one, which certifies nodes since issue 1209.
// One list, because the handshake (serve's trustedCAs) and the check on
// every request after it (hub's retired-CA check) must agree, and they
// did not: the handshake let an ML-DSA-87 certificate in, and the request
// check refused everything it sent (DIVERGENCE 5.804.4).
func (s *CASet) ClientCAs() []*x509.Certificate {
	if s.PQ == nil {
		return s.Trusted
	}
	return append(append([]*x509.Certificate(nil), s.Trusted...), s.PQ.Cert)
}

// Same reports whether s and o hold the same CAs and issue from the same
// one: whether anything a running hub derives from its CAs has to change.
func (s *CASet) Same(o *CASet) bool {
	if s == nil || o == nil {
		return s == o
	}
	return s.Issuer.Cert.Equal(o.Issuer.Cert) && sameSet(s.Trusted, o.Trusted) && len(s.Signers) == len(o.Signers) &&
		sameSet(s.Bundle(), o.Bundle())
}

// SignerOf is the CA in s that issued cert, or nil when none of them did.
func (s *CASet) SignerOf(cert *x509.Certificate) *CA {
	for _, ca := range s.Signers {
		if cert.CheckSignatureFrom(ca.Cert) == nil {
			return ca
		}
	}
	return nil
}

// TrustedOf is the certificate in s.Trusted that issued cert, or nil.
func (s *CASet) TrustedOf(cert *x509.Certificate) *x509.Certificate {
	for _, c := range s.Trusted {
		if cert.CheckSignatureFrom(c) == nil {
			return c
		}
	}
	return nil
}

// LoadCASet reads the hub's CAs: ca.crt, ca.key, and through a rotation
// the other CA's key.
//
// ca.crt may hold more than one CA, so the issuer is found by its key
// rather than by being first: the one whose public key is ca.key's. That
// is what keeps the hub consistent across an interrupted `switch`, which
// writes ca.key before ca.crt -- whichever order the bundle is in, the
// hub issues from the key it has.
func (f Files) LoadCASet(now func() time.Time) (*CASet, error) {
	trusted, err := f.ReadCAs(CACertFile)
	if err != nil {
		return nil, err
	}
	key, err := f.ReadKey(CAKeyFile)
	if err != nil {
		return nil, err
	}
	set := &CASet{}
	for _, c := range trusted {
		if isClassicalCA(c) {
			set.Trusted = append(set.Trusted, c)
		} else {
			set.Ignored = append(set.Ignored, c)
		}
	}
	trusted = set.Trusted
	for _, c := range trusted {
		if keyMatches(c, key) {
			set.Issuer = &CA{Cert: c, Key: key, Now: now}
			break
		}
	}
	if set.Issuer == nil {
		return nil, fmt.Errorf("none of the %d CA certificates in %s is for the key in %s (%s), so the hub cannot tell which CA it issues from",
			len(trusted), f.Path(CACertFile), f.Path(CAKeyFile), Names(trusted))
	}
	set.Signers = []*CA{set.Issuer}
	for _, name := range []string{CANextKeyFile, CAPrevKeyFile} {
		other, err := f.ReadKey(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, c := range trusted {
			if keyMatches(c, other) && !c.Equal(set.Issuer.Cert) {
				set.Signers = append(set.Signers, &CA{Cert: c, Key: other, Now: now})
				break
			}
		}
	}
	if set.Rotation, err = f.ReadRotation(); err != nil {
		return nil, err
	}
	if set.PQ, err = f.LoadPQCA(now); err != nil {
		return nil, err
	}
	return set, nil
}

func keyMatches(cert *x509.Certificate, key crypto.Signer) bool {
	pub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(key.Public())
}

// ReadRotation reads CARotationFile, or nil when no rotation is in
// progress.
func (f Files) ReadRotation() (*Rotation, error) {
	raw, err := atomicfile.Read(f.Path(CARotationFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r Rotation
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("reading %s: %w", f.Path(CARotationFile), err)
	}
	if r.Phase != RotationTrust && r.Phase != RotationSwitched {
		return nil, fmt.Errorf("%s names phase %q, which is neither %q nor %q", f.Path(CARotationFile), r.Phase, RotationTrust, RotationSwitched)
	}
	return &r, nil
}

func (f Files) writeRotation(r *Rotation) error {
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(f.Path(CARotationFile), append(raw, '\n'), 0o644)
}

// BeginRotation makes a new CA and starts trusting it beside the one there
// is: `keys rotate-ca begin`. The caller holds the key store's lock, which
// is what issuance holds, so no certificate is issued half-way through.
//
// The new CA's key is written before anything names it, and ca.crt is
// written last: interrupted, the hub holds a ca-next.key nothing trusts,
// which AbortRotation removes and BeginRotation refuses to write over.
func (f Files) BeginRotation(alg KeyAlgorithm, commonName string, lifetime time.Duration, now time.Time) (*Rotation, *CA, error) {
	if r, err := f.ReadRotation(); err != nil {
		return nil, nil, err
	} else if r != nil {
		return nil, nil, fmt.Errorf("a CA rotation is already in progress (phase %q, begun %s); "+
			"`keys rotate-ca status` says where it is", r.Phase, r.Began.UTC().Format(time.RFC3339))
	}
	if f.Exists(CANextKeyFile) || f.Exists(CAPrevKeyFile) {
		return nil, nil, fmt.Errorf("%s holds a key from a rotation that did not complete; `keys rotate-ca abort` removes it", f.Dir)
	}
	set, err := f.LoadCASet(nil)
	if err != nil {
		return nil, nil, err
	}
	if len(set.Trusted) != 1 {
		return nil, nil, fmt.Errorf("%s holds %d CAs (%s) and no rotation is recorded, so there is no one CA to rotate from",
			f.Path(CACertFile), len(set.Trusted), Names(set.Trusted))
	}
	next, err := NewCA(alg, commonName, lifetime)
	if err != nil {
		return nil, nil, err
	}
	if err := f.WriteKey(CANextKeyFile, next.Key); err != nil {
		return nil, nil, err
	}
	if err := f.WriteCert(CANextCertFile, next.Cert.Raw); err != nil {
		return nil, nil, err
	}
	from, _ := FingerprintCert(set.Issuer.Cert)
	to, _ := FingerprintCert(next.Cert)
	r := &Rotation{Phase: RotationTrust, From: from, To: to, Began: now.UTC()}
	if err := f.writeRotation(r); err != nil {
		return nil, nil, err
	}
	if err := writeFile(f.Path(CACertFile), EncodeCerts([]*x509.Certificate{set.Issuer.Cert, next.Cert}), 0o644); err != nil {
		return nil, nil, err
	}
	return r, next, nil
}

// SwitchRotation makes the new CA the issuer: `keys rotate-ca switch`.
//
// The old key is copied to ca-prev.key before ca.key is replaced, so it is
// never only in memory. A second run after an interruption finds ca.key
// already the new key and does not copy it over the old one: that copy
// is the one way this could lose the old CA's key while the CA is still
// trusted.
func (f Files) SwitchRotation(now time.Time) (*Rotation, error) {
	r, err := f.ReadRotation()
	if err != nil {
		return nil, err
	}
	if r == nil || r.Phase != RotationTrust {
		return nil, errors.New("there is no rotation waiting to switch; `keys rotate-ca begin` starts one")
	}
	set, err := f.LoadCASet(nil)
	if err != nil {
		return nil, err
	}
	next, err := f.ReadKey(CANextKeyFile)
	if err != nil {
		return nil, fmt.Errorf("the new CA's key: %w", err)
	}
	var nextCert *x509.Certificate
	for _, c := range set.Trusted {
		if keyMatches(c, next) {
			nextCert = c
		}
	}
	if nextCert == nil {
		return nil, fmt.Errorf("%s holds no certificate for %s", f.Path(CACertFile), f.Path(CANextKeyFile))
	}
	if !keyMatches(nextCert, set.Issuer.Key) {
		if err := f.keepKey(CAPrevKeyFile, set.Issuer.Key); err != nil {
			return nil, err
		}
		if err := f.replaceCAKey(next); err != nil {
			return nil, err
		}
	}
	var old []*x509.Certificate
	for _, c := range set.Trusted {
		if !c.Equal(nextCert) {
			old = append(old, c)
		}
	}
	if err := writeFile(f.Path(CACertFile), EncodeCerts(append([]*x509.Certificate{nextCert}, old...)), 0o644); err != nil {
		return nil, err
	}
	r.Phase, r.Switched = RotationSwitched, now.UTC()
	if err := f.writeRotation(r); err != nil {
		return nil, err
	}
	for _, name := range []string{CANextKeyFile, CANextCertFile} {
		if err := removeIfThere(f.Path(name)); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// FinishRotation stops trusting the old CA: `keys rotate-ca finish`.
// Whether anything the old CA issued is still in use is the caller's
// question, because the answer is in the key store, not here.
//
// The old CA goes to ca-retired.crt before ca.crt drops it, as a node's
// does (AdoptCABundle), and its key is removed last.
func (f Files) FinishRotation() error {
	r, err := f.ReadRotation()
	if err != nil {
		return err
	}
	if r == nil || r.Phase != RotationSwitched {
		return errors.New("there is no switched rotation to finish; `keys rotate-ca status` says where it is")
	}
	set, err := f.LoadCASet(nil)
	if err != nil {
		return err
	}
	if _, err := f.AdoptCABundle(EncodeCerts([]*x509.Certificate{set.Issuer.Cert}), set.Trusted); err != nil {
		return err
	}
	if err := removeIfThere(f.Path(CAPrevKeyFile)); err != nil {
		return err
	}
	return removeIfThere(f.Path(CARotationFile))
}

// AbortRotation abandons a rotation that has not switched: `keys
// rotate-ca abort`. ca.crt goes back to the one CA, then the new CA's
// files are removed.
//
// After `switch` it refuses. The hub has issued from the new CA by then,
// and going back would strand every node that renewed; the way back is a
// rotation to a CA of the operator's choosing.
func (f Files) AbortRotation() error {
	r, err := f.ReadRotation()
	if err != nil {
		return err
	}
	if r != nil && r.Phase != RotationTrust {
		return errors.New("the rotation has switched: the hub issues from the new CA, and nodes hold its certificates. " +
			"It cannot be abandoned now; `keys rotate-ca finish` completes it")
	}
	if r == nil && !f.Exists(CANextKeyFile) && !f.Exists(CANextCertFile) {
		return errors.New("there is no CA rotation to abort")
	}
	set, err := f.LoadCASet(nil)
	if err != nil {
		return err
	}
	if len(set.Trusted) > 1 {
		if err := writeFile(f.Path(CACertFile), EncodeCerts([]*x509.Certificate{set.Issuer.Cert}), 0o644); err != nil {
			return err
		}
	}
	if err := removeIfThere(f.Path(CARotationFile)); err != nil {
		return err
	}
	for _, name := range []string{CANextKeyFile, CANextCertFile} {
		if err := removeIfThere(f.Path(name)); err != nil {
			return err
		}
	}
	return nil
}

// keepKey writes key under name, or finds it there already: a switch
// interrupted after writing ca-prev.key and run again. Anything else under
// that name is refused, as WriteKey refuses it.
func (f Files) keepKey(name string, key crypto.Signer) error {
	if held, err := f.ReadKey(name); err == nil {
		if pub, ok := held.Public().(interface{ Equal(crypto.PublicKey) bool }); ok && pub.Equal(key.Public()) {
			return nil
		}
	}
	return f.WriteKey(name, key)
}

// replaceCAKey writes key over ca.key: the one place a private key is
// replaced rather than written new, which WriteKey refuses on principle.
//
// It is safe here, and only here, because at the moment of the write both
// keys are held under other names -- the old in ca-prev.key, which
// keepKey has just written or found, and the new in ca-next.key, which is
// removed only after the phase is recorded. Nothing is lost if the write
// is interrupted: ca.key is the old key or the new, whole (atomicfile),
// and LoadCASet issues from whichever it is.
func (f Files) replaceCAKey(key crypto.Signer) error {
	pemBytes, err := EncodeKey(key)
	if err != nil {
		return err
	}
	return writeFile(f.Path(CAKeyFile), pemBytes, 0o600)
}

func removeIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// KeyID names a CA by its subject key identifier, and IssuerID names the
// CA that issued cert by its authority key identifier: the two agree when
// one issued the other. They are what the key store records beside a
// serial so that a revocation list can be signed by the CA that issued
// it, without a signature check per entry. Go sets both on everything
// this package makes; empty for a certificate that carries neither.
func KeyID(ca *x509.Certificate) string { return hex.EncodeToString(ca.SubjectKeyId) }

// IssuerID is the KeyID of the CA that issued cert. See KeyID.
func IssuerID(cert *x509.Certificate) string { return hex.EncodeToString(cert.AuthorityKeyId) }

// IssuerIDOfPEM is IssuerID for a certificate held as PEM, as a key store
// record holds one, or "" when it does not parse.
func IssuerIDOfPEM(certPEM string) string {
	if certPEM == "" {
		return ""
	}
	cert, err := DecodeCert([]byte(certPEM))
	if err != nil {
		return ""
	}
	return IssuerID(cert)
}
