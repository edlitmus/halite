package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/halostat/halostat/internal/atomicfile"
)

// CARetiredFile holds the enrollment CAs this node trusted once and its
// hub has since stopped sending: the generations a CA rotation retired
// (SPEC 7.5).
//
// Kept rather than forgotten because some of what a node holds was
// signed by a CA that is no longer current, and stays worth checking:
// the anchor receipts in its evidence chain are signed with the CA key
// of the day (internal/nodeevidence), and a receipt from before a
// rotation would otherwise read as a break in the chain. Nothing here is
// trusted for a connection. ca.crt is what the node connects with; this
// file is what it checks old records against.
const CARetiredFile = "ca-retired.crt"

// MaxCABundle bounds how many CAs a bundle may hold. A rotation has two
// generations in flight at once; the bound is there so that a hub, or a
// file, cannot make a node parse and trust an unbounded list.
const MaxCABundle = 8

// DecodeCerts reads every certificate in a PEM file, in order.
//
// The enrollment CA is a set rather than one certificate while a
// rotation is under way: the hub sends the old and the new CA together,
// and a node has to trust both until the fleet has moved (SPEC 7.5).
// DecodeCert read only the first block of whatever it was given, so a
// two-CA ca.crt would have been trusted as its first CA everywhere,
// silently; DecodeCert now refuses a second block, and a reader of a CA
// file reads it with this instead (DIVERGENCE 5.787).
//
// Every block must be a CERTIFICATE. Anything else in the file is an
// error rather than skipped, because a file that holds a key or a
// request beside a certificate is a file somebody got wrong, and the
// node is better off saying so than trusting the part it understood.
func DecodeCerts(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("a %s block where only certificates were expected", block.Type)
		}
		if len(out) == MaxCABundle {
			return nil, fmt.Errorf("more than %d certificates in one file", MaxCABundle)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, cert)
	}
	if len(out) == 0 {
		return nil, errors.New("no PEM block found where a certificate was expected")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("text after the last certificate that is not a PEM block")
	}
	return out, nil
}

// EncodeCerts is the PEM of certs, one block each, in order.
func EncodeCerts(certs []*x509.Certificate) []byte {
	var b bytes.Buffer
	for _, c := range certs {
		b.Write(EncodeCert(c.Raw))
	}
	return b.Bytes()
}

// CheckCAs reports whether every certificate in certs is a CA: one with
// valid basic constraints that says so, and that may sign certificates.
func CheckCAs(certs []*x509.Certificate) error {
	for _, c := range certs {
		if !c.BasicConstraintsValid || !c.IsCA {
			return fmt.Errorf("%q is not a CA certificate", c.Subject.CommonName)
		}
		if c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCertSign == 0 {
			return fmt.Errorf("%q is a CA that may not sign certificates", c.Subject.CommonName)
		}
	}
	return nil
}

// ReadCAs reads a file of CA certificates: ca.crt, or a CA file an
// operator delivered. Every certificate in it must be a CA.
func (f Files) ReadCAs(name string) ([]*x509.Certificate, error) {
	raw, err := atomicfile.Read(f.Path(name))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", f.Path(name), err)
	}
	certs, err := DecodeCerts(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Path(name), err)
	}
	if err := CheckCAs(certs); err != nil {
		return nil, fmt.Errorf("%s: %w", f.Path(name), err)
	}
	return certs, nil
}

// ReadRetiredCAs reads CARetiredFile, and is empty and not an error when
// there is none: a node that has never seen a rotation has retired
// nothing.
func (f Files) ReadRetiredCAs() ([]*x509.Certificate, error) {
	if !f.Exists(CARetiredFile) {
		return nil, nil
	}
	return f.ReadCAs(CARetiredFile)
}

// AdoptCABundle replaces this node's CA bundle with offered, the PEM a
// hub sent with a certificate it issued, and answers whether anything
// changed.
//
// **The continuity rule.** offered is adopted only if it holds at least
// one CA in trusted, the set the node trusts now. A hub moving its
// estate to a new CA sends the old and the new together, and a node
// that trusts the old learns the new from a hub it has already
// authenticated as the old; when the hub later drops the old, the node
// already trusts the new, and the rule still holds. A bundle that shares
// nothing with what the node trusts is a CA the node is being asked to
// start trusting, and that decision is the operator's out-of-band
// fingerprint at first contact (SPEC 7.3), never a hub's say-so over a
// session.
//
// Before this, a renewal wrote whatever CA the hub sent over ca.crt,
// unchecked (renewal.WriteIdentity, InstallIdentity): a hub, or anything
// holding its serving key, could replace the root a node verifies it
// against with any certificate at all, and the node would trust it from
// the next connection on. DIVERGENCE 5.787.
//
// Every CA in trusted that offered drops is appended to CARetiredFile
// before ca.crt is replaced, so an interruption between the two leaves a
// CA recorded twice rather than forgotten.
func (f Files) AdoptCABundle(offered []byte, trusted []*x509.Certificate) (bool, error) {
	certs, err := DecodeCerts(offered)
	if err != nil {
		return false, fmt.Errorf("the CA bundle the hub sent: %w", err)
	}
	if err := CheckCAs(certs); err != nil {
		return false, fmt.Errorf("the CA bundle the hub sent: %w", err)
	}
	if len(trusted) == 0 {
		return false, errors.New("this node trusts no CA yet, so it cannot tell whether the hub's bundle continues one; " +
			"a first CA is pinned by its fingerprint (hub_fingerprint), not adopted")
	}
	if !overlaps(certs, trusted) {
		return false, fmt.Errorf("the hub sent a CA bundle (%s) that holds none of the CAs this node trusts (%s), "+
			"and a node does not start trusting a CA because a hub said so. If the hub's CA was replaced on purpose, "+
			"this node has to enroll again with the new fingerprint", Names(certs), Names(trusted))
	}
	current, err := f.currentCAs()
	if err != nil {
		return false, err
	}
	var dropped []*x509.Certificate
	for _, c := range trusted {
		if !contains(certs, c) {
			dropped = append(dropped, c)
		}
	}
	if len(dropped) == 0 && sameSet(certs, current) {
		return false, nil
	}
	if len(dropped) > 0 {
		retired, err := f.ReadRetiredCAs()
		if err != nil {
			return false, err
		}
		for _, c := range dropped {
			if !contains(retired, c) {
				retired = append(retired, c)
			}
		}
		// The retired list grows by one generation per rotation and is
		// never pruned: it is what old records are checked against. The
		// bound is MaxCABundle generations, which is decades of
		// rotations at any interval anybody would choose.
		if len(retired) > MaxCABundle {
			retired = retired[len(retired)-MaxCABundle:]
		}
		if err := f.Ensure(); err != nil {
			return false, err
		}
		if err := writeFile(f.Path(CARetiredFile), EncodeCerts(retired), 0o644); err != nil {
			return false, err
		}
	}
	if err := f.Ensure(); err != nil {
		return false, err
	}
	if err := writeFile(f.Path(CACertFile), EncodeCerts(certs), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

// currentCAs is ca.crt as it is on disk, or nothing when there is none
// yet: the node that is enrolling for the first time holds its CA only
// in memory until the hub's answer is written.
func (f Files) currentCAs() ([]*x509.Certificate, error) {
	if !f.Exists(CACertFile) {
		return nil, nil
	}
	return f.ReadCAs(CACertFile)
}

// PinMatches reports whether the fingerprint want names any CA in sets.
//
// A node's `hub_fingerprint` names the CA it pinned at first contact. A
// rotation moves the node to a CA the fingerprint does not name, by the
// continuity rule (AdoptCABundle), and the first CA moves to
// CARetiredFile; the pin is still the root of the node's trust, and is
// satisfied by the CA it names wherever the node now keeps it.
func PinMatches(want string, sets ...[]*x509.Certificate) (bool, error) {
	for _, set := range sets {
		for _, c := range set {
			got, err := FingerprintCert(c)
			if err != nil {
				return false, err
			}
			if FingerprintEqual(want, got) {
				return true, nil
			}
		}
	}
	return false, nil
}

// Names is the common names of certs, for a message.
func Names(certs []*x509.Certificate) string {
	var b bytes.Buffer
	for i, c := range certs {
		if i > 0 {
			b.WriteString(", ")
		}
		fp, _ := FingerprintCert(c)
		if len(fp) > 11 {
			fp = fp[:11]
		}
		fmt.Fprintf(&b, "%q %s", c.Subject.CommonName, fp)
	}
	return b.String()
}

// SameCAs reports whether a and b hold the same certificates, in any
// order.
func SameCAs(a, b []*x509.Certificate) bool { return sameSet(a, b) }

func overlaps(a, b []*x509.Certificate) bool {
	for _, c := range a {
		if contains(b, c) {
			return true
		}
	}
	return false
}

func contains(set []*x509.Certificate, c *x509.Certificate) bool {
	for _, s := range set {
		if bytes.Equal(s.Raw, c.Raw) {
			return true
		}
	}
	return false
}

func sameSet(a, b []*x509.Certificate) bool {
	if len(a) != len(b) {
		return false
	}
	for _, c := range a {
		if !contains(b, c) {
			return false
		}
	}
	return true
}
