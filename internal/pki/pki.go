// Package pki is the enrollment CA of SPEC section 7.
//
// A node's identity is an X.509 certificate issued by the hub, with the
// node ID in the subject common name and in a URI SAN of the form
// `halite://node/<node_id>`. The URI SAN is authoritative and the common
// name is for people to read: a common name is a free-text field that
// several things have historically been willing to match on, and a URI
// SAN has one meaning.
//
// The node's private key is generated on the node and never leaves it.
// The hub holds nothing that can impersonate a node, which is the one
// property that distinguishes this from Salt's arrangement, in which
// the master holds the minion's public key, // lexicon:allow
// and the trust is symmetric in practice if not in theory.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"
)

// URIScheme is the authoritative identity SAN's scheme and host.
const URIScheme = "halite"

// NodeURI is the URI SAN that names a node.
func NodeURI(nodeID string) *url.URL {
	return &url.URL{Scheme: URIScheme, Host: "node", Path: "/" + nodeID}
}

// NodeIDFromCert reads the authoritative identity out of a certificate.
//
// Only the URI SAN is consulted. Falling back to the common name would
// mean a certificate could carry two identities and the checker would
// pick one, which is the shape of a great many certificate bugs.
func NodeIDFromCert(cert *x509.Certificate) (string, error) {
	for _, u := range cert.URIs {
		if u.Scheme != URIScheme || u.Host != "node" {
			continue
		}
		id := strings.TrimPrefix(u.Path, "/")
		// Validated on the way out as well as on the way in: this is
		// the value a hub uses to name a file and to answer "who is
		// asking", and it arrives from the network.
		if err := ValidateNodeID(id); err != nil {
			return "", fmt.Errorf("the certificate's %s URI names no usable node: %w", URIScheme, err)
		}
		return id, nil
	}
	return "", fmt.Errorf("the certificate carries no %s://node/<id> URI, which is where the identity lives", URIScheme)
}

// KeyAlgorithm selects the key to generate. SPEC 7.1: the hub's PKI
// issues ECDSA on P-384 and nothing else. SPEC once listed RSA and Ed25519
// here too, and the configuration reference repeated it, while this type
// has only ever had the constants it had (5.722).
//
// It had a second, ECDSAP256, until the crypto profile became CNSA 1.0
// (DIVERGENCE 5.789). P-384 had been the default since 5.724; P-256 was
// still accepted as `key_algorithm`, as `--key-algorithm`, and from a
// node's request, and a renewal kept whichever curve the key had, so an
// estate enrolled before 5.724 stayed on P-256 for ever unless somebody
// re-enrolled it. Now nothing here makes a P-256 key, and the hub
// certifies none. What is still read is what already exists: a P-256
// enrollment CA loads, and issues, so that `keys rotate-ca` can move an
// estate off it without every node enrolling again (SPEC 7.5); and a
// signature made by a P-256 key still verifies where it is a record
// rather than a request (SignatureHash).
type KeyAlgorithm string

const (
	ECDSAP384 KeyAlgorithm = "ecdsa-p384"
)

// errP256 is the one answer to a P-256 key, configured or requested, so
// that every refusal names the way off it rather than only the rule.
func errP256(what string) error {
	return fmt.Errorf("%s is P-256, and this build issues only %s (SPEC 7.1, CNSA 1.0, DIVERGENCE 5.789); "+
		"an estate whose enrollment CA is P-256 moves with `halostat-hub keys rotate-ca begin`, "+
		"and a node moves to P-384 at its next renewal", what, ECDSAP384)
}

// ParseKeyAlgorithm reads the configured algorithm.
func ParseKeyAlgorithm(s string) (KeyAlgorithm, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", string(ECDSAP384), "p384", "ecdsa":
		// "ecdsa" alone means the default, as it always has.
		return ECDSAP384, nil
	case "ecdsa-p256", "p256":
		// Refused rather than read as P-384: a configuration that asks
		// for P-256 was written by somebody who wanted P-256, and
		// silently giving them something else is how a setting stops
		// meaning anything.
		return "", errP256(fmt.Sprintf("key_algorithm %q", s))
	}
	return "", fmt.Errorf("key_algorithm %q is not one this build issues; the one it issues is %s", s, ECDSAP384)
}

// AlgorithmOf names the algorithm of a key this package would generate,
// and refuses any other -- a P-256 key included, which this package made
// until 5.789 and makes no longer.
func AlgorithmOf(key crypto.Signer) (KeyAlgorithm, error) {
	if k, ok := key.Public().(*ecdsa.PublicKey); ok {
		switch k.Curve {
		case elliptic.P384():
			return ECDSAP384, nil
		case elliptic.P256():
			return "", errP256("the key")
		}
	}
	return "", fmt.Errorf("a %T key is not one this build issues; the one it issues is %s", key.Public(), ECDSAP384)
}

// CheckIssuableKey refuses a public key the hub would not have generated
// itself: anything but ECDSA on P-384. It is the gate on keys that arrive
// from elsewhere, in a node's request, as AlgorithmOf is on keys this
// package made; the two must name the same set, and the test beside them
// holds them to it.
//
// A P-256 key is refused here too, though the CA that would sign it may
// itself be P-256 (an estate not yet rotated). The node asking is either
// of this build, which no longer makes one, or of an older build, which
// has to be upgraded before the hub certifies it again: the certificate
// it holds keeps working until it expires, so the refusal is a deadline
// rather than an outage. The user's choice, 2026-12-07 (5.789).
func CheckIssuableKey(pub any) error {
	if k, ok := pub.(*ecdsa.PublicKey); ok {
		switch k.Curve {
		case elliptic.P384():
			return nil
		case elliptic.P256():
			return errP256("the request's key")
		}
		return fmt.Errorf("the request's key is ECDSA on %s, and this hub certifies only %s (SPEC 7.1)",
			k.Curve.Params().Name, ECDSAP384)
	}
	return fmt.Errorf("the request's key is %T, and this hub certifies only %s (SPEC 7.1)", pub, ECDSAP384)
}

// GenerateKey makes a private key of the named algorithm, which is
// P-384; "" means the same.
func GenerateKey(alg KeyAlgorithm) (crypto.Signer, error) {
	switch alg {
	case ECDSAP384, "":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	}
	return nil, fmt.Errorf("%q is not a key algorithm this build generates; the one it generates is %s", alg, ECDSAP384)
}

// serialNumber draws a 128-bit random serial.
//
// A counter would be smaller and is what a great many small CAs use; a
// random serial is what stops a certificate being predictable before it
// is issued, and 128 bits is the floor the CA/Browser Forum settled on
// after the SHA-1 collision work.
func serialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

// EncodeKey renders a private key as PEM.
func EncodeKey(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// DecodeKey reads a PEM private key.
func DecodeKey(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found where a private key was expected")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("the PEM block holds a %T, which cannot sign", key)
	}
	return signer, nil
}

// EncodeCert renders a certificate as PEM.
func EncodeCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// DecodeCert reads a PEM certificate.
//
// Exactly one: a second PEM block is an error. This read only the first
// block and ignored the rest, which was harmless while every file it read
// held one certificate and stopped being harmless when ca.crt became a
// set (SPEC 7.5): a two-CA bundle would have been trusted as its first CA
// wherever this read it, and nothing would have said so. A CA file is
// read with DecodeCerts; anything that reaches here with two blocks is a
// reader somebody missed, and it should fail where it can be seen.
// DIVERGENCE 5.787.
func DecodeCert(data []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found where a certificate was expected")
	}
	if next, _ := pem.Decode(rest); next != nil {
		return nil, fmt.Errorf("more than one PEM block where one certificate was expected; a CA bundle is read with DecodeCerts")
	}
	return x509.ParseCertificate(block.Bytes)
}

// EncodeCSR renders a certificate request as PEM.
func EncodeCSR(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// DecodeCSR reads a PEM certificate request, checks that its key is one
// this PKI issues, and checks its signature.
//
// The signature check is not optional and is not deferred: a CSR whose
// signature does not verify proves nothing about who holds the key, and
// the whole point of the request is that proof.
//
// The key check comes first. Until it existed the hub certified whatever
// public key a request carried -- RSA-1024, P-224, Ed25519 -- because
// the only check was the signature, and Go's parser admits all of them.
// SPEC 7.1's "two algorithms, in every build" was true of the keys the
// hub generated and of no key a node sent it. Checking before the
// signature also means a request for a large RSA key is refused before
// anybody spends a verification on it.
func DecodeCSR(data []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found where a certificate request was expected")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	if err := CheckIssuableKey(csr.PublicKey); err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("the request's signature does not verify, so it proves nothing "+
			"about who holds the key: %w", err)
	}
	return csr, nil
}

// ValidateNodeID accepts the identities a node may enrol under.
//
// The identity ends up in three places that each have their own idea of
// what a byte means -- a URI path, a certificate subject, and a file
// name in the hub's key store -- so it is restricted once, here, to what
// is unambiguous in all three: a hostname's alphabet, with underscores,
// which is what a node ID has been in practice.
//
// This is stricter than Salt, whose minion ID is any string at all and // lexicon:allow
// whose key store has had path traversal reported against it more than
// once.
func ValidateNodeID(nodeID string) error {
	if nodeID == "" {
		return fmt.Errorf("a node identity cannot be empty")
	}
	// 253 is the maximum length of a DNS name, and a node ID is a
	// hostname almost every time.
	if len(nodeID) > 253 {
		return fmt.Errorf("the node identity is %d bytes; the maximum is 253", len(nodeID))
	}
	if strings.HasPrefix(nodeID, "-") || strings.HasPrefix(nodeID, ".") {
		return fmt.Errorf("the node identity %q may not start with %q", nodeID, nodeID[:1])
	}
	if strings.Contains(nodeID, "..") {
		return fmt.Errorf("the node identity %q may not contain %q", nodeID, "..")
	}
	for _, r := range nodeID {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '_':
		default:
			return fmt.Errorf("the node identity %q contains %q; letters, digits, and .-_ are allowed", nodeID, string(r))
		}
	}
	return nil
}

// NewNodeCSR builds a certificate request for a node identity.
func NewNodeCSR(key crypto.Signer, nodeID string) ([]byte, error) {
	if err := ValidateNodeID(nodeID); err != nil {
		return nil, err
	}
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: nodeID},
		URIs:    []*url.URL{NodeURI(nodeID)},
	}
	return x509.CreateCertificateRequest(rand.Reader, tmpl, key)
}

// splitNames sorts what an operator wrote into the two kinds of subject
// alternative name a TLS client checks.
func splitNames(names []string) ([]string, []net.IP) {
	var dns []string
	var ips []net.IP
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if ip := net.ParseIP(name); ip != nil {
			ips = append(ips, ip)
			continue
		}
		dns = append(dns, name)
	}
	return dns, ips
}

// OperatorURI is the identity an operator's certificate carries.
//
// SPEC 23.5 binds a role to a principal spelled `cert:CN=<name>`, so
// the common name is what RBAC reads. The URI SAN is here for the same
// reason it is on a node: it says which kind of peer this is, in a
// field that has one meaning, so a node certificate cannot be presented
// where an operator's is wanted.
func OperatorURI(name string) *url.URL {
	return &url.URL{Scheme: URIScheme, Host: "operator", Path: "/" + name}
}

// OperatorFromCert reads an operator's name, and refuses a certificate
// that is not one.
func OperatorFromCert(cert *x509.Certificate) (string, error) {
	for _, u := range cert.URIs {
		if u.Scheme != URIScheme || u.Host != "operator" {
			continue
		}
		name := strings.TrimPrefix(u.Path, "/")
		if err := ValidateNodeID(name); err != nil {
			return "", fmt.Errorf("the certificate's %s URI names no usable operator: %w", URIScheme, err)
		}
		return name, nil
	}
	return "", fmt.Errorf("this is not an operator certificate: it carries no %s://operator/<name> URI", URIScheme)
}

// Principal is the RBAC spelling of who is asking, per SPEC 23.5.
func Principal(name string) string { return "cert:CN=" + name }

// IssueOperator signs a certificate for a person or a pipeline that
// drives the hub.
//
// Client authentication only: an operator certificate must not be
// usable to impersonate a hub, so it carries no server usage and no DNS
// names.
func (ca *CA) IssueOperator(key crypto.Signer, name string, lifetime time.Duration) ([]byte, error) {
	if err := ValidateNodeID(name); err != nil {
		return nil, err
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, err
	}
	now := ca.now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		URIs:         []*url.URL{OperatorURI(name)},
		NotBefore:    now.Add(-IssueBackdate),
		NotAfter:     now.Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	return x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Key)
}

// NodeIDFromCSR reads the identity a request asks for.
//
// The hub is not obliged to grant it -- IssueNode takes the identity
// from the hub's own decision -- but a request has to say who it thinks
// it is, and for the default enrollment mode that claim is what an
// operator compares out of band.
func NodeIDFromCSR(csr *x509.CertificateRequest) (string, error) {
	for _, u := range csr.URIs {
		if u.Scheme != URIScheme || u.Host != "node" {
			continue
		}
		id := strings.TrimPrefix(u.Path, "/")
		if err := ValidateNodeID(id); err != nil {
			return "", fmt.Errorf("the request's %s URI names no usable node: %w", URIScheme, err)
		}
		return id, nil
	}
	return "", fmt.Errorf("the request carries no %s://node/<id> URI, which is where the identity lives", URIScheme)
}

// CA is an enrollment authority.
type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
	// Now is the clock, so that a test can issue a certificate that has
	// already expired without waiting ninety days for it.
	Now func() time.Time
}

func (ca *CA) now() time.Time {
	if ca.Now != nil {
		return ca.Now()
	}
	return time.Now()
}

// NewCA creates a self-signed enrollment authority.
func NewCA(alg KeyAlgorithm, commonName string, lifetime time.Duration) (*CA, error) {
	key, err := GenerateKey(alg)
	if err != nil {
		return nil, err
	}
	return caFromKey(key, commonName, lifetime)
}

// caFromKey self-signs a CA certificate over a key that already exists:
// NewCA's second half, and what Files.CreateCA uses to finish a CA whose
// creation was interrupted after the key was written.
func caFromKey(key crypto.Signer, commonName string, lifetime time.Duration) (*CA, error) {
	serial, err := serialNumber()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-IssueBackdate),
		NotAfter:              now.Add(lifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		// One level: the CA issues node and hub certificates and nothing
		// issues anything else. A path length nobody needs is a path
		// length nobody audits.
		MaxPathLen:     0,
		MaxPathLenZero: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key}, nil
}

// IssueNode signs a node's certificate request.
//
// The request's subject and SANs are not copied. Only the node ID the
// hub decided on is used, so a request cannot ask for an identity by
// putting it in the CSR — which is the mistake that makes a great many
// enrollment systems into an identity free-for-all.
func (ca *CA) IssueNode(csr *x509.CertificateRequest, nodeID string, lifetime time.Duration) ([]byte, error) {
	if nodeID == "" {
		return nil, fmt.Errorf("issuing a certificate needs a node identity")
	}
	// DecodeCSR has already refused such a key, but a request can reach
	// here without passing through it, and this is where the signature
	// is made: the check belongs at the point that cannot be routed round.
	if err := CheckIssuableKey(csr.PublicKey); err != nil {
		return nil, err
	}
	return ca.issueNode(csr, nodeID, lifetime)
}

// issueNode is IssueNode after the key check, which differs between the
// P-384 CA and the ML-DSA-87 one (IssueNodePQ).
func (ca *CA) issueNode(csr *x509.CertificateRequest, nodeID string, lifetime time.Duration) ([]byte, error) {
	serial, err := serialNumber()
	if err != nil {
		return nil, err
	}
	now := ca.now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: nodeID},
		URIs:         []*url.URL{NodeURI(nodeID)},
		NotBefore:    now.Add(-IssueBackdate),
		NotAfter:     now.Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	return x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, csr.PublicKey, ca.Key)
}

// IssueHub signs the hub's own serving certificate.
func (ca *CA) IssueHub(key crypto.Signer, names []string, lifetime time.Duration) ([]byte, error) {
	serial, err := serialNumber()
	if err != nil {
		return nil, err
	}
	now := ca.now()
	// An address is an IP SAN and a name is a DNS SAN, and putting an
	// address in the DNS list produces a certificate that verifies for
	// nothing: `cannot validate certificate for 127.0.0.1 because it
	// doesn't contain any IP SANs` is what a node saw.
	dns, ips := splitNames(names)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "halostat hub"},
		DNSNames:     dns,
		IPAddresses:  ips,
		NotBefore:    now.Add(-IssueBackdate),
		NotAfter:     now.Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	return x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Key)
}
