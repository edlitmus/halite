package pki

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"time"
)

// The ML-DSA-87 enrollment CA: a second CA beside the P-384 one, with a
// second hub serving certificate under it (DIVERGENCE 5.804, the user's
// decision of 2026-12-08 for item 9 of the crypto profile).
//
// **Beside, not instead.** The P-384 CA is still the one that certifies
// every node and operator, that `keys rotate-ca` rotates, and that a
// node's `hub_fingerprint` pins. The ML-DSA-87 CA certifies one thing,
// the hub's own ML-DSA serving certificate, so that a node that trusts
// it is shown a chain a quantum adversary cannot forge; and it will sign
// the post-quantum half of anchor receipts, which every node can check
// because it already trusts the CA (internal/nodeevidence).
//
// Its own files rather than a second certificate in ca.crt, because
// ca.crt is the P-384 rotation's state: `rotate-ca begin` refuses a
// ca.crt that holds more than one CA, and `switch`, `finish` and `abort`
// each rewrite it from the P-384 generations they know about, which would
// silently drop an ML-DSA CA kept there. What a node is sent is the two
// together (CASet.Bundle), and a node keeps them in its one ca.crt, as it
// keeps both generations of a rotation.
//
// No rotation of this CA is built. It is made for ten years, as the P-384
// CA is, and a hub that has to replace it today removes the two files,
// lets `serve` make another, and waits for every node to be sent it.
const (
	PQCAKeyFile  = "ca-mldsa87.key"
	PQCACertFile = "ca-mldsa87.crt"
	// HubPQKeyFile and HubPQCertFile are the hub's ML-DSA-87 serving pair,
	// issued by the ML-DSA-87 CA and renewed by the rules hub.crt is.
	HubPQKeyFile  = "hub-mldsa87.key"
	HubPQCertFile = "hub-mldsa87.crt"
	// NodePQKeyFile and NodePQCertFile are a node's ML-DSA-87 pair, beside
	// node.key and node.crt, and optional: a node without them presents
	// its P-384 certificate everywhere (DIVERGENCE 5.804.5).
	NodePQKeyFile  = "node-mldsa87.key"
	NodePQCertFile = "node-mldsa87.crt"
)

// MLDSA87 names the post-quantum algorithm. It is not a value
// ParseKeyAlgorithm accepts: `key_algorithm` chooses the key every node
// and operator certificate carries, and that is still P-384 alone.
const MLDSA87 KeyAlgorithm = "ml-dsa-87"

// IsMLDSA87 reports whether pub is an ML-DSA-87 public key. ML-DSA-44 and
// ML-DSA-65 are not: CNSA 2.0 admits only the 87 parameter set, and a CA
// or a hub key of either is refused by name wherever this is asked.
func IsMLDSA87(pub any) bool {
	k, ok := pub.(*mldsa.PublicKey)
	return ok && k.Parameters() == mldsa.MLDSA87()
}

// GeneratePQKey makes an ML-DSA-87 private key.
func GeneratePQKey() (*mldsa.PrivateKey, error) {
	return mldsa.GenerateKey(mldsa.MLDSA87())
}

// NewPQCA creates a self-signed ML-DSA-87 enrollment CA, with the
// constraints NewCA gives the P-384 one.
func NewPQCA(commonName string, lifetime time.Duration) (*CA, error) {
	key, err := GeneratePQKey()
	if err != nil {
		return nil, err
	}
	return caFromKey(key, commonName, lifetime)
}

// EnsurePQCA loads the ML-DSA-87 CA, making it first if there is none,
// and reports whether it made it.
//
// Made by `serve` rather than by a command, unlike a rotation: a hub
// upgraded to this build has the CA at its next start, and every node is
// sent it at its next renewal, which the reconcile loop asks for as soon
// as the bundle the hub trusts differs from the one a node was last sent
// (keystore.Behind). Until a node has it, the node is shown the P-384
// chain, so the CA's arrival changes nothing anybody can see.
//
// The key is written before the certificate, and a key with no
// certificate is finished rather than refused, for the reason CreateCA
// gives (DIVERGENCE 5.739).
func (f Files) EnsurePQCA(commonName string, lifetime time.Duration) (*CA, bool, error) {
	if ca, err := f.LoadPQCA(nil); err != nil || ca != nil {
		return ca, false, err
	}
	if f.Exists(PQCAKeyFile) && !emptyRegularFile(f.Path(PQCAKeyFile)) {
		key, err := f.ReadKey(PQCAKeyFile)
		if err != nil {
			return nil, false, fmt.Errorf("%s holds no certificate and a key that cannot be read: %w", f.Path(PQCAKeyFile), err)
		}
		if !IsMLDSA87(key.Public()) {
			return nil, false, fmt.Errorf("%s holds a %T key, and the post-quantum CA is ML-DSA-87", f.Path(PQCAKeyFile), key.Public())
		}
		ca, err := caFromKey(key, commonName, lifetime)
		if err != nil {
			return nil, false, err
		}
		if err := f.WriteCert(PQCACertFile, ca.Cert.Raw); err != nil {
			return nil, false, err
		}
		return ca, true, nil
	}
	ca, err := NewPQCA(commonName, lifetime)
	if err != nil {
		return nil, false, err
	}
	if err := f.WriteKey(PQCAKeyFile, ca.Key); err != nil {
		return nil, false, err
	}
	if err := f.WriteCert(PQCACertFile, ca.Cert.Raw); err != nil {
		return nil, false, err
	}
	return ca, true, nil
}

// LoadPQCA reads the ML-DSA-87 CA, or nil and no error when this hub has
// none: a hub from before 5.804 that has not been started by this build.
//
// A certificate with no key, or a key that is not the certificate's, is
// an error rather than no CA. The certificate is what nodes have been
// sent; a hub that silently stopped holding its key would go on sending
// it while unable to issue or sign under it, and nothing would say why.
func (f Files) LoadPQCA(now func() time.Time) (*CA, error) {
	if !f.Exists(PQCACertFile) {
		return nil, nil
	}
	cert, err := f.ReadCert(PQCACertFile)
	if err != nil {
		return nil, err
	}
	if err := CheckCAs([]*x509.Certificate{cert}); err != nil {
		return nil, fmt.Errorf("%s: %w", f.Path(PQCACertFile), err)
	}
	if !IsMLDSA87(cert.PublicKey) {
		return nil, fmt.Errorf("%s holds a %T key, and the post-quantum CA is ML-DSA-87 (ML-DSA-44 and -65 are not CNSA 2.0)",
			f.Path(PQCACertFile), cert.PublicKey)
	}
	key, err := f.ReadKey(PQCAKeyFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s is here and %s is not, so the hub would send nodes a CA it cannot sign with", f.Path(PQCACertFile), f.Path(PQCAKeyFile))
	}
	if err != nil {
		return nil, err
	}
	if !keyMatches(cert, key) {
		return nil, fmt.Errorf("%s is not the certificate of the key in %s", f.Path(PQCACertFile), f.Path(PQCAKeyFile))
	}
	return &CA{Cert: cert, Key: key, Now: now}, nil
}

// IssueHubPQ signs the hub's ML-DSA-87 serving certificate. It is
// IssueHub held to the one key and the one CA it is for: an ML-DSA-87 CA
// certifying an ML-DSA-87 key, so the chain a node is shown is
// post-quantum end to end. A P-384 key under it, or an ML-DSA key under
// the P-384 CA, would be a chain no stronger than its classical link.
func (ca *CA) IssueHubPQ(key crypto.Signer, names []string, lifetime time.Duration) ([]byte, error) {
	if !IsMLDSA87(ca.Cert.PublicKey) {
		return nil, fmt.Errorf("the hub's post-quantum certificate is issued by the ML-DSA-87 CA, and this CA is %T", ca.Cert.PublicKey)
	}
	if !IsMLDSA87(key.Public()) {
		return nil, fmt.Errorf("the hub's post-quantum certificate is for an ML-DSA-87 key, and this key is %T", key.Public())
	}
	return ca.IssueHub(key, names, lifetime)
}

// IssueNodePQ signs a node's ML-DSA-87 certificate request: IssueNode
// held to the same pairing as IssueHubPQ, an ML-DSA-87 CA and an
// ML-DSA-87 key, and to nothing else. CheckIssuableKey stays P-384 only,
// so the P-384 CA can never be made to certify an ML-DSA key, and this
// is the only way an ML-DSA-87 key is certified for a client.
//
// 5.804 kept this CA from certifying any client. Issue 1209 reverses
// that, so that a node can authenticate under GODEBUG=tlsauth=pq, which
// allows only ML-DSA across the whole verified chain (DIVERGENCE 5.804.3).
func (ca *CA) IssueNodePQ(csr *x509.CertificateRequest, nodeID string, lifetime time.Duration) ([]byte, error) {
	if nodeID == "" {
		return nil, fmt.Errorf("issuing a certificate needs a node identity")
	}
	if !IsMLDSA87(ca.Cert.PublicKey) {
		return nil, fmt.Errorf("a node's post-quantum certificate is issued by the ML-DSA-87 CA, and this CA is %T", ca.Cert.PublicKey)
	}
	if !IsMLDSA87(csr.PublicKey) {
		return nil, fmt.Errorf("a node's post-quantum certificate is for an ML-DSA-87 key, and this request's key is %T", csr.PublicKey)
	}
	return ca.issueNode(csr, nodeID, lifetime)
}

// IssueOperatorPQ signs an operator's ML-DSA-87 certificate: IssueOperator
// held to an ML-DSA-87 CA and an ML-DSA-87 key, as IssueNodePQ is. Its
// name and URI are the P-384 certificate's, so the two authenticate the
// same principal, cert:CN=<name> (DIVERGENCE 5.804.6).
func (ca *CA) IssueOperatorPQ(key crypto.Signer, name string, lifetime time.Duration) ([]byte, error) {
	if !IsMLDSA87(ca.Cert.PublicKey) {
		return nil, fmt.Errorf("an operator's post-quantum certificate is issued by the ML-DSA-87 CA, and this CA is %T", ca.Cert.PublicKey)
	}
	if !IsMLDSA87(key.Public()) {
		return nil, fmt.Errorf("an operator's post-quantum certificate is for an ML-DSA-87 key, and this key is %T", key.Public())
	}
	return ca.IssueOperator(key, name, lifetime)
}

// PQKeyURI names an ML-DSA-87 public key by the SHA-256 of its
// SubjectPublicKeyInfo, as halite://pq-key/sha256/<hex>.
//
// A node's P-384 request carries it beside the node URI, so that the key
// an operator accepts by fingerprint vouches for the ML-DSA-87 key sent
// with it. Without it the two requests are bound only by arriving
// together, and anyone holding a copy of a node's P-384 request (the
// key store keeps one) could send it with an ML-DSA-87 request of their
// own and have the operator's acceptance certify that key as the node.
// A URI rather than an extension because halostat has no OID of its own,
// and the request's URIs are already signed by its key and never copied
// into a certificate (IssueNode). NodeIDFromCSR reads only host "node".
func PQKeyURI(pub crypto.PublicKey) (*url.URL, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return &url.URL{Scheme: URIScheme, Host: "pq-key", Path: "/sha256/" + hex.EncodeToString(sum[:])}, nil
}

// NewNodeCSRBound is NewNodeCSR for a node that also holds an ML-DSA-87
// key: the request carries PQKeyURI of that key.
func NewNodeCSRBound(key crypto.Signer, nodeID string, pq crypto.PublicKey) ([]byte, error) {
	if err := ValidateNodeID(nodeID); err != nil {
		return nil, err
	}
	bound, err := PQKeyURI(pq)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: nodeID},
		URIs:    []*url.URL{NodeURI(nodeID), bound},
	}
	return x509.CreateCertificateRequest(rand.Reader, tmpl, key)
}

// CheckPQBinding says whether the P-384 request vouches for the ML-DSA-87
// request's key: it must carry exactly one PQKeyURI, and that one must name
// pq's key.
func CheckPQBinding(classical, pq *x509.CertificateRequest) error {
	want, err := PQKeyURI(pq.PublicKey)
	if err != nil {
		return err
	}
	var named []string
	for _, u := range classical.URIs {
		if u.Scheme == URIScheme && u.Host == "pq-key" {
			named = append(named, u.String())
		}
	}
	switch {
	case len(named) == 0:
		return fmt.Errorf("the P-384 request names no post-quantum key, so nothing the operator accepts vouches for the ML-DSA-87 request beside it")
	case len(named) > 1:
		return fmt.Errorf("the P-384 request names %d post-quantum keys; it may name one", len(named))
	case named[0] != want.String():
		return fmt.Errorf("the P-384 request names a different post-quantum key from the ML-DSA-87 request beside it")
	}
	return nil
}

// DecodePQCSR is DecodeCSR for the ML-DSA-87 request beside a node's
// P-384 one: the same parsing and signature check, and an ML-DSA-87 key
// in place of P-384.
func DecodePQCSR(data []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found where a post-quantum certificate request was expected")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	if !IsMLDSA87(csr.PublicKey) {
		return nil, fmt.Errorf("the post-quantum request's key is %T, and this hub certifies only ML-DSA-87 there", csr.PublicKey)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("the post-quantum request's signature does not verify, so it proves nothing "+
			"about who holds the key: %w", err)
	}
	return csr, nil
}
