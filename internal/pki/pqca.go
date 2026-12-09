package pki

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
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
