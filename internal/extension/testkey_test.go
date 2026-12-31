package extension

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/halostat/halostat/internal/jobsign"
)

// newTestKey is a fresh P-384 signing key and the trust key for it.
func newTestKey(t *testing.T, name string) (*ecdsa.PrivateKey, TrustKey) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return private, TrustKey{Name: name, Key: &private.PublicKey}
}

// mustSign is Sign for a test that has no use for the error.
func mustSign(t *testing.T, key *ecdsa.PrivateKey, root []byte) []byte {
	t.Helper()
	signature, err := Sign(&jobsign.PrivateKey{EC: key}, root)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}
