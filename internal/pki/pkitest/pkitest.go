// Package pkitest makes, for tests, what internal/pki no longer makes: a
// P-256 key and a P-256 enrollment CA.
//
// This build generates P-384 keys and nothing else, and the hub certifies
// nothing else (DIVERGENCE 5.789). But estates enrolled before 5.724 have
// a P-256 CA, and a P-256 CA is what `keys rotate-ca` exists to move them
// off, so the code that loads, trusts and issues from one is still live
// and still needs testing against the real thing. A test asks here rather
// than re-opening pki.GenerateKey to P-256, so that production code has no
// way to make one at all.
//
// The CA is made the way an estate's was: its key written to ca.key, and
// the certificate finished over it by pki.Files.CreateCA, which is what a
// hub does when it finds a CA key without a certificate.
package pkitest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// P256Key is a new P-256 private key.
func P256Key(t testing.TB) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// WriteP256CAKey writes a P-256 key as files' ca.key, so that the next
// CreateCA there -- or the next `halostat-hub serve`, which calls it --
// finishes a P-256 CA over it.
func WriteP256CAKey(t testing.TB, files pki.Files) {
	t.Helper()
	if err := files.WriteKey(pki.CAKeyFile, P256Key(t)); err != nil {
		t.Fatal(err)
	}
}

// P256CA is a P-256 enrollment CA in a directory of its own.
func P256CA(t testing.TB, commonName string, lifetime time.Duration) *pki.CA {
	t.Helper()
	files := pki.Files{Dir: t.TempDir()}
	return CreateP256CA(t, files, commonName, lifetime)
}

// CreateP256CA makes a P-256 enrollment CA in files, as an estate made
// before 5.724 has one.
func CreateP256CA(t testing.TB, files pki.Files, commonName string, lifetime time.Duration) *pki.CA {
	t.Helper()
	WriteP256CAKey(t, files)
	ca, err := files.CreateCA(pki.ECDSAP384, commonName, lifetime)
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := ca.Key.Public().(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		t.Fatalf("CreateCA did not finish the CA over the P-256 key it was given")
	}
	return ca
}
