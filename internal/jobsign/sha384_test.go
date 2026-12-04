package jobsign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"testing"
)

// **A P-384 key signs a job over SHA-384, and a P-256 key over
// SHA-256** (DIVERGENCE 5.783), checked with the hash computed here
// rather than by Digest. It was SHA-256 whatever the key.
func TestAJobSignatureUsesTheHashItsCurveTakes(t *testing.T) {
	p := payload()
	for _, c := range []struct {
		alg  string
		hash func([]byte) []byte
	}{
		{"ecdsa-p384", func(b []byte) []byte { s := sha512.Sum384(b); return s[:] }},
		{"ecdsa-p256", func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }},
	} {
		k, err := GenerateKey(c.alg)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := Sign(k, p)
		if err != nil {
			t.Fatal(err)
		}
		der, _ := base64.StdEncoding.DecodeString(sig)
		if !ecdsa.VerifyASN1(&k.PublicKey, c.hash(Canonical(p)), der) {
			t.Errorf("%s: the signature is not over the hash its curve takes", c.alg)
		}
		if _, err := Verify([]SignerKey{{Name: "ops", Key: &k.PublicKey}}, p, sig); err != nil {
			t.Errorf("%s: %v", c.alg, err)
		}
	}
}

// **A P-384 signature over SHA-256 is refused, and says why.** That is
// what every signer before 5.783 made; the owner chose a flag day over a
// window in which nodes accept both (2026-12-04), so a node refuses it
// and tells the operator to re-sign rather than to suspect the key.
func TestAP384JobSignedOverSHA256IsRefusedAsOld(t *testing.T) {
	p := payload()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(Canonical(p))
	der, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify([]SignerKey{{Name: "ops", Key: &k.PublicKey}}, p, base64.StdEncoding.EncodeToString(der))
	if !errors.Is(err, ErrOldDigest) {
		t.Errorf("a P-384 signature over SHA-256: %v, want ErrOldDigest", err)
	}
}
