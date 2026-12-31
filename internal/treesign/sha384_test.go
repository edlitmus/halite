package treesign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/jobsign"
)

// **A P-384 key signs a manifest over SHA-384** (DIVERGENCE 5.786),
// checked with the hash computed here; and a P-384 signature over
// SHA-256, which `tree sign` made before, is refused by name.
func TestAP384ManifestIsSHA384AndTheOldFormIsRefused(t *testing.T) {
	raw := []byte(`{"schema":"halite-tree-v1","files":[]}` + "\n")
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := []jobsign.SignerKey{{Name: "ops", Key: &k.PublicKey}}

	line, err := SignatureLines(&jobsign.PrivateKey{EC: k}, raw)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := base64.StdEncoding.DecodeString(line)
	want := sha512.Sum384(append([]byte(domain), raw...))
	if !ecdsa.VerifyASN1(&k.PublicKey, want[:], der) {
		t.Error("the manifest signature is not over SHA-384 of the domain and the manifest")
	}
	if _, err := Verify(keys, raw, []byte(line+"\n")); err != nil {
		t.Error(err)
	}

	old := sha256.Sum256(append([]byte(domain), raw...))
	oldDER, err := ecdsa.SignASN1(rand.Reader, k, old[:])
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(keys, raw, []byte(base64.StdEncoding.EncodeToString(oldDER)+"\n"))
	if err == nil || !strings.Contains(err.Error(), "over SHA-256") {
		t.Errorf("a P-384 manifest signature over SHA-256: %v", err)
	}
}
