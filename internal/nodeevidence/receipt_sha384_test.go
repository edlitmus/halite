package nodeevidence

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// **A receipt under a P-384 CA is signed over SHA-384** (DIVERGENCE
// 5.786), checked by openssl rather than by the code that made it. It was
// SHA-256 whatever the CA, and the default CA has been P-384 since 5.724.
func TestAP384ReceiptIsSHA384ForOpenSSL(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not on this machine, so the foreign check cannot run here")
	}
	ca, err := pki.NewCA(pki.ECDSAP384, "receipt test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	received := ReceivedNow(time.Now())
	sig, err := SignReceipt(ca.Key, nil, "web1.example", 7, someHash, received)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := base64.StdEncoding.DecodeString(sig)
	payload, err := ReceiptPayload("web1.example", 7, someHash, received)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	caPath := write("ca.crt", pki.EncodeCert(ca.Cert.Raw))
	payloadPath := write("payload", payload)
	sigPath := write("receipt.sig", der)
	pubPath := filepath.Join(dir, "ca.pub")
	if out, err := exec.Command(openssl, "x509", "-in", caPath, "-pubkey", "-noout", "-out", pubPath).CombinedOutput(); err != nil {
		t.Fatalf("openssl x509 -pubkey: %v: %s", err, out)
	}
	for _, c := range []struct {
		dgst string
		ok   bool
	}{{"-sha384", true}, {"-sha256", false}} {
		out, err := exec.Command(openssl, "dgst", c.dgst, "-verify", pubPath, "-signature", sigPath, payloadPath).CombinedOutput()
		if got := err == nil && strings.Contains(string(out), "Verified OK"); got != c.ok {
			t.Errorf("openssl dgst %s: verified %v, want %v: %s", c.dgst, got, c.ok, out)
		}
	}
}

// **A fresh receipt over SHA-256 from a P-384 CA is refused; one already
// filed in a chain is not.** A hub before 5.786 signed every receipt over
// SHA-256, and a node's chain keeps them: the evidence audit must not
// report them as breaks after the upgrade. A fresh one, from a hub still
// on the old build, is refused (the flag day chosen on 2026-12-04).
func TestAnOldDigestReceiptIsRefusedFreshAndKeptWhenStored(t *testing.T) {
	ca, err := pki.NewCA(pki.ECDSAP384, "receipt test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	received := ReceivedNow(time.Now())
	payload, err := ReceiptPayload("web1.example", 9, someHash, received)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	der, err := ecdsa.SignASN1(rand.Reader, ca.Key.(*ecdsa.PrivateKey), sum[:])
	if err != nil {
		t.Fatal(err)
	}
	old := base64.StdEncoding.EncodeToString(der)
	if err := VerifyReceipt(ca.Cert, "web1.example", 9, someHash, received, old); err == nil {
		t.Error("a fresh P-384 receipt over SHA-256 verified")
	}
	if err := VerifyStoredReceipt(ca.Cert, "web1.example", 9, someHash, received, old); err != nil {
		t.Errorf("a stored pre-5.786 receipt was refused: %v", err)
	}
	if err := VerifyStoredReceipt(ca.Cert, "web1.example", 10, someHash, received, old); err == nil {
		t.Error("a stored receipt verified for another record")
	}
	// A current receipt verifies both ways.
	sig, err := SignReceipt(ca.Key, nil, "web1.example", 9, someHash, received)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyReceipt(ca.Cert, "web1.example", 9, someHash, received, sig); err != nil {
		t.Error(err)
	}
	if err := VerifyStoredReceipt(ca.Cert, "web1.example", 9, someHash, received, sig); err != nil {
		t.Error(err)
	}
}
