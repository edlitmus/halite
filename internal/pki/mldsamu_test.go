package pki

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// **A signature over μ is the pure signature over the message.** Signed
// by Go's own μ path (crypto.MLDSAMu) and checked by mldsa.Verify over
// the message, as a node checks a job's ML-DSA half: if MLDSAMu were the
// wrong construction -- HashML-DSA's prefix, a context, tr of the wrong
// length -- this would not verify. Long messages too, past KMS's 4 KB
// RAW limit, which is the case μ exists for.
func TestASignatureOverMuVerifiesOverTheMessage(t *testing.T) {
	key, err := GeneratePQKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 4096, 4097, 1 << 20} {
		message := bytes.Repeat([]byte{0x5a}, n)
		mu, err := MLDSAMu(key.PublicKey(), message)
		if err != nil {
			t.Fatal(err)
		}
		if len(mu) != MLDSAMuSize {
			t.Fatalf("μ is %d bytes", len(mu))
		}
		sig, err := key.Sign(nil, mu, crypto.MLDSAMu)
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(key.PublicKey(), message, sig, nil); err != nil {
			t.Errorf("%d bytes: a signature over μ does not verify over the message: %v", n, err)
		}
		other := append(bytes.Clone(message), 0)
		if err := mldsa.Verify(key.PublicKey(), other, sig, nil); err == nil {
			t.Errorf("%d bytes: a signature over μ verifies over another message", n)
		}
	}
}

func TestMuRefusesAKeyThatIsNotMLDSA87(t *testing.T) {
	k65, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	if _, err := MLDSAMu(k65.PublicKey(), []byte("x")); err == nil || !strings.Contains(err.Error(), "ML-DSA-65") {
		t.Errorf("an ML-DSA-65 key: %v", err)
	}
	if _, err := MLDSAMu(nil, []byte("x")); err == nil {
		t.Error("no key: no error")
	}
}

// **μ as OpenSSL computes it**, by the recipe AWS documents for KMS's
// EXTERNAL_MU ("Offline verification with ML-DSA key pairs"): the raw
// key out of the SubjectPublicKeyInfo, SHAKE256 to 64 bytes, then
// SHAKE256 over that, 0x00 0x00 and the message. The bytes must be the
// same, because KMS is handed what this function makes.
//
// Skipped where openssl has no SHAKE256 output length or no ML-DSA (3.5
// was the first with ML-DSA; the CI runners' are older).
func TestMuMatchesOpenSSLsRecipe(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not on this machine, so the foreign check cannot run here")
	}
	if out, err := exec.Command(openssl, "list", "-signature-algorithms").CombinedOutput(); err != nil ||
		!strings.Contains(string(out), "ML-DSA-87") {
		first, _, _ := strings.Cut(string(out), "\n")
		t.Skipf("this openssl has no ML-DSA-87, so the foreign check cannot run here: %s", first)
	}
	key, err := GeneratePQKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	spkiPath := filepath.Join(dir, "pub.der")
	if err := os.WriteFile(spkiPath, spki, 0o600); err != nil {
		t.Fatal(err)
	}
	message := bytes.Repeat([]byte("halostat μ "), 1000)
	msgPath := filepath.Join(dir, "message")
	if err := os.WriteFile(msgPath, message, 0o600); err != nil {
		t.Fatal(err)
	}
	// AWS's recipe, with the message read from a file rather than echo.
	script := `set -e
{ "$1" asn1parse -inform DER -in "$2" -strparse 17 -noout -out - 2>/dev/null |
    "$1" dgst -provider default -shake256 -xoflen 64 -binary
  printf '\000\000'
  cat "$3"
} | "$1" dgst -provider default -shake256 -xoflen 64 -binary`
	want, err := exec.Command("sh", "-c", script, "sh", openssl, spkiPath, msgPath).Output()
	if err != nil {
		t.Fatalf("openssl: %v", err)
	}
	got, err := MLDSAMu(key.PublicKey(), message)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("μ differs from OpenSSL's:\n got  %x\n want %x", got, want)
	}
}

// **μ written in pieces is μ of the whole.** relsign streams an archive
// through MLDSAMuHash beside its SHA-256 and SHA-384, and signs what it
// answers; a piece dropped or written twice at a boundary would be a
// signature over a file nobody has. Checked against MLDSAMu and, more to
// the point, by a signature over the streamed μ verifying over the
// message.
func TestMuWrittenInPiecesIsMuOfTheWhole(t *testing.T) {
	key, err := GeneratePQKey()
	if err != nil {
		t.Fatal(err)
	}
	message := make([]byte, 3<<20+17)
	for i := range message {
		message[i] = byte(i * 7)
	}
	whole, err := MLDSAMu(key.PublicKey(), message)
	if err != nil {
		t.Fatal(err)
	}
	for _, piece := range []int{1, 63, 4096, 32 << 10, len(message)} {
		m, err := NewMLDSAMu(key.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		for rest := message; len(rest) > 0; {
			n := min(piece, len(rest))
			m.Write(rest[:n])
			rest = rest[n:]
		}
		mu, err := m.Sum()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(mu, whole) {
			t.Errorf("pieces of %d: μ differs from μ of the whole", piece)
		}
		sig, err := key.Sign(nil, mu, crypto.MLDSAMu)
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(key.PublicKey(), message, sig, nil); err != nil {
			t.Errorf("pieces of %d: a signature over the streamed μ does not verify over the message", piece)
		}
		if _, err := m.Sum(); err == nil {
			t.Errorf("pieces of %d: a second Sum answered", piece)
		}
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("pieces of %d: a Write after Sum was accepted", piece)
				}
			}()
			m.Write([]byte{1})
		}()
	}
}
