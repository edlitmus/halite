package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/halostat/halostat/ext"
	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/jobsign"
	"github.com/halostat/halostat/internal/pki"
)

func testKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestHandleSignsADigest(t *testing.T) {
	key := testKey(t)
	h := &handler{key: &jobsign.PrivateKey{EC: key}}
	digest := make([]byte, 48) // 48 bytes' worth of anything: a SHA-384 digest's length
	copy(digest, "0123456789012345678901234567890x0123456789abcdef")
	kwargs, _ := json.Marshal(signRequest{Digest: base64.StdEncoding.EncodeToString(digest)})

	out, err := h.handle(ext.Call{Function: "sign", Kwargs: kwargs})
	if err != nil {
		t.Fatal(err)
	}
	m, ok := out.(map[string]any)
	if !ok {
		t.Fatalf("result = %T", out)
	}
	sigB64, _ := m["signature"].(string)
	der, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		t.Fatalf("signature is not base64: %v", err)
	}
	if !ecdsa.VerifyASN1(&key.PublicKey, digest, der) {
		t.Error("the returned signature does not verify against the key's own public half")
	}
}

func TestHandleSignRejectsAMissingDigest(t *testing.T) {
	h := &handler{key: &jobsign.PrivateKey{EC: testKey(t)}}
	if _, err := h.handle(ext.Call{Function: "sign"}); err == nil {
		t.Error("sign with no digest at all was accepted")
	}
	kwargs, _ := json.Marshal(signRequest{Digest: ""})
	if _, err := h.handle(ext.Call{Function: "sign", Kwargs: kwargs}); err == nil {
		t.Error("sign with an empty digest was accepted")
	}
}

// The signature declares the digest its key takes -- SHA-384 now -- and
// halostat-ext-signer-kms refuses any other length. This one signed whatever it was given,
// so the two signers the host can be pointed at disagreed on what a
// valid request is, and a host bug that sent the wrong bytes would have
// been signed here and refused there.
func TestHandleSignRefusesADigestThatIsNotSHA384(t *testing.T) {
	h := &handler{key: &jobsign.PrivateKey{EC: testKey(t)}}
	for _, n := range []int{1, 20, 32, 47, 49, 64} {
		kwargs, _ := json.Marshal(signRequest{Digest: base64.StdEncoding.EncodeToString(make([]byte, n))})
		if _, err := h.handle(ext.Call{Function: "sign", Kwargs: kwargs}); err == nil {
			t.Errorf("a %d-byte digest was signed", n)
		} else if !strings.Contains(err.Error(), "48-byte") {
			t.Errorf("a %d-byte digest: %v", n, err)
		}
	}
}

func TestHandleSignRejectsANonBase64Digest(t *testing.T) {
	h := &handler{key: &jobsign.PrivateKey{EC: testKey(t)}}
	kwargs, _ := json.Marshal(signRequest{Digest: "not base64!!"})
	if _, err := h.handle(ext.Call{Function: "sign", Kwargs: kwargs}); err == nil {
		t.Error("a non-base64 digest was accepted")
	}
}

func TestHandlePublicKeyReportsThePairedKey(t *testing.T) {
	key := testKey(t)
	h := &handler{key: &jobsign.PrivateKey{EC: key}}
	out, err := h.handle(ext.Call{Function: "public_key"})
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	der, err := base64.StdEncoding.DecodeString(m["public_key"].(string))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		t.Error("the reported public key does not match the handler's own key")
	}
}

func TestHandleRefusesAnUnknownFunction(t *testing.T) {
	h := &handler{key: &jobsign.PrivateKey{EC: testKey(t)}}
	if _, err := h.handle(ext.Call{Function: "detach"}); err == nil {
		t.Error("an unknown function was accepted")
	}
}

func TestLoadKeyNeedsThePathSet(t *testing.T) {
	if _, err := loadKey(""); err == nil {
		t.Error("an empty path was accepted")
	}
}

func TestLoadKeyReadsAPKCS8PEMFile(t *testing.T) {
	key := testKey(t)
	pemBytes, err := jobsign.EncodePrivateKey(&jobsign.PrivateKey{EC: key})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "signer.key")
	// fileperm.WriteFile: a plain os.WriteFile inherits BUILTIN\Users on
	// Windows, and loadKey refuses a key others can read.
	if err := fileperm.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !got.EC.Equal(key) {
		t.Error("the key read back does not match the one written")
	}
}

// A key file anyone else on the machine can read is refused, and the refusal
// names the file, who can read it and what to run (issue 321, section 5;
// 5.412 had left the mode unchecked as a policy choice for the owner, who
// has now made it: the node's own rule for a signing secret).
//
// Mode bits are the answer on unix only; on Windows the same check reads the
// file's access list, which this test does not build, so it is skipped there.
// The mode is set with Chmod after the write, because the umask would
// otherwise turn the test's 0644 into whatever the runner's umask allows.
func TestLoadKeyRefusesAKeyOthersCanRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a mode says nothing about who can read a file on Windows; the check reads its access list")
	}
	key := testKey(t)
	pemBytes, err := jobsign.EncodePrivateKey(&jobsign.PrivateKey{EC: key})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode   os.FileMode
		refuse bool
	}{
		{0o600, false},
		{0o400, false},
		{0o640, true},
		{0o604, true},
		{0o644, true},
		{0o660, true},
		{0o666, true},
	} {
		t.Run(fmt.Sprintf("%04o", tc.mode), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "signer.key")
			if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			got, err := loadKey(path)
			if !tc.refuse {
				if err != nil || got == nil {
					t.Fatalf("a key with mode %04o was refused: %v", tc.mode, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("a key with mode %04o was accepted", tc.mode)
			}
			for _, want := range []string{path, "can be read by", fmt.Sprintf("mode %o", tc.mode)} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err = %q, want it to contain %q", err, want)
				}
			}
		})
	}
}

func TestLoadKeyNamesTheFileOnAFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "signer.key")
	if err := os.WriteFile(path, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadKey(path)
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("err = %v, want it to name %s", err, path)
	}
}

// TestFunctionsDeclareWhatTheHandlerAnswers pins the signature list
// against the three functions handle actually implements (sign_mu since
// 5.806), so a fourth one added to handle without a matching entry here
// -- or the reverse -- is a `sys.list_extensions` answer nobody can call.
func TestFunctionsDeclareWhatTheHandlerAnswers(t *testing.T) {
	names := map[string]bool{}
	for _, s := range functions() {
		names[s.Function] = true
	}
	for _, want := range []string{"sign", "sign_mu", "public_key"} {
		if !names[want] {
			t.Errorf("functions() does not declare %q", want)
		}
	}
	if len(names) != 3 {
		t.Errorf("functions() declares %d functions, want exactly sign, sign_mu and public_key", len(names))
	}
}

// **sign_mu signs μ with the file's ML-DSA-87 key** (5.806), and the
// signature verifies over the message μ came from; public_key reports
// that key. A file without one refuses sign_mu, and μ of the wrong
// length is refused before signing.
func TestSignMuSignsWithTheMLDSAKey(t *testing.T) {
	key, err := jobsign.GenerateKey("")
	if err != nil {
		t.Fatal(err)
	}
	h := &handler{key: key}
	out, err := h.handle(ext.Call{Function: "public_key"})
	if err != nil {
		t.Fatal(err)
	}
	pqDER, _ := base64.StdEncoding.DecodeString(out.(map[string]any)["pq_public_key"].(string))
	parsed, err := x509.ParsePKIXPublicKey(pqDER)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := parsed.(*mldsa.PublicKey)
	if !ok || !pub.Equal(key.PQ.PublicKey()) {
		t.Fatal("public_key did not report the file's ML-DSA key")
	}
	message := []byte("halostat job canonical bytes")
	mu, _ := pki.MLDSAMu(pub, message)
	kwargs, _ := json.Marshal(map[string]string{"mu": base64.StdEncoding.EncodeToString(mu)})
	out, err = h.handle(ext.Call{Function: "sign_mu", Kwargs: kwargs})
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(out.(map[string]any)["signature"].(string))
	if err := mldsa.Verify(pub, message, sig, nil); err != nil {
		t.Errorf("the signature over μ does not verify over the message: %v", err)
	}

	short, _ := json.Marshal(map[string]string{"mu": base64.StdEncoding.EncodeToString(mu[:48])})
	if _, err := h.handle(ext.Call{Function: "sign_mu", Kwargs: short}); err == nil || !strings.Contains(err.Error(), "μ is 48 bytes") {
		t.Errorf("a 48-byte μ: %v", err)
	}
	ecOnly := &handler{key: &jobsign.PrivateKey{EC: key.EC}}
	if _, err := ecOnly.handle(ext.Call{Function: "sign_mu", Kwargs: kwargs}); err == nil {
		t.Error("a P-384-only key file answered sign_mu")
	}
	out, _ = ecOnly.handle(ext.Call{Function: "public_key"})
	if _, ok := out.(map[string]any)["pq_public_key"]; ok {
		t.Error("a P-384-only key file reported an ML-DSA key")
	}
}
