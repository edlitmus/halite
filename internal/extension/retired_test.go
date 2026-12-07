package extension

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// What a node meets on the day bundles moved to P-384 and SHA-384
// (DIVERGENCE 5.791): trust keys, key files, signatures, manifests and
// pins made before it. Each is refused, and each refusal says what it is
// and what to do, because "does not verify" sends an operator to the
// wrong place for every one of them.

func TestAnEd25519TrustKeyIsRetired(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	for form, raw := range map[string][]byte{
		// The line every trust key was before 5.791: the raw 32 bytes.
		"raw":  public,
		"pkix": der,
	} {
		_, err := ParseTrustKey("release " + base64.StdEncoding.EncodeToString(raw))
		if !errors.Is(err, ErrRetiredKey) {
			t.Errorf("%s: an Ed25519 trust key is not retired: %v", form, err)
			continue
		}
		for _, want := range []string{"release", "Ed25519", "extensions key create"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: the refusal does not say %q: %v", form, want, err)
			}
		}
	}
}

func TestAP256TrustKeyIsRetired(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ParseTrustKey("old " + base64.StdEncoding.EncodeToString(der))
	if !errors.Is(err, ErrRetiredKey) || !strings.Contains(err.Error(), "P-256") {
		t.Errorf("a P-256 trust key was not refused by name: %v", err)
	}
}

// Malformed is not retired: the callers skip a retired key and stop on a
// malformed one, so the two must not be confused.
func TestAMalformedTrustKeyIsNotRetired(t *testing.T) {
	for _, line := range []string{"release", "release not-base64!!", "release " + base64.StdEncoding.EncodeToString([]byte("seventeen bytes!!"))} {
		if _, err := ParseTrustKey(line); err == nil || errors.Is(err, ErrRetiredKey) {
			t.Errorf("%q: %v", line, err)
		}
	}
}

func TestAnEd25519SigningKeyFileIsRefusedByName(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "extension-release.key")
	// The file CreateSigningKey wrote before 5.791.
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(private)), 0o600); err != nil {
		t.Fatal(err)
	}
	// Not merely "Ed25519": the path is in the message, and t.TempDir
	// names the directory after this test, whose name says Ed25519. An
	// assertion on the bare word passed with the recognition removed.
	_, err = LoadSigningKey(path)
	if err == nil || !strings.Contains(err.Error(), "is an Ed25519 signing key") ||
		!strings.Contains(err.Error(), "extensions key create") {
		t.Errorf("an Ed25519 key file was not refused by name: %v", err)
	}
}

func TestASigningKeyRoundTripsAndIsP384(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	public, err := CreateSigningKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if public.Curve != elliptic.P384() {
		t.Fatalf("a new signing key is on %s", public.Curve.Params().Name)
	}
	private, err := LoadSigningKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !private.PublicKey.Equal(public) {
		t.Error("the key read back is not the key made")
	}
	if _, err := CreateSigningKey(path); err == nil {
		t.Error("a signing key was replaced")
	}
}

func TestAP256SigningKeyDoesNotSign(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(key, make([]byte, 48)); err == nil || !strings.Contains(err.Error(), "P-384") {
		t.Errorf("a P-256 key signed a bundle: %v", err)
	}
}

func TestAnEd25519SignatureIsRefusedByName(t *testing.T) {
	dir, key, manifest := aBundle(t, nil)
	root, err := manifest.SigningRoot()
	if err != nil {
		t.Fatal(err)
	}
	_, old, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(old, append([]byte("halite-extension-bundle-v2\x00"), root...))
	if err := os.WriteFile(filepath.Join(dir, SignatureName), signature, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = Load(dir, loadOpts(key))
	if err == nil {
		t.Fatal("an Ed25519 signature was accepted")
	}
	for _, want := range []string{"Ed25519", "extensions sign"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
}

// A signature that is wrong and not Ed25519-shaped keeps the plain
// message: the explanation is for the one case it is true of.
func TestAWrongP384SignatureIsNotCalledEd25519(t *testing.T) {
	dir, key, _ := aBundle(t, nil)
	other, _ := newTestKey(t, "other")
	if err := os.WriteFile(filepath.Join(dir, SignatureName), mustSign(t, other, make([]byte, 48)), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(dir, loadOpts(key))
	if err == nil || strings.Contains(err.Error(), "Ed25519") || !strings.Contains(err.Error(), "does not verify") {
		t.Errorf("the refusal is %v", err)
	}
}

func TestAManifestOfSHA256DigestsIsRefusedByName(t *testing.T) {
	m := Manifest{
		Name: "echo", Version: "1.0.0", Kind: "module",
		Executables: map[string]string{"linux/amd64": "echo"},
		Files:       map[string]string{"echo": strings.Repeat("ab", 32)},
	}
	err := m.Check()
	if err == nil {
		t.Fatal("a manifest of SHA-256 digests was accepted")
	}
	for _, want := range []string{"SHA-256", "extensions sign", "5.791"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
}

func TestASHA256PinSaysSo(t *testing.T) {
	dir, key, manifest := aBundle(t, nil)
	opts := loadOpts(key)
	opts.Pin = Pin{Version: manifest.Version, Root: strings.Repeat("ab", 32)}
	_, err := Load(dir, opts)
	if err == nil {
		t.Fatal("a SHA-256 pin matched a SHA-384 bundle")
	}
	root, err2 := manifest.SigningRoot()
	if err2 != nil {
		t.Fatal(err2)
	}
	for _, want := range []string{"SHA-256 root", hex.EncodeToString(root)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
}

func TestTheRootAndTheDigestsAreSHA384(t *testing.T) {
	_, _, manifest := aBundle(t, nil)
	root, err := manifest.SigningRoot()
	if err != nil {
		t.Fatal(err)
	}
	if len(root) != 48 {
		t.Errorf("the signing root is %d bytes", len(root))
	}
	for rel, digest := range manifest.Files {
		if len(digest) != 96 {
			t.Errorf("%s has a %d-character digest", rel, len(digest))
		}
	}
}
