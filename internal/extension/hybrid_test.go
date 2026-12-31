package extension

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/jobsign"
)

// hybridKey makes a hybrid signing key the way `extensions key create`
// does, and the trust keys a node would hold for it.
func hybridKey(t *testing.T, name string) (*jobsign.PrivateKey, []TrustKey) {
	t.Helper()
	key, err := CreateSigningKey(filepath.Join(t.TempDir(), name+".key"), "")
	if err != nil {
		t.Fatal(err)
	}
	lines, err := FormatTrustKeys(name, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 {
		t.Fatalf("a hybrid key formats as %d trust lines; want 2", len(lines))
	}
	keys, skipped := ParseTrustKeys(lines)
	if len(skipped) != 0 {
		t.Fatalf("a hybrid key's own lines do not parse: %v", skipped)
	}
	return key, keys
}

// resign writes a new manifest.sig over dir's bundle.
func resign(t *testing.T, dir string, key *jobsign.PrivateKey) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	root, err := m.SigningRoot()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(key, root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SignatureName), sig, 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func ecOnly(keys []TrustKey) []TrustKey {
	var out []TrustKey
	for _, k := range keys {
		if k.Key != nil {
			out = append(out, k)
		}
	}
	return out
}

func loadWith(dir string, keys []TrustKey) (*Bundle, error) {
	return Load(dir, LoadOptions{TrustKeys: keys, RequireSignature: true, Platform: "freebsd/amd64"})
}

// **A bundle signed with a hybrid key loads on a node that trusts both
// halves, and on one that trusts only P-384** (DIVERGENCE 5.802): the
// second is the rollout, a publisher moving to a hybrid key before any
// node is given its ML-DSA line.
func TestAHybridSignedBundleLoadsWithAndWithoutTheMLDSAKey(t *testing.T) {
	dir, _, _ := aBundle(t, nil)
	key, keys := hybridKey(t, "release")
	resign(t, dir, key)
	sig, _ := os.ReadFile(filepath.Join(dir, SignatureName))
	if _, pq, err := splitSignature(sig); err != nil || pq == nil {
		t.Fatalf("a hybrid key wrote a manifest.sig without an ML-DSA half: %v", err)
	}
	for name, trusted := range map[string][]TrustKey{"both": keys, "p384 only": ecOnly(keys)} {
		b, err := loadWith(dir, trusted)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if b.SignedBy != "release" {
			t.Errorf("%s: signed by %q", name, b.SignedBy)
		}
	}
}

// **Once a node trusts an ML-DSA key, a bundle signed with P-384 alone is
// refused**, and the refusal names the command that makes a hybrid key.
// That includes every bundle signed before 5.802.
func TestANodeTrustingMLDSARefusesAP384OnlyBundle(t *testing.T) {
	dir, _, _ := aBundle(t, nil)
	key, keys := hybridKey(t, "release")
	resign(t, dir, &jobsign.PrivateKey{EC: key.EC})
	if _, err := loadWith(dir, ecOnly(keys)); err != nil {
		t.Fatalf("a P-384 bundle on a node with no ML-DSA key: %v", err)
	}
	_, err := loadWith(dir, keys)
	if err == nil {
		t.Fatal("a P-384-only bundle loaded on a node that trusts an ML-DSA-87 key")
	}
	if !strings.Contains(err.Error(), "only a P-384 half") || !strings.Contains(err.Error(), "extensions key create") {
		t.Errorf("the refusal does not say what is missing and what to do: %v", err)
	}
}

// **The ML-DSA half covers the bundle**: one changed file, re-manifested
// and re-signed with the P-384 key alone, keeps the old ML-DSA half and
// is refused. That is the position of somebody who can forge P-384.
func TestTheMLDSAHalfCoversTheBundle(t *testing.T) {
	dir, _, m := aBundle(t, nil)
	key, keys := hybridKey(t, "release")
	resign(t, dir, key)
	old, _ := os.ReadFile(filepath.Join(dir, SignatureName))
	_, pqHalf, _ := splitSignature(old)

	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	changed, err := Build(dir, Manifest{Name: m.Name, Version: m.Version, Kind: m.Kind, Executables: m.Executables})
	if err != nil {
		t.Fatal(err)
	}
	writeManifest(t, dir, changed)
	resign(t, dir, &jobsign.PrivateKey{EC: key.EC})
	ecHalf, _ := os.ReadFile(filepath.Join(dir, SignatureName))
	if err := os.WriteFile(filepath.Join(dir, SignatureName), append(ecHalf, pqHalf...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWith(dir, keys); err == nil {
		t.Fatal("an ML-DSA half made for one bundle verified on another")
	}
}

// **Both halves are one publisher's.**
func TestBundleHalvesFromTwoKeysAreRefused(t *testing.T) {
	dir, _, _ := aBundle(t, nil)
	release, releaseKeys := hybridKey(t, "release")
	lab, labKeys := hybridKey(t, "lab")
	trusted := append(append([]TrustKey{}, releaseKeys...), labKeys...)
	resign(t, dir, release)
	r, _ := os.ReadFile(filepath.Join(dir, SignatureName))
	resign(t, dir, lab)
	l, _ := os.ReadFile(filepath.Join(dir, SignatureName))
	rEC, _, _ := splitSignature(r)
	_, lPQ, _ := splitSignature(l)
	if err := os.WriteFile(filepath.Join(dir, SignatureName), append(append([]byte{}, rEC...), lPQ...), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := loadWith(dir, trusted)
	if err == nil || !strings.Contains(err.Error(), "one signer's") {
		t.Fatalf("release's P-384 half with lab's ML-DSA half: %v", err)
	}
}

// **manifest.sig is the P-384 DER and nothing, or one ML-DSA-87
// signature.** Anything else after the DER is refused by what it is.
func TestTrailingBytesInManifestSigAreRefusedByName(t *testing.T) {
	dir, _, _ := aBundle(t, nil)
	key, keys := hybridKey(t, "release")
	resign(t, dir, key)
	sig, _ := os.ReadFile(filepath.Join(dir, SignatureName))
	for name, bad := range map[string][]byte{
		"one byte more":   append(append([]byte{}, sig...), 0),
		"one byte less":   sig[:len(sig)-1],
		"two mldsa":       append(append([]byte{}, sig...), sig[len(sig)-4627:]...),
		"p384 and a byte": append(append([]byte{}, sig[:len(sig)-4627]...), 1),
	} {
		if err := os.WriteFile(filepath.Join(dir, SignatureName), bad, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := loadWith(dir, ecOnly(keys))
		if err == nil || !strings.Contains(err.Error(), "after its P-384 half") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// **A key file holds one publisher**: P-384 then ML-DSA-87, and an
// ML-DSA key alone, or two of a kind, is refused. A file from before
// 5.802, the P-384 block alone, still loads.
func TestAnExtensionKeyFileHoldsOnePublisher(t *testing.T) {
	dir := t.TempDir()
	key, err := CreateSigningKey(filepath.Join(dir, "k"), "")
	if err != nil {
		t.Fatal(err)
	}
	file, _ := os.ReadFile(filepath.Join(dir, "k"))
	blocks := strings.SplitAfter(string(file), "-----END PRIVATE KEY-----\n")
	for name, f := range map[string]string{
		"two p384":   blocks[0] + blocks[0],
		"two mldsa":  blocks[0] + blocks[1] + blocks[1],
		"mldsa only": blocks[1],
	} {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
		if err := os.WriteFile(path, []byte(f), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSigningKey(path); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	old := filepath.Join(dir, "old")
	if err := os.WriteFile(old, []byte(blocks[0]), 0o600); err != nil {
		t.Fatal(err)
	}
	back, err := LoadSigningKey(old)
	if err != nil || !back.EC.Equal(key.EC) || back.PQ != nil {
		t.Errorf("a P-384 key file from before 5.802: %v", err)
	}
}

// **OpenSSL verifies the ML-DSA half of manifest.sig** over the
// documented message, the domain and the root, unhashed: the format is one
// a publisher's own tooling can check. And refuses it over another
// message. Skipped where openssl has no ML-DSA-87.
func TestOpenSSLVerifiesTheMLDSAHalfOfABundle(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not on this machine, so the foreign check cannot run here")
	}
	if out, err := exec.Command(openssl, "list", "-signature-algorithms").CombinedOutput(); err != nil ||
		!bytes.Contains(out, []byte("ML-DSA-87")) {
		t.Skip("this openssl has no ML-DSA-87")
	}
	dir, _, _ := aBundle(t, nil)
	key, _ := hybridKey(t, "release")
	root := resign(t, dir, key)
	sig, _ := os.ReadFile(filepath.Join(dir, SignatureName))
	_, pq, err := splitSignature(sig)
	if err != nil || pq == nil {
		t.Fatalf("no ML-DSA half: %v", err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(key.PQ.PublicKey())
	work := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(work, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pub := write("pq.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
	sigPath := write("pq.sig", pq)
	verify := func(message []byte) ([]byte, error) {
		return exec.Command(openssl, "pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin",
			"-in", write("message", message), "-sigfile", sigPath).CombinedOutput()
	}
	if out, err := verify(append([]byte("halite-extension-bundle-v3\x00"), root...)); err != nil ||
		!bytes.Contains(out, []byte("Verified Successfully")) {
		t.Fatalf("openssl could not verify the ML-DSA half: %v: %s", err, out)
	}
	if out, err := verify(append([]byte("halite-extension-bundle-v2\x00"), root...)); err == nil {
		t.Errorf("openssl verified the ML-DSA half over a different domain: %s", out)
	}
}
