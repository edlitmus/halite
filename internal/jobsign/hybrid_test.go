package jobsign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// hybridSigner makes a hybrid key and the trusted-key entries a node
// would hold for it.
func hybridSigner(t *testing.T, name string) (*PrivateKey, []SignerKey) {
	t.Helper()
	k, err := GenerateKey("")
	if err != nil {
		t.Fatal(err)
	}
	lines, err := FormatSignerKeys(name, k)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 {
		t.Fatalf("a hybrid key formats as %d lines; want 2", len(lines))
	}
	keys, skipped := ParseSignerKeys(lines)
	if len(skipped) != 0 {
		t.Fatalf("a hybrid key's own lines do not parse: %v", skipped)
	}
	return k, keys
}

func pOnly(keys []SignerKey) []SignerKey {
	var out []SignerKey
	for _, k := range keys {
		if k.Key != nil {
			out = append(out, k)
		}
	}
	return out
}

// **A hybrid signature verifies on a node that trusts both halves, and
// on one that trusts only the P-384 half** (DIVERGENCE 5.801). The second
// is the rollout: a signer moves to a hybrid key before any node is told
// about its ML-DSA half, and nothing it signs is refused meanwhile.
func TestAHybridSignatureVerifiesWithAndWithoutTheMLDSAKey(t *testing.T) {
	k, keys := hybridSigner(t, "ops")
	sig, err := Sign(k, payload())
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Fields(sig)); n != 2 {
		t.Fatalf("a hybrid key made %d signatures; want 2", n)
	}
	for name, trusted := range map[string][]SignerKey{"both": keys, "p384 only": pOnly(keys)} {
		got, err := Verify(trusted, payload(), sig)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if got != "ops" {
			t.Errorf("%s: verified as %q", name, got)
		}
	}
}

// **Once a node trusts an ML-DSA key, a P-384-only signature is refused**,
// whoever signed it, and the refusal says what to do. Without this the
// second signature protects nothing: a forger of P-384 sends the first.
func TestANodeTrustingMLDSARefusesASignatureWithoutIt(t *testing.T) {
	k, keys := hybridSigner(t, "ops")
	sig, err := Sign(&PrivateKey{EC: k.EC}, payload())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(pOnly(keys), payload(), sig); err != nil {
		t.Fatalf("a P-384 signature on a node with no ML-DSA key: %v", err)
	}
	_, err = Verify(keys, payload(), sig)
	if err == nil {
		t.Fatal("a P-384-only signature verified on a node that trusts an ML-DSA-87 key")
	}
	if !strings.Contains(err.Error(), "only a P-384 half") || !strings.Contains(err.Error(), "keys signer create") {
		t.Errorf("the refusal does not say what is missing and what to do: %v", err)
	}
}

// **A signer the node holds no ML-DSA key for is refused once the node
// holds any.** "Any", not "this signer's": otherwise a forger picks the
// signer with no second key, and the protection is the weakest signer's.
func TestEverySignerNeedsAnMLDSAKeyOnceTheNodeHoldsOne(t *testing.T) {
	_, opsKeys := hybridSigner(t, "ops")
	ci, ciKeys := hybridSigner(t, "ci")
	trusted := append(append([]SignerKey{}, opsKeys...), pOnly(ciKeys)...)
	sig, err := Sign(ci, payload())
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(trusted, payload(), sig)
	if err == nil {
		t.Fatal("ci's signature verified on a node that holds no ML-DSA key for ci but holds one for ops")
	}
	if !strings.Contains(err.Error(), "no ML-DSA-87 key named ci") {
		t.Errorf("the refusal does not name the signer: %v", err)
	}
}

// **Both halves are one signer's.** ops's P-384 signature with ci's
// ML-DSA signature is refused, and says so, though each half verifies
// against a trusted key.
func TestHalvesFromTwoSignersAreRefused(t *testing.T) {
	ops, opsKeys := hybridSigner(t, "ops")
	ci, ciKeys := hybridSigner(t, "ci")
	trusted := append(append([]SignerKey{}, opsKeys...), ciKeys...)
	opsSig, _ := Sign(ops, payload())
	ciSig, _ := Sign(ci, payload())
	mixed := strings.Fields(opsSig)[0] + " " + strings.Fields(ciSig)[1]
	_, err := Verify(trusted, payload(), mixed)
	if err == nil {
		t.Fatal("ops's P-384 half and ci's ML-DSA half verified as one signature")
	}
	if !strings.Contains(err.Error(), "one signer's") {
		t.Errorf("the refusal does not say the halves are two signers': %v", err)
	}
	for name, sig := range map[string]string{"ops": opsSig, "ci": ciSig} {
		if got, err := Verify(trusted, payload(), sig); err != nil || got != name {
			t.Errorf("%s's own signature: %q, %v", name, got, err)
		}
	}
}

// **The ML-DSA half covers the job.** It is checked over Canonical(p):
// one changed field fails it even with the P-384 half made for the
// changed job. That is the case a P-384 forger is in.
func TestTheMLDSAHalfCoversThePayload(t *testing.T) {
	k, keys := hybridSigner(t, "ops")
	sig, _ := Sign(k, payload())
	changed := payload()
	changed.Target = "db*"
	forged, _ := Sign(&PrivateKey{EC: k.EC}, changed)
	spliced := forged + " " + strings.Fields(sig)[1]
	if _, err := Verify(keys, changed, spliced); err == nil {
		t.Fatal("an ML-DSA half made for one job verified on another")
	}
	if _, err := Verify(pOnly(keys), changed, spliced); err != nil {
		t.Fatalf("the same splice on a node without ML-DSA keys should pass on its P-384 half alone: %v", err)
	}
}

// **One signature of each kind**: a job carrying two P-384 signatures or
// two ML-DSA ones is refused rather than tried.
func TestAJobSignatureHoldsOneOfEach(t *testing.T) {
	k, keys := hybridSigner(t, "ops")
	sig, _ := Sign(k, payload())
	f := strings.Fields(sig)
	for name, s := range map[string]string{
		"two p384":  f[0] + " " + f[0] + " " + f[1],
		"two mldsa": f[0] + " " + f[1] + " " + f[1],
		"no p384":   f[1],
	} {
		if _, err := Verify(keys, payload(), s); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

// **ML-DSA-44 and -65 keys are refused when read**, by name, and a
// signature of their size is named rather than tried as ECDSA.
func TestOnlyMLDSA87IsAccepted(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65()} {
		k, err := mldsa.GenerateKey(params)
		if err != nil {
			t.Fatal(err)
		}
		line, err := FormatSignerKey("ops", k.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseSignerKey(line); err == nil || !strings.Contains(err.Error(), "ML-DSA-87") {
			t.Errorf("%s: a trusted key parsed, or was refused without naming ML-DSA-87: %v", params, err)
		}
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		ecDER, _ := x509.MarshalPKCS8PrivateKey(ec)
		file := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})...)
		if _, err := DecodeSigningKey(file); err == nil {
			t.Errorf("%s: a signing key file was read", params)
		}
		sig, _ := k.Sign(rand.Reader, Canonical(payload()), nil)
		if _, err := ParseSignatures([]string{base64.StdEncoding.EncodeToString(sig)}); err == nil {
			t.Errorf("%s: a signature of %d bytes was accepted as a signature", params, len(sig))
		}
	}
}

// **A key file holds one signer**: P-384 first and ML-DSA second, both
// read back; two of either, or ML-DSA alone, refused.
func TestASigningKeyFileHoldsOneSigner(t *testing.T) {
	k, _ := hybridSigner(t, "ops")
	file, err := EncodePrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(file), "BEGIN PRIVATE KEY"); n != 2 {
		t.Fatalf("a hybrid key file has %d PEM blocks; want 2", n)
	}
	back, err := DecodeSigningKey(file)
	if err != nil {
		t.Fatal(err)
	}
	if !back.EC.Equal(k.EC) || back.PQ == nil || !back.PQ.Equal(k.PQ) {
		t.Fatal("the key did not survive the round trip")
	}
	if ec, err := DecodePrivateKey(file); err != nil || !ec.Equal(k.EC) {
		t.Errorf("DecodePrivateKey did not give the P-384 half of a hybrid file: %v", err)
	}
	blocks := strings.SplitAfter(string(file), "-----END PRIVATE KEY-----\n")
	for name, f := range map[string]string{
		"two p384":   blocks[0] + blocks[0],
		"two mldsa":  blocks[0] + blocks[1] + blocks[1],
		"mldsa only": blocks[1],
	} {
		if _, err := DecodeSigningKey([]byte(f)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// **OpenSSL verifies the ML-DSA half**, over Canonical(p), with the
// public key from the configuration line: the format is one another
// implementation reads, not only this package. And refuses a changed
// message, or the check proves only that openssl ran.
//
// Skipped where openssl has no ML-DSA -- 3.5 was the first to have it,
// and macOS's LibreSSL and Ubuntu 22.04's 3.0 do not.
func TestOpenSSLVerifiesTheMLDSAHalf(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not on this machine, so the foreign check cannot run here")
	}
	if out, err := exec.Command(openssl, "list", "-signature-algorithms").CombinedOutput(); err != nil ||
		!strings.Contains(string(out), "ML-DSA-87") {
		t.Skipf("this openssl has no ML-DSA-87: %s", firstLine(out))
	}
	k, keys := hybridSigner(t, "ops")
	sig, _ := Sign(k, payload())
	pq, _ := base64.StdEncoding.DecodeString(strings.Fields(sig)[1])
	var spki []byte
	for _, key := range keys {
		if key.PQ != nil {
			spki, _ = x509.MarshalPKIXPublicKey(key.PQ)
		}
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pub := write("pq.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
	sigPath := write("job.sig", pq)
	verify := func(message []byte) ([]byte, error) {
		return exec.Command(openssl, "pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin",
			"-in", write("message.bin", message), "-sigfile", sigPath).CombinedOutput()
	}
	if out, err := verify(Canonical(payload())); err != nil || !strings.Contains(string(out), "Verified Successfully") {
		t.Fatalf("openssl could not verify the ML-DSA half: %v: %s", err, out)
	}
	if out, err := verify(append(Canonical(payload()), ' ')); err == nil {
		t.Errorf("openssl verified a message that had been changed: %s", out)
	}
}

func firstLine(b []byte) string {
	s, _, _ := strings.Cut(string(b), "\n")
	return s
}
