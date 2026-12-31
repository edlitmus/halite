package awskms

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLiveKMSSignsWithMLDSA is TestLiveKMSSignsADigestThisBuildVerifies
// for an ML_DSA_87 key: the only evidence that EXTERNAL_MU, the key spec
// and the signature's shape are what the service does rather than what
// its documentation says (DIVERGENCE 5.806).
//
// It needs an ML_DSA_87 SIGN_VERIFY key named by HALOSTAT_KMS_PQ_KEY in
// AWS_REGION, with credentials that may call GetPublicKey and Sign on it.
// Each run makes one billed Sign call. The message is 8 KiB, over RAW's
// 4 KB, so μ is the only way the service can have signed it.
//
// Checked: the signature verifies over the message here, against the
// public key the service returned; and, with an openssl that has
// ML-DSA-87 (3.5 or later), `openssl pkeyutl -verify -rawin` accepts it
// over the message -- which is how a release's ML-DSA signature will be
// checked by somebody holding only the public key file.
func TestLiveKMSSignsWithMLDSA(t *testing.T) {
	if os.Getenv("HALOSTAT_KMS_LIVE") != "1" {
		t.Skip("set HALOSTAT_KMS_LIVE=1, HALOSTAT_KMS_PQ_KEY and AWS_REGION, with credentials that may Sign with that key; each run makes one billed KMS call")
	}
	keyID, region := os.Getenv("HALOSTAT_KMS_PQ_KEY"), os.Getenv("AWS_REGION")
	if keyID == "" || region == "" {
		t.Skip("HALOSTAT_KMS_LIVE=1 but HALOSTAT_KMS_PQ_KEY or AWS_REGION is empty, so the ML-DSA key was not checked")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	c := &Client{KeyID: keyID, Region: region, Partition: os.Getenv("AWS_PARTITION")}
	pub, err := c.PQPublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("key %s, %s, %s, fingerprint %s", pub.ARN, pub.Spec, pub.Usage, pub.Fingerprint())

	message := make([]byte, 8<<10)
	if _, err := rand.Read(message); err != nil {
		t.Fatal(err)
	}
	sig, err := c.SignMLDSA(ctx, message)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(pub.PQ, message, sig, nil); err != nil {
		t.Fatalf("the signature does not verify over the message: %v", err)
	}
	t.Logf("KMS signed μ of an 8 KiB message and the %d-byte signature verifies over the message", len(sig))

	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Log("no openssl on the path: the OpenSSL check is NOT made by this run")
		return
	}
	if out, err := exec.Command(openssl, "list", "-signature-algorithms").CombinedOutput(); err != nil ||
		!strings.Contains(string(out), "ML-DSA-87") {
		t.Log("this openssl has no ML-DSA-87: the OpenSSL check is NOT made by this run")
		return
	}
	dir := t.TempDir()
	pubFile, sigFile, dataFile := filepath.Join(dir, "k.pub"), filepath.Join(dir, "m.sig"), filepath.Join(dir, "m")
	for _, w := range []struct {
		name string
		data []byte
	}{{pubFile, pub.PEM()}, {sigFile, sig}, {dataFile, message}} {
		if err := os.WriteFile(w.name, w.data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.CommandContext(ctx, openssl, "pkeyutl", "-verify", "-pubin", "-inkey", pubFile, "-rawin",
		"-in", dataFile, "-sigfile", sigFile).CombinedOutput()
	if err != nil {
		t.Fatalf("openssl refused the signature: %v\n%s", err, out)
	}
	ver, _ := exec.CommandContext(ctx, openssl, "version").Output()
	t.Logf("%s accepted it: %s", strings.TrimSpace(string(ver)), strings.TrimSpace(string(out)))
}
