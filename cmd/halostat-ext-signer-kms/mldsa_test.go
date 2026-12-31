package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/ext"
	"github.com/halostat/halostat/internal/bridge"
	"github.com/halostat/halostat/internal/extsigner"
	"github.com/halostat/halostat/internal/jobsign"
	"github.com/halostat/halostat/internal/pki"
)

const (
	ecAlias = "alias/halostat-jobs"
	pqAlias = "alias/halostat-jobs-mldsa87"
)

// fakeTwoKeyKMS serves a P-384 key and an ML_DSA_87 key by alias, as an
// account holding both does. The ML-DSA key signs EXTERNAL_MU of 64 bytes
// only, so a client that sent the message, or RAW, fails here; that
// shape is from AWS's documentation and internal/awskms's live test holds
// it to the service.
func fakeTwoKeyKMS(t *testing.T) (*httptest.Server, *ecdsa.PrivateKey, *mldsa.PrivateKey) {
	t.Helper()
	ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	pq, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ KeyId, Message, MessageType, SigningAlgorithm string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		bad := func(msg string) {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"__type":"ValidationException","message":%q}`, msg)
		}
		target := r.Header.Get("X-Amz-Target")
		switch {
		case req.KeyId == ecAlias && target == "TrentService.GetPublicKey":
			der, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
			_ = json.NewEncoder(w).Encode(map[string]any{"KeyId": "arn:aws:kms:us-west-2:111122223333:key/ec",
				"PublicKey": base64.StdEncoding.EncodeToString(der), "KeySpec": "ECC_NIST_P384",
				"KeyUsage": "SIGN_VERIFY", "SigningAlgorithms": []string{"ECDSA_SHA_384"}})
		case req.KeyId == ecAlias && target == "TrentService.Sign":
			msg, _ := base64.StdEncoding.DecodeString(req.Message)
			sig, _ := ecdsa.SignASN1(rand.Reader, ec, msg)
			_ = json.NewEncoder(w).Encode(map[string]any{"Signature": base64.StdEncoding.EncodeToString(sig),
				"SigningAlgorithm": "ECDSA_SHA_384"})
		case req.KeyId == pqAlias && target == "TrentService.GetPublicKey":
			der, _ := x509.MarshalPKIXPublicKey(pq.PublicKey())
			_ = json.NewEncoder(w).Encode(map[string]any{"KeyId": "arn:aws:kms:us-west-2:111122223333:key/pq",
				"PublicKey": base64.StdEncoding.EncodeToString(der), "KeySpec": "ML_DSA_87",
				"KeyUsage": "SIGN_VERIFY", "SigningAlgorithms": []string{"ML_DSA_SHAKE_256"}})
		case req.KeyId == pqAlias && target == "TrentService.Sign":
			msg, _ := base64.StdEncoding.DecodeString(req.Message)
			if req.MessageType != "EXTERNAL_MU" || len(msg) != 64 || req.SigningAlgorithm != "ML_DSA_SHAKE_256" {
				bad("this fake signs EXTERNAL_MU of 64 bytes with ML_DSA_SHAKE_256 only")
				return
			}
			sig, err := pq.Sign(nil, msg, crypto.MLDSAMu)
			if err != nil {
				bad(err.Error())
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Signature": base64.StdEncoding.EncodeToString(sig),
				"SigningAlgorithm": "ML_DSA_SHAKE_256"})
		default:
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"__type":"NotFoundException","message":"no key %s"}`, req.KeyId)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, ec, pq
}

// twoKeyEnv is kmsEnv with both keys named, and a secret long enough for
// SigV4 under FIPS-only mode (internal/awskms's fake says why).
func twoKeyEnv(endpoint string) []string {
	return append(os.Environ(),
		"HALOSTAT_EXT_SIGNER_KMS_KEY="+ecAlias, "HALOSTAT_EXT_SIGNER_KMS_PQ_KEY="+pqAlias, "AWS_REGION=us-west-2",
		"AWS_ENDPOINT_URL_KMS="+endpoint,
		"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"AWS_SESSION_TOKEN=")
}

// **Both halves through the real binary and bridge** (DIVERGENCE 5.806):
// the extension reports both KMS keys, the P-384 half is a "sign" over
// the SHA-384 digest, the ML-DSA half a "sign_mu" over μ that the caller
// computed, and the pair passes jobsign.Verify with both keys trusted
// under one name -- which requires both halves (5.801).
func TestTheExtensionSignsBothHalvesWithTwoKMSKeys(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a binary")
	}
	srv, ec, pq := fakeTwoKeyKMS(t)
	ctx := context.Background()
	proc, err := bridge.Start(ctx, bridge.Options{
		Path: buildExtension(t), Kind: ext.KindSigner, WorkDir: t.TempDir(), Env: twoKeyEnv(srv.URL),
	})
	if err != nil {
		t.Fatalf("starting the extension: %v", err)
	}
	defer proc.Close()
	signer := &extsigner.Bridged{Name: "halostat-ext-signer-kms", Ext: proc}
	keys, err := signer.PublicKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !keys.EC.Equal(&ec.PublicKey) || keys.PQ == nil || !keys.PQ.Equal(pq.PublicKey()) {
		t.Fatal("the reported keys are not the service's two")
	}
	payload := jobsign.Payload{JID: "20261209000000000000", Target: "web*", TargetKind: "glob",
		Fun: "test.ping", Env: "base", Expires: time.Now().Add(time.Minute)}
	digest, err := jobsign.Digest(keys.EC.Curve, payload)
	if err != nil {
		t.Fatal(err)
	}
	der, err := signer.Sign(ctx, digest)
	if err != nil {
		t.Fatal(err)
	}
	mu, err := pki.MLDSAMu(keys.PQ, jobsign.Canonical(payload))
	if err != nil {
		t.Fatal(err)
	}
	pqSig, err := signer.SignMu(ctx, mu)
	if err != nil {
		t.Fatal(err)
	}
	var trusted []jobsign.SignerKey
	for _, pub := range []any{keys.EC, keys.PQ} {
		line, err := jobsign.FormatSignerKey("kms", pub)
		if err != nil {
			t.Fatal(err)
		}
		k, err := jobsign.ParseSignerKey(line)
		if err != nil {
			t.Fatal(err)
		}
		trusted = append(trusted, k)
	}
	sig := base64.StdEncoding.EncodeToString(der) + " " + base64.StdEncoding.EncodeToString(pqSig)
	if name, err := jobsign.Verify(trusted, payload, sig); err != nil || name != "kms" {
		t.Errorf("a node trusting both keys would refuse it: %q, %v", name, err)
	}
}

// An ML-DSA key variable naming the P-384 key stops the extension at
// startup, naming the variable and what to create; and without the
// variable, sign_mu is refused rather than answered with nothing.
func TestTheExtensionRefusesAWrongMLDSAKeyAtStartup(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a binary")
	}
	exe := buildExtension(t)
	srv, _, _ := fakeTwoKeyKMS(t)
	cmd := exec.Command(exe)
	cmd.Env = append(twoKeyEnv(srv.URL), "HALOSTAT_EXT_SIGNER_KMS_PQ_KEY="+ecAlias)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatal("the extension started with a P-384 key as its ML-DSA key")
	}
	for _, want := range []string{"HALOSTAT_EXT_SIGNER_KMS_PQ_KEY", "ECC_NIST_P384", "ML_DSA_87"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("the refusal does not mention %q: %s", want, out)
		}
	}

	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	h := &handler{key: localKey{key}}
	if _, err := call(t, h, "sign_mu", map[string]string{"mu": base64.StdEncoding.EncodeToString(make([]byte, 64))}); err == nil ||
		!strings.Contains(err.Error(), "HALOSTAT_EXT_SIGNER_KMS_PQ_KEY is not set") {
		t.Errorf("sign_mu without an ML-DSA key: %v", err)
	}
	pub, err := call(t, h, "public_key", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pub["pq_public_key"]; ok {
		t.Error("public_key reported an ML-DSA key the extension does not have")
	}
}
