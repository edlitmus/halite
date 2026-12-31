package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/ext"
	"github.com/halostat/halostat/internal/awskms"
	"github.com/halostat/halostat/internal/bridge"
	"github.com/halostat/halostat/internal/extsigner"
	"github.com/halostat/halostat/internal/jobsign"
)

// localKey stands in for KMS in the handler's unit tests.
type localKey struct{ key *ecdsa.PrivateKey }

func (l localKey) Sign(_ context.Context, digest awskms.Digest) ([]byte, error) {
	return ecdsa.SignASN1(rand.Reader, l.key, digest[:])
}

func (l localKey) PublicKey(context.Context) (*awskms.PublicKey, error) {
	der, err := x509.MarshalPKIXPublicKey(&l.key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &awskms.PublicKey{Key: &l.key.PublicKey, DER: der}, nil
}

func call(t *testing.T, h *handler, function string, kwargs any) (map[string]any, error) {
	t.Helper()
	raw, _ := json.Marshal(kwargs)
	out, err := h.handle(ext.Call{Function: function, Kwargs: raw})
	if err != nil {
		return nil, err
	}
	return out.(map[string]any), nil
}

// The handler answers in the protocol halostat-ext-signer-local does, and
// a signature it returns verifies against the public key it reports.
func TestTheHandlerSignsAndReportsItsKey(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	h := &handler{key: localKey{key}}
	digest := sha512.Sum384([]byte("a job"))

	got, err := call(t, h, "sign", map[string]string{"digest": base64.StdEncoding.EncodeToString(digest[:])})
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(got["signature"].(string))
	if !ecdsa.VerifyASN1(&key.PublicKey, digest[:], sig) {
		t.Error("the signature does not verify")
	}
	got, err = call(t, h, "public_key", nil)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := base64.StdEncoding.DecodeString(got["public_key"].(string))
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil || !pub.(*ecdsa.PublicKey).Equal(&key.PublicKey) {
		t.Errorf("public_key answered %v, %v", pub, err)
	}
}

// A digest that is not 48 bytes is refused before it reaches KMS, and so
// is an unknown function. 32 bytes -- a SHA-256 digest, what this took
// before the P-384 flag day -- is refused with a word about why.
func TestTheHandlerRefusesWhatItCannotSign(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	h := &handler{key: localKey{key}}
	for _, n := range []int{1, 31, 33, 47, 49, 64} {
		if _, err := call(t, h, "sign", map[string]string{"digest": base64.StdEncoding.EncodeToString(make([]byte, n))}); err == nil ||
			!strings.Contains(err.Error(), fmt.Sprintf("%d bytes", n)) || !strings.Contains(err.Error(), "48-byte SHA-384") {
			t.Errorf("a %d-byte digest gave %v", n, err)
		}
	}
	old := sha256.Sum256([]byte("a job"))
	if _, err := call(t, h, "sign", map[string]string{"digest": base64.StdEncoding.EncodeToString(old[:])}); err == nil ||
		!strings.Contains(err.Error(), "SHA-256") || !strings.Contains(err.Error(), "P-256") {
		t.Errorf("a SHA-256 digest gave %v", err)
	}
	if _, err := call(t, h, "sign", map[string]string{}); err == nil {
		t.Error("a sign with no digest was answered")
	}
	if _, err := call(t, h, "decrypt", nil); err == nil {
		t.Error("an unknown function was answered")
	}
}

// fakeKMS answers GetPublicKey and Sign for one key: enough of the
// service for the binary to start and sign. internal/awskms's own tests
// hold the client to the API reference; this is a stand-in for the
// service, and TestLiveKMSJobSignature holds the binary to the real one.
func fakeKMS(t *testing.T, curve elliptic.Curve) (*httptest.Server, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(curve, rand.Reader)
	spec, algo := "ECC_NIST_P384", "ECDSA_SHA_384"
	if curve == elliptic.P256() {
		spec, algo = "ECC_NIST_P256", "ECDSA_SHA_256"
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Message string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch r.Header.Get("X-Amz-Target") {
		case "TrentService.GetPublicKey":
			der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"KeyId": "arn:aws:kms:us-west-2:111122223333:key/test", "PublicKey": base64.StdEncoding.EncodeToString(der),
				"KeySpec": spec, "KeyUsage": "SIGN_VERIFY", "SigningAlgorithms": []string{algo},
			})
		case "TrentService.Sign":
			msg, _ := base64.StdEncoding.DecodeString(req.Message)
			sig, _ := ecdsa.SignASN1(rand.Reader, key, msg)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"KeyId": "arn:aws:kms:us-west-2:111122223333:key/test", "Signature": base64.StdEncoding.EncodeToString(sig),
				"SigningAlgorithm": algo,
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"__type":"UnknownOperationException"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, key
}

func buildExtension(t *testing.T) string {
	t.Helper()
	name := "halostat-ext-signer-kms"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	exe := filepath.Join(t.TempDir(), name)
	build := exec.Command("go", "build", "-o", exe, ".")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatalf("building the extension: %v", err)
	}
	return exe
}

func kmsEnv(endpoint string) []string {
	return append(os.Environ(),
		"HALOSTAT_EXT_SIGNER_KMS_KEY=alias/halostat-jobs", "AWS_REGION=us-west-2",
		"AWS_ENDPOINT_URL_KMS="+endpoint,
		// A secret of a real one's length: SigV4's first HMAC key is "AWS4"
		// and the secret, and FIPS-only mode refuses one under 112 bits.
		"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "AWS_SESSION_TOKEN=")
}

// The real binary, over the real bridge, against a stand-in for KMS: the
// public key it reports is the service's, and a job digest it signs
// passes jobsign.Verify, which is what a node with
// require_job_signature runs.
func TestTheExtensionSignsAJobThroughTheBridge(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a binary")
	}
	srv, key := fakeKMS(t, elliptic.P384())
	ctx := context.Background()
	proc, err := bridge.Start(ctx, bridge.Options{
		Path: buildExtension(t), Kind: ext.KindSigner, WorkDir: t.TempDir(), Env: kmsEnv(srv.URL),
	})
	if err != nil {
		t.Fatalf("starting the extension: %v", err)
	}
	defer proc.Close()
	signer := &extsigner.Bridged{Name: "halostat-ext-signer-kms", Ext: proc}

	pub, err := signer.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Equal(&key.PublicKey) {
		t.Error("the reported public key is not the service's")
	}
	payload := jobsign.Payload{JID: "20261010000000000000", Target: "web*", TargetKind: "glob",
		Fun: "test.ping", Env: "base", Expires: time.Now().Add(time.Minute)}
	digest, err := jobsign.Digest(pub.Curve, payload)
	if err != nil {
		t.Fatal(err)
	}
	// The length the hub hands a bridged signer for this key is the one
	// the extension takes: jobsign.Digest picks the hash from the curve
	// the extension reported, so a P-384 key gets a SHA-384 digest.
	if len(digest) != awskms.DigestSize {
		t.Fatalf("the hub hashed a P-384 job to %d bytes; the extension signs %d", len(digest), awskms.DigestSize)
	}
	sig, err := signer.Sign(ctx, digest)
	if err != nil {
		t.Fatal(err)
	}
	name, err := jobsign.Verify([]jobsign.SignerKey{{Name: "kms", Key: pub}}, payload,
		base64.StdEncoding.EncodeToString(sig))
	if err != nil || name != "kms" {
		t.Errorf("a node would refuse it: %q, %v", name, err)
	}
}

// A P-256 key -- the curve this extension took before the P-384 flag
// day -- and no key at all stop the extension at startup, naming why,
// rather than at the first job.
func TestTheExtensionRefusesAtStartup(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a binary")
	}
	exe := buildExtension(t)
	srv, _ := fakeKMS(t, elliptic.P256())
	for name, c := range map[string]struct {
		env  []string
		want string
	}{
		"a P-256 key": {kmsEnv(srv.URL), "P-256"},
		"no key":      {append(kmsEnv(srv.URL), "HALOSTAT_EXT_SIGNER_KMS_KEY="), "HALOSTAT_EXT_SIGNER_KMS_KEY is not set"},
	} {
		cmd := exec.Command(exe)
		cmd.Env = c.env
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Errorf("%s: the extension started", name)
			continue
		}
		if !strings.Contains(string(out), "halostat-ext-signer-kms:") {
			t.Errorf("%s: the refusal does not say who refused: %s", name, out)
		}
		if !strings.Contains(string(out), c.want) {
			t.Errorf("%s: the refusal does not mention %q: %s", name, c.want, out)
		}
		t.Logf("%s: %s", name, strings.TrimSpace(string(out)))
	}
}
