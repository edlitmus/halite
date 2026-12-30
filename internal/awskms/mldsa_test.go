package awskms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/halostat/halostat/internal/awsauth"
	"github.com/halostat/halostat/internal/pki"
)

// fakePQKMS answers GetPublicKey and Sign for one ML-DSA key, as AWS's
// documentation describes the service doing it: key specs ML_DSA_44, 65
// and 87, all signing ML_DSA_SHAKE_256; MessageType RAW up to 4 KB and
// EXTERNAL_MU of exactly 64 bytes ("Post-quantum keys in AWS KMS",
// "Example offline operations").
//
// Written from the documentation, not a capture. TestLiveKMSSignsWithMLDSA
// in live_test.go is what holds the client to the service.
type fakePQKMS struct {
	key    *mldsa.PrivateKey
	arn    string
	spec   string
	server *httptest.Server

	mu      sync.Mutex
	tamper  func([]byte) []byte
	message []byte
	msgType string
	algo    string
	signs   int
}

func newFakePQKMS(t *testing.T, params mldsa.Parameters, spec string) *fakePQKMS {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakePQKMS{
		key:  key,
		arn:  "arn:aws:kms:us-west-2:111122223333:key/0000abcd-12ab-34cd-56ef-1234567890ab",
		spec: spec,
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakePQKMS) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), awsauth.Algorithm+" ") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var req struct {
		KeyID            string `json:"KeyId"`
		Message          string `json:"Message"`
		MessageType      string `json:"MessageType"`
		SigningAlgorithm string `json:"SigningAlgorithm"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	switch r.Header.Get("X-Amz-Target") {
	case "TrentService.GetPublicKey":
		der, _ := x509.MarshalPKIXPublicKey(f.key.PublicKey())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"KeyId":             f.arn,
			"PublicKey":         base64.StdEncoding.EncodeToString(der),
			"KeySpec":           f.spec,
			"KeyUsage":          "SIGN_VERIFY",
			"SigningAlgorithms": []string{"ML_DSA_SHAKE_256"},
		})
	case "TrentService.Sign":
		msg, _ := base64.StdEncoding.DecodeString(req.Message)
		f.message, f.msgType, f.algo = msg, req.MessageType, req.SigningAlgorithm
		var sig []byte
		var err error
		switch {
		case req.SigningAlgorithm != "ML_DSA_SHAKE_256":
			err = errBadRequest
		case req.MessageType == "EXTERNAL_MU" && len(msg) == 64:
			sig, err = f.key.Sign(nil, msg, crypto.MLDSAMu)
		case req.MessageType == "RAW" && len(msg) <= 4096:
			sig, err = f.key.Sign(nil, msg, nil)
		default:
			err = errBadRequest
		}
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"ValidationException","message":"bad message for ` + req.MessageType + `"}`))
			return
		}
		f.signs++
		if f.tamper != nil {
			sig = f.tamper(sig)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"KeyId":            f.arn,
			"Signature":        base64.StdEncoding.EncodeToString(sig),
			"SigningAlgorithm": req.SigningAlgorithm,
		})
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

var errBadRequest = &json.UnsupportedValueError{Str: "bad request"}

func (f *fakePQKMS) client(t *testing.T) *Client {
	t.Helper()
	// A secret of a real one's length (40 characters): SigV4's first HMAC
	// key is "AWS4" and the secret, and FIPS-only mode refuses an HMAC
	// key under 112 bits, which "AWS4secret" -- the P-384 fake's -- is.
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	return &Client{KeyID: "alias/halostat-release-mldsa87", Region: "us-west-2", Endpoint: f.server.URL}
}

// **A long message is signed through μ and never sent**: KMS is asked
// for EXTERNAL_MU over 64 bytes with ML_DSA_SHAKE_256, and what comes
// back verifies over the whole message as pure ML-DSA-87 -- what a node
// checks a job's second half with, and what openssl would check a
// release's with.
func TestSignMLDSASignsALongMessageThroughMu(t *testing.T) {
	f := newFakePQKMS(t, mldsa.MLDSA87(), "ML_DSA_87")
	c := f.client(t)
	message := bytes.Repeat([]byte("release archive "), 1<<16) // 1 MiB, past RAW's 4 KB
	sig, err := c.SignMLDSA(context.Background(), message)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(f.key.PublicKey(), message, sig, nil); err != nil {
		t.Fatalf("the signature does not verify over the message: %v", err)
	}
	if f.msgType != "EXTERNAL_MU" || len(f.message) != 64 || f.algo != "ML_DSA_SHAKE_256" {
		t.Fatalf("KMS was asked for %s over %d bytes with %s", f.msgType, len(f.message), f.algo)
	}
	want, _ := pki.MLDSAMu(f.key.PublicKey(), message)
	if !bytes.Equal(f.message, want) {
		t.Error("what was sent is not μ of the message")
	}
}

func TestSignMLDSARefusesASignatureThatDoesNotVerify(t *testing.T) {
	f := newFakePQKMS(t, mldsa.MLDSA87(), "ML_DSA_87")
	f.tamper = func(sig []byte) []byte { sig[10] ^= 1; return sig }
	_, err := f.client(t).SignMLDSA(context.Background(), []byte("job"))
	if err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("a tampered signature: %v", err)
	}
}

// ML-DSA-44 and -65 keys sign the same algorithm, so the key spec is what
// tells them apart; both are refused by name, before any Sign.
func TestAnMLDSAKeyOtherThan87IsRefusedByName(t *testing.T) {
	for _, c := range []struct {
		params mldsa.Parameters
		spec   string
	}{{mldsa.MLDSA65(), "ML_DSA_65"}, {mldsa.MLDSA44(), "ML_DSA_44"}} {
		f := newFakePQKMS(t, c.params, c.spec)
		_, err := f.client(t).SignMLDSA(context.Background(), []byte("job"))
		if err == nil || !strings.Contains(err.Error(), c.spec) || !strings.Contains(err.Error(), "create-key --key-spec ML_DSA_87") {
			t.Errorf("%s: %v", c.spec, err)
		}
		if f.signs != 0 {
			t.Errorf("%s: %d signatures were asked for", c.spec, f.signs)
		}
	}
	// A key that says it is ML_DSA_87 and is not is refused by the key
	// itself, not only by what the service says.
	f := newFakePQKMS(t, mldsa.MLDSA65(), "ML_DSA_87")
	if _, err := f.client(t).PQPublicKey(context.Background()); err == nil || !strings.Contains(err.Error(), "ML-DSA-65") {
		t.Errorf("an ML-DSA-65 key the service calls ML_DSA_87: %v", err)
	}
}

// A P-384 key named for the ML-DSA half is refused with what to create,
// and an ML-DSA key named for the P-384 half is refused too: one Client
// is one key of one kind.
func TestTheTwoKindsOfKeyAreNotInterchangeable(t *testing.T) {
	ec := newFakeKMS(t, elliptic.P384())
	if _, err := ec.client(t).PQPublicKey(context.Background()); err == nil || !strings.Contains(err.Error(), "ECC_NIST_P384") {
		t.Errorf("a P-384 key asked for as ML-DSA: %v", err)
	}
	pq := newFakePQKMS(t, mldsa.MLDSA87(), "ML_DSA_87")
	if _, err := pq.client(t).PublicKey(context.Background()); err == nil {
		t.Error("an ML-DSA key was taken as the P-384 key")
	}
}

func TestSignMuRefusesWhatIsNotMuBeforeAnyRequest(t *testing.T) {
	f := newFakePQKMS(t, mldsa.MLDSA87(), "ML_DSA_87")
	if _, err := f.client(t).SignMu(context.Background(), make([]byte, 48)); err == nil {
		t.Error("a 48-byte μ was sent")
	}
	if f.signs != 0 || f.message != nil {
		t.Error("KMS was asked to sign")
	}
}

func TestParsePQPEMReadsWhatPEMWritesAndNothingElse(t *testing.T) {
	f := newFakePQKMS(t, mldsa.MLDSA87(), "ML_DSA_87")
	pub, err := f.client(t).PQPublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParsePQPEM(pub.PEM())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.DER, pub.DER) || !again.PQ.Equal(pub.PQ) {
		t.Error("the PEM does not round-trip")
	}
	ec := newFakeKMS(t, elliptic.P384())
	ecPub, err := ec.client(t).PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePQPEM(ecPub.PEM()); err == nil {
		t.Error("a P-384 PEM was read as ML-DSA")
	}
	two := append(pub.PEM(), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub.DER})...)
	if _, err := ParsePQPEM(two); err == nil {
		t.Error("two PEM blocks were read as one key")
	}
}
