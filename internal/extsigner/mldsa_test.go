package extsigner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func keysAnswer(t *testing.T, pq any) json.RawMessage {
	t.Helper()
	ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ecDER, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	answer := map[string]string{"public_key": base64.StdEncoding.EncodeToString(ecDER)}
	if pq != nil {
		der, err := x509.MarshalPKIXPublicKey(pq)
		if err != nil {
			t.Fatal(err)
		}
		answer["pq_public_key"] = base64.StdEncoding.EncodeToString(der)
	}
	raw, _ := json.Marshal(answer)
	return raw
}

// A signer's second key is ML-DSA-87 or it is refused by name: a half
// signed with -65 is one every node refuses (5.801), and a signer that
// answers without one is a P-384-only signer, as every one was before
// 5.806.
func TestBridgedPublicKeysTakesAnMLDSA87KeyAndNoOther(t *testing.T) {
	k87, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	k65, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	for name, c := range map[string]struct {
		pq     any
		ok     bool
		hasPQ  bool
		reason string
	}{
		"ML-DSA-87":          {k87.PublicKey(), true, true, ""},
		"none":               {nil, true, false, ""},
		"ML-DSA-65":          {k65.PublicKey(), false, false, "ML-DSA-65"},
		"a second P-384 key": {&ec.PublicKey, false, false, "ecdsa"},
	} {
		b := &Bridged{Name: "s", Ext: &fakeCaller{fn: map[string]json.RawMessage{"public_key": keysAnswer(t, c.pq)}}}
		keys, err := b.PublicKeys(context.Background())
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
			continue
		}
		if err != nil {
			if !strings.Contains(err.Error(), c.reason) {
				t.Errorf("%s: the refusal does not name %q: %v", name, c.reason, err)
			}
			continue
		}
		if (keys.PQ != nil) != c.hasPQ || keys.EC == nil {
			t.Errorf("%s: keys = %+v", name, keys)
		}
	}
}

func TestBridgedSignMuSendsMuAndDecodesTheSignature(t *testing.T) {
	f := &fakeCaller{fn: map[string]json.RawMessage{"sign_mu": json.RawMessage(`{"signature":"aGVsbG8="}`)}}
	b := &Bridged{Name: "s", Ext: f}
	mu := make([]byte, 64)
	mu[0] = 7
	sig, err := b.SignMu(context.Background(), mu)
	if err != nil || string(sig) != "hello" {
		t.Fatalf("sig = %q, err = %v", sig, err)
	}
	var req signMuRequest
	_ = json.Unmarshal(f.lastArg, &req)
	if req.Mu != base64.StdEncoding.EncodeToString(mu) {
		t.Errorf("sent %+v", req)
	}
	f.fn["sign_mu"] = json.RawMessage(`{}`)
	if _, err := b.SignMu(context.Background(), mu); err == nil {
		t.Error("an empty answer was taken as a signature")
	}
}
