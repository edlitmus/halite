package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/url"
	"strings"
	"testing"
	"time"
)

// foreignKeys are keys a node could put in a request that the hub never
// generates. Each was certified before CheckIssuableKey existed: the
// hub's only check on a request was its signature. RSA is 2048 rather
// than 1024 so that the test also runs under fips140=on, which refuses
// to generate the smaller key; the hub's refusal does not depend on size.
func foreignKeys(t *testing.T) map[string]crypto.Signer {
	t.Helper()
	keys := map[string]crypto.Signer{}
	if k, err := rsa.GenerateKey(rand.Reader, 2048); err == nil {
		keys["RSA-2048"] = k
	} else {
		t.Fatal(err)
	}
	if k, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader); err == nil {
		keys["P-224"] = k
	} else {
		t.Fatal(err)
	}
	if k, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader); err == nil {
		keys["P-521"] = k
	} else {
		t.Fatal(err)
	}
	// P-256 was issued until the crypto profile became CNSA 1.0, and is
	// refused now like any curve the hub never made (5.789).
	if k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err == nil {
		keys["P-256"] = k
	} else {
		t.Fatal(err)
	}
	if _, k, err := ed25519.GenerateKey(rand.Reader); err == nil {
		keys["Ed25519"] = k
	} else {
		t.Fatal(err)
	}
	return keys
}

// rawCSR signs a well-formed node request with any key, as a node that
// does not run halostat-node could.
func rawCSR(t *testing.T, key crypto.Signer, nodeID string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: nodeID},
		URIs:    []*url.URL{NodeURI(nodeID)},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// **A request is refused for its key, not only for its signature.** On
// main every one of these decoded, and IssueNode signed it.
func TestARequestForAKeyTheHubDoesNotIssueIsRefused(t *testing.T) {
	ca, err := NewCA(ECDSAP384, "test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range foreignKeys(t) {
		der := rawCSR(t, key, "web1.example")
		if _, err := DecodeCSR(EncodeCSR(der)); err == nil {
			t.Errorf("%s: a request for this key decoded", name)
		} else if !strings.Contains(err.Error(), "SPEC 7.1") {
			t.Errorf("%s: the refusal should say what is certified: %v", name, err)
		}
		// IssueNode refuses it too, for a request that did not come
		// through DecodeCSR.
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Fatal(err)
		}
		if cert, err := ca.IssueNode(csr, "web1.example", time.Hour); err == nil {
			t.Errorf("%s: IssueNode signed a certificate for this key (%d bytes)", name, len(cert))
		}
	}
	for _, alg := range []KeyAlgorithm{ECDSAP384} {
		key, _ := GenerateKey(alg)
		csr, err := DecodeCSR(EncodeCSR(rawCSR(t, key, "web1.example")))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if _, err := ca.IssueNode(csr, "web1.example", time.Hour); err != nil {
			t.Errorf("%s: %v", alg, err)
		}
	}
}

// The gate on keys that arrive and the record of keys this package
// makes must name the same set. A key one admits and the other does not
// would be certified and then fail to renew, or the reverse.
func TestCheckIssuableKeyAgreesWithAlgorithmOf(t *testing.T) {
	for _, alg := range []KeyAlgorithm{ECDSAP384} {
		key, _ := GenerateKey(alg)
		got, err := AlgorithmOf(key)
		if err != nil || got != alg {
			t.Errorf("AlgorithmOf(%s) = %s, %v", alg, got, err)
		}
		if err := CheckIssuableKey(key.Public()); err != nil {
			t.Errorf("%s: %v", alg, err)
		}
	}
	for name, key := range foreignKeys(t) {
		_, aerr := AlgorithmOf(key)
		cerr := CheckIssuableKey(key.Public())
		if (aerr == nil) != (cerr == nil) {
			t.Errorf("%s: AlgorithmOf says %v and CheckIssuableKey says %v", name, aerr, cerr)
		}
	}
}

// legacyP256CA is an enrollment CA on P-256, as every estate made before
// 5.724 has and as this build no longer makes: finished over a key that
// already exists, as Files.CreateCA does for a CA key without its
// certificate.
func legacyP256CA(t *testing.T, commonName string, lifetime time.Duration) *CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := caFromKey(key, commonName, lifetime)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// **An estate not yet rotated still enrolls and renews, on P-384 keys.**
// A P-256 CA is kept working so that `keys rotate-ca` can move off it
// (5.789): it refuses a P-256 request like any hub, and certifies a
// P-384 one with its P-256 signature.
func TestAP256CAStillIssuesButOnlyForP384Keys(t *testing.T) {
	ca := legacyP256CA(t, "halostat enrollment CA", time.Hour)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, err := x509.ParseCertificateRequest(rawCSR(t, p256, "web1.example"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.IssueNode(csr, "web1.example", time.Hour); err == nil {
		t.Error("a P-256 CA certified a P-256 key")
	} else if !strings.Contains(err.Error(), "rotate-ca") {
		t.Errorf("the refusal should name the way off P-256: %v", err)
	}
	key, err := GenerateKey(ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	csr, err = DecodeCSR(EncodeCSR(rawCSR(t, key, "web1.example")))
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.IssueNode(csr, "web1.example", time.Hour)
	if err != nil {
		t.Fatalf("a P-256 CA would not certify a P-384 key: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.CheckSignatureFrom(ca.Cert); err != nil {
		t.Errorf("the certificate does not verify against the P-256 CA: %v", err)
	}
}
