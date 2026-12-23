package pki

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func pemCSR(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// A node's ML-DSA-87 request, under the ML-DSA-87 CA, gives a client
// certificate for the node ID the hub chose, verifiable from that CA alone,
// so the chain is post-quantum end to end (issue 1209, DIVERGENCE 5.804.3).
func TestANodesPQRequestIsCertifiedForClientAuthUnderThePQCA(t *testing.T) {
	pq, err := NewPQCA("pq CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := GeneratePQKey()
	der, err := NewNodeCSR(key, "asked-for.example")
	if err != nil {
		t.Fatal(err)
	}
	csr, err := DecodePQCSR(pemCSR(der))
	if err != nil {
		t.Fatal(err)
	}
	certDER, err := pq.IssueNodePQ(csr, "web1.example", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	if !IsMLDSA87(cert.PublicKey) {
		t.Fatalf("the certificate is for a %T key", cert.PublicKey)
	}
	if id, err := NodeIDFromCert(cert); err != nil || id != "web1.example" {
		t.Errorf("the certificate names %q (%v); want the hub's choice, not the request's", id, err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(pq.Cert)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("the certificate does not verify for client auth under the ML-DSA-87 CA: %v", err)
	}
}

// Each CA certifies only its own kind of key. The P-384 CA refuses an
// ML-DSA-87 request, and the ML-DSA-87 CA refuses a P-384 one, either of
// which would make a chain no stronger than its classical link.
func TestEachCACertifiesOnlyItsOwnKindOfNodeKey(t *testing.T) {
	pq, err := NewPQCA("pq CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	classical, err := NewCA(ECDSAP384, "classical CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pqKey, _ := GeneratePQKey()
	pqDER, _ := NewNodeCSR(pqKey, "web1.example")
	p384Key, _ := GenerateKey(ECDSAP384)
	p384DER, _ := NewNodeCSR(p384Key, "web1.example")

	if _, err := DecodeCSR(pemCSR(pqDER)); err == nil {
		t.Error("DecodeCSR, the P-384 path, took an ML-DSA-87 request")
	}
	if _, err := DecodePQCSR(pemCSR(p384DER)); err == nil {
		t.Error("DecodePQCSR took a P-384 request")
	}
	pqCSR, _ := x509.ParseCertificateRequest(pqDER)
	p384CSR, _ := x509.ParseCertificateRequest(p384DER)
	if _, err := classical.IssueNode(pqCSR, "web1.example", time.Hour); err == nil {
		t.Error("the P-384 CA certified an ML-DSA-87 key")
	}
	if _, err := classical.IssueNodePQ(pqCSR, "web1.example", time.Hour); err == nil ||
		!strings.Contains(err.Error(), "issued by the ML-DSA-87 CA") {
		t.Errorf("IssueNodePQ on the P-384 CA: %v", err)
	}
	if _, err := pq.IssueNodePQ(p384CSR, "web1.example", time.Hour); err == nil ||
		!strings.Contains(err.Error(), "for an ML-DSA-87 key") {
		t.Errorf("the ML-DSA-87 CA and a P-384 key: %v", err)
	}
}

// The P-384 request vouches for the ML-DSA-87 key beside it only when it
// names that key: a request naming none, another key, or two keys is
// refused, so a copied P-384 request cannot carry a stranger's key in.
func TestTheP384RequestMustNameThePQKeyBesideIt(t *testing.T) {
	pqKey, _ := GeneratePQKey()
	otherPQ, _ := GeneratePQKey()
	p384, _ := GenerateKey(ECDSAP384)
	pqDER, _ := NewNodeCSR(pqKey, "web1.example")
	pqCSR, _ := x509.ParseCertificateRequest(pqDER)

	parse := func(der []byte, err error) *x509.CertificateRequest {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Fatal(err)
		}
		return csr
	}
	bound := parse(NewNodeCSRBound(p384, "web1.example", pqKey.Public()))
	if err := CheckPQBinding(bound, pqCSR); err != nil {
		t.Errorf("a request naming the key was refused: %v", err)
	}
	if id, err := NodeIDFromCSR(bound); err != nil || id != "web1.example" {
		t.Errorf("the binding URI changed the identity the request asks for: %q %v", id, err)
	}
	unbound := parse(NewNodeCSR(p384, "web1.example"))
	if err := CheckPQBinding(unbound, pqCSR); err == nil || !strings.Contains(err.Error(), "names no post-quantum key") {
		t.Errorf("a request naming no key: %v", err)
	}
	stranger := parse(NewNodeCSRBound(p384, "web1.example", otherPQ.Public()))
	if err := CheckPQBinding(stranger, pqCSR); err == nil || !strings.Contains(err.Error(), "different post-quantum key") {
		t.Errorf("a request naming another key: %v", err)
	}
	second, _ := PQKeyURI(otherPQ.Public())
	bound.URIs = append(bound.URIs, second)
	if err := CheckPQBinding(bound, pqCSR); err == nil || !strings.Contains(err.Error(), "names 2 post-quantum keys") {
		t.Errorf("a request naming two keys: %v", err)
	}
}
