package main

import (
	"bytes"
	"crypto/x509"
	"os"
	"testing"
	"time"

	"github.com/edlitmus/halite/internal/pki"
)

// The hub's ML-DSA-87 serving pair (DIVERGENCE 5.804): none while the hub
// has no ML-DSA CA; issued once it has; the same one at the next start;
// and a new one when the CA it was issued by is not the one the hub holds.
func TestTheHubPQCertificateFollowsItsCA(t *testing.T) {
	h, logs := servingHub(t)
	names := []string{"hub.example"}

	pair, err := servingPQCertificate(h, names, time.Now())
	if err != nil || pair != nil {
		t.Fatalf("with no ML-DSA CA: pair %v, %v", pair != nil, err)
	}

	pq, made, err := h.files.EnsurePQCA("pq CA", 24*time.Hour)
	if err != nil || !made {
		t.Fatal(made, err)
	}
	pair, err = servingPQCertificate(h, names, time.Now())
	if err != nil || pair == nil {
		t.Fatalf("with an ML-DSA CA: %v\n%s", err, logs)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !pki.IsMLDSA87(leaf.PublicKey) || leaf.CheckSignatureFrom(pq.Cert) != nil {
		t.Fatalf("the hub's ML-DSA certificate is %T and not from the ML-DSA CA", leaf.PublicKey)
	}
	if len(pair.Certificate) != 2 || !bytes.Equal(pair.Certificate[1], pq.Cert.Raw) {
		t.Error("the ML-DSA CA is not after the leaf, where a node checks a chain")
	}
	if err := leaf.VerifyHostname("hub.example"); err != nil {
		t.Error(err)
	}

	again, err := servingPQCertificate(h, names, time.Now())
	if err != nil || !bytes.Equal(again.Certificate[0], pair.Certificate[0]) {
		t.Fatalf("a second start issued another certificate (%v)", err)
	}

	// Half its life gone: renewed, under the same key.
	later, err := servingPQCertificate(h, names, leaf.NotAfter.Add(-time.Minute))
	if err != nil || bytes.Equal(later.Certificate[0], pair.Certificate[0]) {
		t.Fatalf("a certificate past half its life was not renewed (%v)", err)
	}

	// The CA replaced by hand, as pqca.go says a hub does today: the
	// certificate from the old one is re-issued, not served.
	for _, name := range []string{pki.PQCAKeyFile, pki.PQCACertFile} {
		if err := os.Remove(h.files.Path(name)); err != nil {
			t.Fatal(err)
		}
	}
	next, _, err := h.files.EnsurePQCA("pq CA 2", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := servingPQCertificate(h, names, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	freshLeaf, _ := x509.ParseCertificate(fresh.Certificate[0])
	if freshLeaf.CheckSignatureFrom(next.Cert) != nil {
		t.Error("after the ML-DSA CA was replaced, the hub still serves the old one's certificate")
	}
}
