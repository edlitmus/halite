package pki

import (
	"crypto/mldsa"
	"crypto/x509"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// A hub's first start with this build makes the ML-DSA-87 CA, a second
// start loads the same one, and the CA set carries it in the bundle a node
// is sent but not in Trusted, the ca.crt that a rotation rewrites. The hub
// verifies clients against it beside Trusted (5.804.3); that is the
// listener's, not the set's.
func TestThePQCAIsMadeOnceAndSentButKeptOutOfTrusted(t *testing.T) {
	f := Files{Dir: t.TempDir()}
	if _, err := f.CreateCA(ECDSAP384, "halostat enrollment CA", time.Hour); err != nil {
		t.Fatal(err)
	}
	before := mustSet(t, f)
	if before.PQ != nil || len(before.Bundle()) != 1 {
		t.Fatalf("a hub with no ML-DSA CA: PQ=%v, bundle of %d", before.PQ, len(before.Bundle()))
	}

	pq, made, err := f.EnsurePQCA("pq CA", time.Hour)
	if err != nil || !made {
		t.Fatalf("EnsurePQCA = made %v, %v", made, err)
	}
	if !IsMLDSA87(pq.Cert.PublicKey) || pq.Cert.SignatureAlgorithm != x509.MLDSA87 {
		t.Fatalf("the CA is %T signed %v", pq.Cert.PublicKey, pq.Cert.SignatureAlgorithm)
	}
	if err := pq.Cert.CheckSignatureFrom(pq.Cert); err != nil {
		t.Fatalf("the ML-DSA CA does not verify itself: %v", err)
	}
	again, made, err := f.EnsurePQCA("pq CA", time.Hour)
	if err != nil || made || !again.Cert.Equal(pq.Cert) {
		t.Fatalf("a second EnsurePQCA made %v (%v) or a different CA", made, err)
	}

	set := mustSet(t, f)
	if set.PQ == nil || !set.PQ.Cert.Equal(pq.Cert) {
		t.Fatal("LoadCASet did not load the ML-DSA CA")
	}
	if slices.ContainsFunc(set.Trusted, func(c *x509.Certificate) bool { return c.Equal(pq.Cert) }) {
		t.Error("the ML-DSA CA is in Trusted, which a P-384 rotation rewrites")
	}
	bundle := set.Bundle()
	if len(bundle) != 2 || !bundle[0].Equal(set.Issuer.Cert) || !bundle[1].Equal(pq.Cert) {
		t.Errorf("the bundle is %s, want the P-384 CA and then the ML-DSA one", Names(bundle))
	}
	if len(set.Fingerprints()) != 2 {
		t.Errorf("Fingerprints names %d CAs, want both a node is sent", len(set.Fingerprints()))
	}
	// Same is what tells the reconcile loop a node must be sent something
	// new; the CA arriving has to count.
	if before.Same(set) {
		t.Error("a set with the ML-DSA CA is the Same as one without it, so no node would be sent it")
	}
}

// The ML-DSA CA does not get in a P-384 rotation's way: `begin` counts
// the P-384 CAs, and every phase leaves the ML-DSA files as they were.
func TestARotationLeavesThePQCAAlone(t *testing.T) {
	f := Files{Dir: t.TempDir()}
	if _, err := f.CreateCA(ECDSAP384, "halostat enrollment CA", time.Hour); err != nil {
		t.Fatal(err)
	}
	pq, _, err := f.EnsurePQCA("pq CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, _, err := f.BeginRotation(ECDSAP384, "halostat enrollment CA 2", time.Hour, now); err != nil {
		t.Fatalf("begin with an ML-DSA CA present: %v", err)
	}
	if _, err := f.SwitchRotation(now); err != nil {
		t.Fatal(err)
	}
	if err := f.FinishRotation(); err != nil {
		t.Fatal(err)
	}
	set := mustSet(t, f)
	if set.PQ == nil || !set.PQ.Cert.Equal(pq.Cert) {
		t.Fatal("the ML-DSA CA did not survive a P-384 rotation")
	}
	if len(set.Bundle()) != 2 {
		t.Errorf("after the rotation the bundle is %s", Names(set.Bundle()))
	}
}

// Killed between writing the key and the certificate, the next start
// finishes the CA from the key, as CreateCA does (5.739).
func TestAPQCAKeyWithoutItsCertificateIsFinished(t *testing.T) {
	f := Files{Dir: t.TempDir()}
	key, err := GeneratePQKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.WriteKey(PQCAKeyFile, key); err != nil {
		t.Fatal(err)
	}
	ca, made, err := f.EnsurePQCA("pq CA", time.Hour)
	if err != nil || !made {
		t.Fatalf("EnsurePQCA = made %v, %v", made, err)
	}
	if !keyMatches(ca.Cert, key) {
		t.Error("the certificate is not for the key that was there")
	}
}

// What is refused: a CA certificate with no key, a key that is not the
// certificate's, and a CA of a parameter set CNSA 2.0 does not admit.
func TestAPQCAThatCannotBeUsedIsAnError(t *testing.T) {
	t.Run("no key", func(t *testing.T) {
		f := Files{Dir: t.TempDir()}
		if _, _, err := f.EnsurePQCA("pq CA", time.Hour); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(f.Path(PQCAKeyFile)); err != nil {
			t.Fatal(err)
		}
		if _, err := f.LoadPQCA(nil); err == nil || !strings.Contains(err.Error(), "cannot sign with") {
			t.Fatalf("a certificate with no key: %v", err)
		}
	})
	t.Run("someone else's key", func(t *testing.T) {
		f := Files{Dir: t.TempDir()}
		if _, _, err := f.EnsurePQCA("pq CA", time.Hour); err != nil {
			t.Fatal(err)
		}
		other, _ := GeneratePQKey()
		pemBytes, _ := EncodeKey(other)
		if err := os.WriteFile(f.Path(PQCAKeyFile), pemBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := f.LoadPQCA(nil); err == nil || !strings.Contains(err.Error(), "not the certificate of the key") {
			t.Fatalf("a mismatched key: %v", err)
		}
	})
	t.Run("ML-DSA-65", func(t *testing.T) {
		f := Files{Dir: t.TempDir()}
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		ca, err := caFromKey(key, "pq CA", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.WriteKey(PQCAKeyFile, key); err != nil {
			t.Fatal(err)
		}
		if err := f.WriteCert(PQCACertFile, ca.Cert.Raw); err != nil {
			t.Fatal(err)
		}
		if _, err := f.LoadPQCA(nil); err == nil || !strings.Contains(err.Error(), "ML-DSA-87") {
			t.Fatalf("an ML-DSA-65 CA: %v", err)
		}
		if _, err := ca.IssueHubPQ(key, []string{"hub"}, time.Hour); err == nil {
			t.Error("IssueHubPQ issued under an ML-DSA-65 CA")
		}
	})
}

// The hub's ML-DSA certificate chains to the ML-DSA CA and is ML-DSA end
// to end; a P-384 key, or the P-384 CA, is refused for it.
func TestTheHubPQCertificateIsPostQuantumEndToEnd(t *testing.T) {
	pq, err := NewPQCA("pq CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := GeneratePQKey()
	der, err := pq.IssueHubPQ(key, []string{"hub.example", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(pq.Cert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "hub.example", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("the hub's ML-DSA certificate does not verify against the ML-DSA CA: %v", err)
	}
	if leaf.SignatureAlgorithm != x509.MLDSA87 || !IsMLDSA87(leaf.PublicKey) {
		t.Errorf("leaf is %T signed %v", leaf.PublicKey, leaf.SignatureAlgorithm)
	}

	ec, _ := GenerateKey(ECDSAP384)
	if _, err := pq.IssueHubPQ(ec, []string{"hub"}, time.Hour); err == nil {
		t.Error("a P-384 key was given an ML-DSA hub certificate")
	}
	classical, _ := NewCA(ECDSAP384, "ca", time.Hour)
	if _, err := classical.IssueHubPQ(key, []string{"hub"}, time.Hour); err == nil {
		t.Error("the P-384 CA issued the ML-DSA hub certificate")
	}
}
