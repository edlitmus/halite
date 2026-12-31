package keystore

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// pqAuthority is an authority whose hub has both CAs, as `serve` makes them.
func pqAuthority(t *testing.T) (*Authority, *fakeRevoker, *pki.CASet) {
	t.Helper()
	a, rev := newAuthority(t)
	files := pki.Files{Dir: t.TempDir()}
	ca, err := files.CreateCA(pki.ECDSAP384, "halostat enrollment CA", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := files.EnsurePQCA("pq CA", 365*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	a.CA, a.CAFiles = ca, &files
	set, _, err := a.ReloadCAs()
	if err != nil || set.PQ == nil {
		t.Fatalf("the hub's CAs: %v, PQ %v", err, set)
	}
	return a, rev, set
}

// pqRequest is a node's pair of requests: the P-384 one naming the
// ML-DSA-87 key, and the ML-DSA-87 one.
func pqRequest(t *testing.T, nodeID string) (classical, pq []byte, key crypto.Signer) {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	pqKey, err := pki.GeneratePQKey()
	if err != nil {
		t.Fatal(err)
	}
	der, err := pki.NewNodeCSRBound(key, nodeID, pqKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	pqDER, err := pki.NewNodeCSR(pqKey, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	return pki.EncodeCSR(der), pki.EncodeCSR(pqDER), key
}

func decodeCert(t *testing.T, raw []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatalf("no certificate in %q", raw)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// pqAccepted enrolls nodeID with both requests and accepts it, and returns
// both certificates.
func pqAccepted(t *testing.T, a *Authority, nodeID string) (classical, pq *x509.Certificate) {
	t.Helper()
	csr, pqCSR, _ := pqRequest(t, nodeID)
	if _, err := a.Enroll(Request{CSR: csr, PQCSR: pqCSR}); !errors.Is(err, ErrPending) {
		t.Fatal(err)
	}
	rec, err := a.Accept(nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.PQCert == "" {
		t.Fatal("accepting a node that sent an ML-DSA-87 request issued no ML-DSA-87 certificate")
	}
	return decodeCert(t, []byte(rec.Cert)), decodeCert(t, []byte(rec.PQCert))
}

// A node that sends both requests is issued both certificates on
// acceptance, each by its own CA, and the record holds both serials
// (issue 1209, DIVERGENCE 5.804.3).
func TestANodeThatAsksForBothIsIssuedBoth(t *testing.T) {
	a, _, set := pqAuthority(t)
	classical, pq := pqAccepted(t, a, "web1.example")
	if err := classical.CheckSignatureFrom(set.Issuer.Cert); err != nil {
		t.Errorf("the P-384 certificate is not the P-384 CA's: %v", err)
	}
	if err := pq.CheckSignatureFrom(set.PQ.Cert); err != nil {
		t.Errorf("the ML-DSA-87 certificate is not the ML-DSA-87 CA's: %v", err)
	}
	if id, err := pki.NodeIDFromCert(pq); err != nil || id != "web1.example" {
		t.Errorf("the ML-DSA-87 certificate names %q (%v)", id, err)
	}
	rec, err := a.Store.Get("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Holds(pki.SerialString(classical)) || !rec.Holds(pki.SerialString(pq)) {
		t.Errorf("the record holds %v, want both serials", rec.Current())
	}
}

// An ML-DSA-87 request the P-384 one does not name is refused at the door,
// so a copied P-384 request cannot bring a stranger's key to an operator's
// acceptance.
func TestAnUnboundPQRequestIsRefused(t *testing.T) {
	a, _, _ := pqAuthority(t)
	csr, _ := request(t, "web1.example")
	_, pqCSR, _ := pqRequest(t, "web1.example")
	if _, err := a.Enroll(Request{CSR: csr, PQCSR: pqCSR}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("an ML-DSA-87 request the P-384 one does not name: %v", err)
	}
	if _, err := a.Store.Get("web1.example"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the refused request left a record: %v", err)
	}
}

// A renewal replaces both certificates, denies both old serials, and counts
// once against MaxSuperseded. Either current certificate may ask for it.
func TestARenewalReplacesBothAndCountsOnce(t *testing.T) {
	a, rev, _ := pqAuthority(t)
	classical, pq := pqAccepted(t, a, "web1.example")

	csr, pqCSR, _ := pqRequest(t, "web1.example")
	res, err := a.RenewPQ(pq, csr, pqCSR)
	if err != nil {
		t.Fatalf("a renewal asked for with the ML-DSA-87 certificate: %v", err)
	}
	if len(res.PQCert) == 0 {
		t.Fatal("the renewal issued no ML-DSA-87 certificate")
	}
	for _, old := range []*x509.Certificate{classical, pq} {
		if _, denied := rev.Revoked(pki.SerialString(old)); !denied {
			t.Errorf("the replaced serial %s is not denied", pki.SerialString(old))
		}
	}
	rec, err := a.Store.Get("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	if n := liveSuperseded(rec, a.now()); n != 1 {
		t.Errorf("one renewal counted %d times against the limit", n)
	}
}

// A renewal without an ML-DSA-87 request ends the ML-DSA-87 certificate:
// a node holds at most one of each, and none it did not ask for.
func TestARenewalWithoutAPQRequestEndsThePQCertificate(t *testing.T) {
	a, rev, _ := pqAuthority(t)
	classical, pq := pqAccepted(t, a, "web1.example")
	csr, _ := request(t, "web1.example")
	res, err := a.Renew(classical, csr)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.PQCert) != 0 {
		t.Error("a renewal without an ML-DSA-87 request issued one")
	}
	if _, denied := rev.Revoked(pki.SerialString(pq)); !denied {
		t.Error("the ML-DSA-87 certificate the node no longer asked for is not denied")
	}
	rec, _ := a.Store.Get("web1.example")
	if rec.PQSerial != "" || rec.PQCert != "" {
		t.Errorf("the record still holds ML-DSA-87 serial %q", rec.PQSerial)
	}
}

// Revoking a node denies both its certificates, now and after a restart,
// lists both in the CRLs, and deleting it keeps both denied.
func TestRevokingANodeDeniesBothCertificatesEverywhere(t *testing.T) {
	a, rev, set := pqAuthority(t)
	classical, pq := pqAccepted(t, a, "web1.example")
	if _, err := a.Revoke("web1.example", "test"); err != nil {
		t.Fatal(err)
	}
	both := []string{pki.SerialString(classical), pki.SerialString(pq)}
	for _, s := range both {
		if _, denied := rev.Revoked(s); !denied {
			t.Errorf("serial %s is not denied after the revocation", s)
		}
	}

	fresh := &fakeRevoker{revoked: map[string]string{}}
	restarted := &Authority{Store: a.Store, CA: a.CA, CAFiles: a.CAFiles, Mode: ModeManual, Revoker: fresh}
	if _, err := restarted.LoadDenylist(); err != nil {
		t.Fatal(err)
	}
	for _, s := range both {
		if _, denied := fresh.Revoked(s); !denied {
			t.Errorf("serial %s is not denied after a restart", s)
		}
	}

	raw, _, _, err := a.CRL(24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for {
		var block *pem.Block
		if block, raw = pem.Decode(raw); block == nil {
			break
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if crl.CheckSignatureFrom(set.PQ.Cert) == nil {
			for _, e := range crl.RevokedCertificateEntries {
				listed["pq:"+pki.SerialString(&x509.Certificate{SerialNumber: e.SerialNumber})] = true
			}
		}
		if crl.CheckSignatureFrom(set.Issuer.Cert) == nil {
			for _, e := range crl.RevokedCertificateEntries {
				listed["classical:"+pki.SerialString(&x509.Certificate{SerialNumber: e.SerialNumber})] = true
			}
		}
	}
	if !listed["classical:"+both[0]] || !listed["pq:"+both[1]] {
		t.Errorf("the CRLs list %v; want the P-384 serial on the P-384 CA's and the ML-DSA-87 one on its own", listed)
	}

	if _, err := a.Delete("web1.example"); err != nil {
		t.Fatal(err)
	}
	after := &fakeRevoker{revoked: map[string]string{}}
	again := &Authority{Store: a.Store, CA: a.CA, CAFiles: a.CAFiles, Mode: ModeManual, Revoker: after}
	if _, err := again.LoadDenylist(); err != nil {
		t.Fatal(err)
	}
	for _, s := range both {
		if _, denied := after.Revoked(s); !denied {
			t.Errorf("serial %s is not denied once the record is deleted", s)
		}
	}
}

// AllowAccepted takes the ML-DSA-87 serial off the denylist as it does the
// P-384 one, for an accepted node that holds it.
func TestAllowAcceptedKnowsThePQSerial(t *testing.T) {
	a, rev, _ := pqAuthority(t)
	_, pq := pqAccepted(t, a, "web1.example")
	serial := pki.SerialString(pq)
	rev.Revoke(serial, "stale")
	if err := a.AllowAccepted("web1.example", serial); err != nil {
		t.Fatal(err)
	}
	if _, denied := rev.Revoked(serial); denied {
		t.Error("an accepted node's ML-DSA-87 serial stayed denied")
	}
}
