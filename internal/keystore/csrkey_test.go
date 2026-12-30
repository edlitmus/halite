package keystore

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

func rsaRequest(t *testing.T, nodeID string) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: nodeID},
		URIs:    []*url.URL{pki.NodeURI(nodeID)},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pki.EncodeCSR(der)
}

// **Enrolment, token enrolment and renewal all refuse a key the hub
// does not issue, and keep nothing.** On main a manual request for an
// RSA key was stored pending, an operator's accept certified it, a
// token certified it at once, and a renewal swapped a node's P-256 key
// for it.
func TestEnrolmentAndRenewalRefuseAForeignKey(t *testing.T) {
	a, _ := newAuthority(t)
	if _, err := a.Enroll(Request{CSR: rsaRequest(t, "rsa.example")}); !errors.Is(err, ErrMalformed) {
		t.Errorf("a manual request for an RSA key: %v", err)
	}
	if _, err := a.Store.Get("rsa.example"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the refused request left a record: %v", err)
	}

	a.Mode = ModeToken
	tok, secret, err := a.Store.MintToken(TokenOptions{TTL: time.Hour}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res, err := a.Enroll(Request{CSR: rsaRequest(t, "rsa2.example"), Token: secret, RemoteAddr: "10.0.0.1:1"}); err == nil || (res != nil && len(res.Cert) > 0) {
		t.Errorf("a token enrolment of an RSA key was not refused: %v", err)
	}
	// Refused before the token is looked at, so the token is not spent.
	if after, err := a.Store.GetToken(tok.ID); err != nil || after.Uses != 0 {
		t.Errorf("the refused request spent the token: %+v %v", after, err)
	}

	a.Mode = ModeManual
	csr, _ := request(t, "web1.example")
	if _, err := a.Enroll(Request{CSR: csr}); !errors.Is(err, ErrPending) {
		t.Fatal(err)
	}
	rec, err := a.Accept("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := pki.DecodeCert([]byte(rec.Cert))
	if err != nil {
		t.Fatal(err)
	}
	if res, err := a.Renew(cert, rsaRequest(t, "web1.example")); err == nil {
		t.Errorf("a renewal certified an RSA key (%d bytes)", len(res.Cert))
	}
}

// A request for a foreign key that an older hub stored as pending is
// refused when an operator accepts it, and nothing is certified.
func TestAcceptingAStoredForeignRequestIsRefused(t *testing.T) {
	a, _ := newAuthority(t)
	now := time.Now()
	if err := a.Store.put(&Record{
		NodeID: "rsa.example", State: Pending, CSR: string(rsaRequest(t, "rsa.example")),
		FirstSeen: now, Updated: now,
	}); err != nil {
		t.Fatal(err)
	}
	if rec, err := a.Accept("rsa.example"); err == nil {
		t.Errorf("an accept certified a stored RSA request (serial %s)", rec.Serial)
	}
	rec, err := a.Store.Get("rsa.example")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Cert != "" || rec.State != Pending {
		t.Errorf("the refused accept changed the record: state %s, cert %d bytes", rec.State, len(rec.Cert))
	}
}
