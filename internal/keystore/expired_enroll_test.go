package keystore

import (
	"errors"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// expiredNode enrolls web1.example by hand, accepts it, and moves the
// clock past its certificate, so that what is left is a record whose
// status is Expired and the node's key. It returns the serial the operator
// accepted and a request signed with that key again.
func expiredNode(t *testing.T, a *Authority) (serial string, again []byte) {
	t.Helper()
	clock := time.Now().UTC().Truncate(time.Second)
	a.Now = func() time.Time { return clock }
	a.CA.Now = a.Now
	a.Lifetime = time.Hour

	csr, key := request(t, "web1.example")
	if _, err := a.Enroll(Request{CSR: csr}); !errors.Is(err, ErrPending) {
		t.Fatalf("the first request: %v", err)
	}
	rec, err := a.Accept("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(2 * time.Hour)
	if got, err := a.Store.Get("web1.example"); err != nil || got.Status(a.now()) != Expired {
		t.Fatalf("the record should be expired: %v, %v", got, err)
	}
	der, err := pki.NewNodeCSR(key, "web1.example")
	if err != nil {
		t.Fatal(err)
	}
	return rec.Serial, pki.EncodeCSR(der)
}

// Audit finding 50. A request on /v1/enroll needs no client certificate,
// so anybody holding an enrolled node's key -- from a decommissioned
// host, a disk image, a backup -- could send one once the node's
// certificate had lapsed, and the hub issued a new one at once, with no
// operator and no token, in every mode. SPEC 7.4 renews without an
// operator only for a node that presents its current certificate, which
// is what bounds a stolen key's useful life. An expired record now waits
// for an operator, as a new request does. DIVERGENCE 5.865.
func TestAnExpiredNodesKeyIsHeldForAnOperator(t *testing.T) {
	a, _ := newAuthority(t)
	serial, again := expiredNode(t, a)

	res, err := a.Enroll(Request{CSR: again})
	if !errors.Is(err, ErrPending) {
		t.Fatalf("an expired node's key enrolled without an operator: %v", err)
	}
	if res != nil && len(res.Cert) != 0 {
		t.Fatal("the answer carried a certificate")
	}
	rec, err := a.Store.Get("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Serial != serial || rec.Status(a.now()) != Expired {
		t.Fatalf("the record was reissued: serial %s (was %s), %s", rec.Serial, serial, rec.Status(a.now()))
	}
	if rec.CSR != string(again) {
		t.Error("the record does not hold the request the operator would be accepting")
	}

	// The operator's decision issues, from the request the node sent.
	rec, err = a.Accept("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Serial == serial || rec.Status(a.now()) != Accepted {
		t.Fatalf("accepting it did not issue: serial %s, %s", rec.Serial, rec.Status(a.now()))
	}
	// And the node collects it with the same request, as it collects a
	// first enrollment.
	res, err = a.Enroll(Request{CSR: again})
	if err != nil || len(res.Cert) == 0 {
		t.Fatalf("the node could not collect what was accepted: %v", err)
	}
}

// In token mode a token that spends is the operator's decision made in
// advance, as it is for a new name, so it brings an expired node back;
// without one the node waits, as in manual mode.
func TestAnExpiredNodeComesBackOnATokenThatSpends(t *testing.T) {
	a, _ := newAuthority(t)
	a.Mode = ModeToken
	serial, again := expiredNode(t, a)

	if _, err := a.Enroll(Request{CSR: again}); !errors.Is(err, ErrPending) {
		t.Fatalf("with no token: %v", err)
	}
	if _, err := a.Enroll(Request{CSR: again, Token: "not-a-token"}); !errors.Is(err, ErrRefused) {
		t.Fatalf("with a token that does not spend: %v", err)
	}
	if rec, _ := a.Store.Get("web1.example"); rec.Serial != serial {
		t.Fatal("a request with no token that spends reissued")
	}

	_, secret, err := a.Store.MintToken(TokenOptions{TTL: time.Hour, NodeGlob: "web1.example"}, a.now())
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.Enroll(Request{CSR: again, Token: secret})
	if err != nil || len(res.Cert) == 0 {
		t.Fatalf("a token that spends did not bring it back: %v", err)
	}
	if rec, _ := a.Store.Get("web1.example"); rec.Serial == serial || rec.Status(a.now()) != Accepted {
		t.Fatalf("not reissued: %s, %s", rec.Serial, rec.Status(a.now()))
	}
}
