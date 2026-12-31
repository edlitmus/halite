package keystore

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/pki/pkitest"
)

// rotatingAuthority is an authority that reads its CAs from a PKI
// directory, as a hub's does, with a P-256 CA in it.
func rotatingAuthority(t *testing.T) (*Authority, pki.Files) {
	t.Helper()
	a, _ := newAuthority(t)
	files := pki.Files{Dir: t.TempDir()}
	ca := pkitest.CreateP256CA(t, files, "halostat enrollment CA", 365*24*time.Hour)
	a.CA, a.CAFiles = ca, &files
	return a, files
}

// everyCRL is each revocation list in what CRL returns, by the KeyID of
// the CA that signed it, checked against that CA.
func everyCRL(t *testing.T, a *Authority, set *pki.CASet) map[string]*x509.RevocationList {
	t.Helper()
	raw, _, _, err := a.CRL(7 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*x509.RevocationList{}
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			break
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		var signer *x509.Certificate
		for _, c := range set.Trusted {
			if crl.CheckSignatureFrom(c) == nil {
				signer = c
			}
		}
		if signer == nil {
			t.Fatalf("a revocation list is signed by none of the hub's CAs (%s)", pki.Names(set.Trusted))
		}
		out[pki.KeyID(signer)] = crl
	}
	return out
}

func issuedBy(t *testing.T, certPEM []byte) string {
	t.Helper()
	cert, err := pki.DecodeCert(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pki.IssuerID(cert)
}

// What the key store does through a rotation (SPEC 7.5): every
// certificate goes out with the bundle the hub trusts, and the record
// says so; the issuer moves only at switch, and in the process that did
// not make the switch, because the files are read again at each issue;
// and a serial the switch's renewal replaced is on the list of the CA
// that issued it, not the other's.
func TestARotationIssuesFromTheFilesAndRevokesUnderTheRightCA(t *testing.T) {
	a, files := rotatingAuthority(t)
	first := accepted(t, a, "web1.example")
	old := pki.KeyID(a.CA.Cert)

	if _, _, err := files.BeginRotation(pki.ECDSAP384, "halostat enrollment CA 2", 365*24*time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	csr, _ := request(t, "web1.example")
	res, err := a.Renew(first, csr)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := pki.DecodeCerts(res.CABundle)
	if err != nil || len(sent) != 2 {
		t.Fatalf("a renewal after begin sent %d CAs (%v), not both", len(sent), err)
	}
	if got := issuedBy(t, res.Cert); got != old {
		t.Errorf("a renewal after begin was issued by %s, not the old CA %s", got, old)
	}
	rec, err := a.Store.Get("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.CABundle) != 2 {
		t.Errorf("the record says the node was sent %v, not both CAs", rec.CABundle)
	}

	// The switch, made as the command line makes it: on the files, with
	// nothing said to this Authority.
	if _, err := files.SwitchRotation(time.Now()); err != nil {
		t.Fatal(err)
	}
	trustPhase, err := pki.DecodeCert(res.Cert)
	if err != nil {
		t.Fatal(err)
	}
	csr, _ = request(t, "web1.example")
	res, err = a.Renew(trustPhase, csr)
	if err != nil {
		t.Fatal(err)
	}
	set, err := files.LoadCASet(nil)
	if err != nil {
		t.Fatal(err)
	}
	next := pki.KeyID(set.Issuer.Cert)
	if got := issuedBy(t, res.Cert); got != next || next == old {
		t.Fatalf("a renewal after switch was issued by %s, not the new CA %s", got, next)
	}
	rec, err = a.Store.Get("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	replaced := pki.SerialString(trustPhase)
	var sup *SupersededCert
	for i := range rec.Superseded {
		if rec.Superseded[i].Serial == replaced {
			sup = &rec.Superseded[i]
		}
	}
	if sup == nil || sup.Issuer != old {
		t.Fatalf("the serial the switch's renewal replaced is kept as %+v, not as the old CA's", sup)
	}

	lists := everyCRL(t, a, set)
	if len(lists) != 2 {
		t.Fatalf("through a rotation the hub signed %d revocation lists, not one per CA", len(lists))
	}
	if _, ok := crlSerials(lists[old])[replaced]; !ok {
		t.Errorf("the old CA's list does not name %s, which the old CA issued and a renewal replaced", replaced)
	}
	if _, ok := crlSerials(lists[next])[replaced]; ok {
		t.Errorf("the new CA's list names %s, which the new CA never issued", replaced)
	}
}
