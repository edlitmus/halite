package keystore

import (
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// The ML-DSA-87 CA reaches a node the way a rotation's new CA does: the
// hub's first start with it makes every node's record behind what the hub
// trusts, so the reconcile loop asks each to renew; the renewal sends both
// CAs; and the record then says so, so the node is asked no more. Nothing
// about the node's certificate changes -- it is still the P-384 CA's.
func TestThePQCAIsSentAtTheNextRenewal(t *testing.T) {
	a, files := rotatingAuthority(t)
	first := accepted(t, a, "web1.example")

	set, _, err := a.ReloadCAs()
	if err != nil {
		t.Fatal(err)
	}
	if p, err := a.RotationProgress(set); err != nil || len(p.Unsent) != 0 {
		t.Fatalf("before the ML-DSA CA, unsent = %v (%v)", p, err)
	}

	if _, _, err := files.EnsurePQCA("pq CA", time.Hour); err != nil {
		t.Fatal(err)
	}
	set, changed, err := a.ReloadCAs()
	if err != nil {
		t.Fatal(err)
	}
	if !changed || set.PQ == nil {
		t.Fatalf("the ML-DSA CA's arrival: changed %v, PQ %v", changed, set.PQ)
	}
	p, err := a.RotationProgress(set)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Unsent) != 1 || p.Unsent[0] != "web1.example" {
		t.Fatalf("after the ML-DSA CA, unsent = %v: no node would be asked to renew for it", p.Unsent)
	}
	if len(p.OldIssuer) != 0 {
		t.Errorf("the ML-DSA CA made %v count as issued by an old CA", p.OldIssuer)
	}

	csr, _ := request(t, "web1.example")
	res, err := a.Renew(first, csr)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := pki.DecodeCerts(res.CABundle)
	if err != nil || len(sent) != 2 || !sent[1].Equal(set.PQ.Cert) {
		t.Fatalf("the renewal sent %s (%v), not the P-384 CA and the ML-DSA one", pki.Names(sent), err)
	}
	if got := issuedBy(t, res.Cert); got != pki.KeyID(set.Issuer.Cert) {
		t.Errorf("the node's certificate is from %s, not the P-384 issuer", got)
	}
	if p, err := a.RotationProgress(set); err != nil || len(p.Unsent) != 0 {
		t.Fatalf("after the renewal, unsent = %v (%v)", p.Unsent, err)
	}
}
