package hub

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/pki/pkitest"
)

// The reconcile loop asks every record whether it is behind the hub's CAs
// every two seconds. Deriving the CAs' fingerprints inside that question
// cost an idle 25,000-node relay about half a core (DIVERGENCE 5.1004), so
// they are worked out once per set; and a new set, which is what a
// rotation produces, must still be compared by its own fingerprints.
func TestTheReconcileLoopWorksOutTheCAFingerprintsOncePerSet(t *testing.T) {
	ca := pkitest.P256CA(t, "halostat enrollment CA", time.Hour)
	set := &pki.CASet{Issuer: ca, Trusted: []*x509.Certificate{ca.Cert}, Signers: []*pki.CA{ca}}
	der, err := ca.IssueOperator(pkitest.P256Key(t), "web1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rec := &keystore.Record{NodeID: "web1", State: keystore.Accepted, Serial: "1",
		Cert: string(pki.EncodeCert(der)), CABundle: set.Fingerprints()}

	var c caRenew
	if c.behind(rec, set) {
		t.Fatal("a record holding the hub's bundle counted as behind it")
	}
	// What is left is KeyID's hex of the issuer; one fingerprint is about
	// twenty allocations of marshalling and hashing.
	if allocs := testing.AllocsPerRun(100, func() { c.behind(rec, set) }); allocs > 2 {
		t.Errorf("checking one record allocated %.0f times: the CA fingerprints are being worked out per record", allocs)
	}

	next := pkitest.P256CA(t, "next CA", time.Hour)
	rotating := &pki.CASet{Issuer: ca, Trusted: []*x509.Certificate{ca.Cert, next.Cert}, Signers: []*pki.CA{ca}}
	if !c.behind(rec, rotating) {
		t.Error("a record without the new CA was not behind a set that trusts it: the last set's fingerprints were used")
	}
}
