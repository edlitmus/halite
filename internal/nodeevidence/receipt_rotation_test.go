package nodeevidence

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// A receipt is signed with the CA key of its day. After a CA rotation
// the node checks its chain against the current CA and the retired ones
// (pki.CARetiredFile), and a receipt from before the rotation still
// verifies; against the current CA alone it would read as a break the
// moment the fleet moved (DIVERGENCE 5.787). A CA in neither is still
// refused, and so is no CA at all.
func TestAReceiptFromARetiredCAStillVerifies(t *testing.T) {
	old := testCA(t)
	next, err := pki.NewCA(pki.ECDSAP384, "receipt test CA G2", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	received := ReceivedNow(time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	sig, err := SignReceipt(old.Key, nil, "web1.example", 42, someHash, received)
	if err != nil {
		t.Fatal(err)
	}
	current := []*x509.Certificate{next.Cert}
	withRetired := []*x509.Certificate{next.Cert, old.Cert}

	for name, verify := range map[string]func([]*x509.Certificate) error{
		"fresh": func(cas []*x509.Certificate) error {
			return VerifyReceiptFrom(cas, "web1.example", 42, someHash, received, sig)
		},
		"stored": func(cas []*x509.Certificate) error {
			_, err := VerifyStoredReceiptFrom(cas, false, "web1.example", 42, someHash, received, sig)
			return err
		},
	} {
		if err := verify(withRetired); err != nil {
			t.Errorf("%s: a receipt from the retired CA does not verify against the current and retired CAs: %v", name, err)
		}
		if err := verify(current); err == nil {
			t.Errorf("%s: a receipt from the old CA verified against the new CA alone", name)
		}
		if err := verify(nil); err == nil {
			t.Errorf("%s: a receipt verified against no CA", name)
		}
	}
}
