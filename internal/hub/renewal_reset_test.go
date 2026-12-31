package hub

import (
	"context"
	"testing"

	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// The renewals a reset gives back must not give back the certificates
// they replaced. The running hub learns the moved serials from the
// deleted certificates alone (the record no longer names them), and a
// client still presenting the first certificate is refused at the
// handshake. DIVERGENCE 5.843.
func TestACertificateWhoseRenewalsWereResetIsStillRefusedAtTheHandshake(t *testing.T) {
	l := newLab(t)
	client := l.enrolled(t, "web1.example")
	first, err := l.server.Authority.Store.Get("web1.example")
	if err != nil {
		t.Fatal(err)
	}

	cli := &keystore.Authority{Store: l.server.Authority.Store, CA: l.ca, Mode: keystore.ModeManual,
		Lifetime: keystore.DefaultLifetime, Revoker: transport.NewDenylist()}
	for i := 0; i < keystore.MaxSuperseded; i++ {
		rec, err := cli.Store.Get("web1.example")
		if err != nil {
			t.Fatal(err)
		}
		peer, err := pki.DecodeCert([]byte(rec.Cert))
		if err != nil {
			t.Fatal(err)
		}
		key, err := pki.GenerateKey(pki.ECDSAP384)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := pki.NewNodeCSR(key, "web1.example")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cli.Renew(peer, pki.EncodeCSR(csr)); err != nil {
			t.Fatalf("renewal %d: %v", i+1, err)
		}
	}
	if _, err := cli.ResetRenewals("web1.example", "ed", "", "test", false); err != nil {
		t.Fatal(err)
	}
	if _, denied := l.denied.Revoked(first.Serial); denied {
		t.Fatal("the running hub cannot have seen this yet; the test proves nothing")
	}

	if err := l.server.reconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if reason, denied := l.denied.Revoked(first.Serial); !denied || reason != keystore.ReasonSuperseded {
		t.Errorf("the running hub did not follow the store: denied %v, %q", denied, reason)
	}
	client.Reset()
	if _, err := client.Health(context.Background()); err == nil {
		t.Error("a certificate whose renewal count was reset still completed a handshake")
	}
}
