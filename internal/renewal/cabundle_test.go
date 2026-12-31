package renewal

import (
	"bytes"
	"crypto/x509"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/pki/pkitest"
	"github.com/halostat/halostat/internal/transport"
)

// A renewal used to write whatever CA the hub sent over ca.crt, unchecked.
// It is held to the continuity rule now (pki.AdoptCABundle): a bundle that
// continues a CA the node trusts is taken, through both writers, and one
// that shares none is refused -- after the certificate is installed, never
// instead of it, because the hub has already revoked the old serial by the
// time it answers (DIVERGENCE 5.787).
func TestAnIdentityInstallHoldsTheCABundleToContinuity(t *testing.T) {
	old := pkitest.P256CA(t, "halostat enrollment CA", time.Hour)
	next, err := pki.NewCA(pki.ECDSAP384, "halostat enrollment CA G2", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := pki.NewCA(pki.ECDSAP384, "somebody else's CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	trusted := []*x509.Certificate{old.Cert}
	pemOf := func(cas ...*pki.CA) []byte {
		var b bytes.Buffer
		for _, c := range cas {
			b.Write(pki.EncodeCert(c.Cert.Raw))
		}
		return b.Bytes()
	}

	writers := map[string]func(pki.Files, *transport.Enrollment, func(pki.Files) error) error{
		"InstallIdentity": func(f pki.Files, got *transport.Enrollment, writeKey func(pki.Files) error) error {
			return InstallIdentity(f, got, trusted, func() error { return writeKey(f) })
		},
		"WriteIdentity": func(f pki.Files, got *transport.Enrollment, writeKey func(pki.Files) error) error {
			if err := writeKey(f); err != nil {
				return err
			}
			return WriteIdentity(f, got, trusted)
		},
	}
	for name, write := range writers {
		t.Run(name, func(t *testing.T) {
			files := pki.Files{Dir: t.TempDir()}
			if err := files.WriteCert(pki.CACertFile, old.Cert.Raw); err != nil {
				t.Fatal(err)
			}

			// Continues the old CA: adopted.
			cert, writeKey := issued(t, old)
			if err := write(files, &transport.Enrollment{CertPEM: cert, CAPEM: pemOf(old, next)}, writeKey); err != nil {
				t.Fatalf("a bundle continuing the node's CA: %v", err)
			}
			cas, err := files.ReadCAs(pki.CACertFile)
			if err != nil {
				t.Fatal(err)
			}
			if !pki.SameCAs(cas, []*x509.Certificate{old.Cert, next.Cert}) {
				t.Fatalf("after a continuing bundle the node trusts %s", pki.Names(cas))
			}

			// Shares nothing: the certificate goes in, the CA does not.
			files = pki.Files{Dir: t.TempDir()}
			if err := files.WriteCert(pki.CACertFile, old.Cert.Raw); err != nil {
				t.Fatal(err)
			}
			cert, writeKey = issued(t, old)
			err = write(files, &transport.Enrollment{CertPEM: cert, CAPEM: pemOf(stranger)}, writeKey)
			var refused *CARefusedError
			if !errors.As(err, &refused) {
				t.Fatalf("a bundle sharing nothing with the node's CA: %v, want a CARefusedError", err)
			}
			installed, err := os.ReadFile(files.Path(pki.NodeCertFile))
			if err != nil || !bytes.Equal(installed, cert) {
				t.Fatalf("the certificate was not installed when its CA bundle was refused: %v", err)
			}
			cas, err = files.ReadCAs(pki.CACertFile)
			if err != nil {
				t.Fatal(err)
			}
			if !pki.SameCAs(cas, []*x509.Certificate{old.Cert}) {
				t.Fatalf("a refused bundle changed what the node trusts to %s", pki.Names(cas))
			}
		})
	}
}
