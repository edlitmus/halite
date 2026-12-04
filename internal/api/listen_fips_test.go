package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/edlitmus/halite/internal/fips"
	"github.com/edlitmus/halite/internal/transport"
)

// **The API listener allows only the transport's key exchange groups**,
// in both builds (SPEC 25.3, 27.4, DIVERGENCE 5.782). Issue 321 section 5
// made it apply the FIPS restriction, then P-256 and P-384; it now
// applies transport.Groups, so a client offering only X25519 or only
// P-256 is refused in either build, and one offering P-384 or ML-KEM-1024
// alone is served. Runs in both builds, which `make test` and `make
// fips-test` are.
func TestTheAPIListenerAllowsOnlyTheApprovedGroups(t *testing.T) {
	cert := testCert(t)
	ln, err := Listen("127.0.0.1:0", func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	dial := func(curve tls.CurveID) (tls.CurveID, error) {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{curve},
		})
		if err != nil {
			return 0, err
		}
		defer c.Close()
		return c.ConnectionState().CurveID, nil
	}
	for _, refused := range []tls.CurveID{tls.X25519, tls.CurveP256} {
		if got, err := dial(refused); err == nil {
			t.Errorf("a client offering only %v completed a handshake on %v", refused, got)
		}
	}
	for _, allowed := range []tls.CurveID{tls.CurveP384, transport.MLKEM1024, tls.SecP384r1MLKEM1024} {
		if got, err := dial(allowed); err != nil || got != allowed {
			t.Errorf("a client offering only %v: got %v, %v", allowed, got, err)
		}
	}
	got, err := dial(tls.X25519MLKEM768)
	if fips.Restricted() {
		if err == nil {
			t.Errorf("in FIPS mode a client offering only X25519MLKEM768 completed a handshake on %v", got)
		}
	} else if err != nil || got != tls.X25519MLKEM768 {
		t.Errorf("a client offering only X25519MLKEM768: got %v, %v", got, err)
	}
}

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "api"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
