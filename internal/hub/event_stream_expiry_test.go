package hub

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// A followed event stream ends when the certificate that opened it
// expires. It was judged only at the handshake and then ran for as long
// as the connection did (finding 79 of the 2026-12-10 audit,
// DIVERGENCE 5.919).
func TestAFollowedEventStreamEndsWhenItsCertificateExpires(t *testing.T) {
	l := newLab(t).withEvents(t)
	// ed may listen, so the stream is not refused (5.910) and the test
	// cannot pass by never opening one.
	l.server.Policy = runnerScopePolicy(t)
	key, err := pki.GenerateKey(pki.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	// Three seconds, not two: x509 keeps NotAfter to the whole second, so
	// the certificate lives between two and three of them, where two could
	// leave a loaded run barely one by the time the stream opened.
	der, err := l.ca.IssueOperator(key, "ed", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(pki.EncodeCert(der), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	op := &transport.Client{HubURL: l.url, CAs: transport.Roots{l.ca.Cert}, Cert: &pair, Timeout: 5 * time.Second}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	began := time.Now()
	err = op.FollowEvents(ctx, []string{"halostat/**"}, eventbus.Earliest, true, 50,
		func(json.RawMessage) error { return nil })
	ended := time.Now()
	// Judged against the certificate's own NotAfter, not a second after
	// the call began: issuing took some of the lifetime and NotAfter is
	// rounded down, so a stream rightly ended at 984ms failed the old
	// floor. A stream refused at the handshake returns an error, not
	// nil, so this still cannot pass by never opening one (5.919.1).
	if ctx.Err() != nil {
		t.Fatalf("the stream was still open %s after its certificate expired", ended.Sub(cert.NotAfter))
	}
	if err != nil {
		t.Fatalf("the stream failed rather than ending: %v", err)
	}
	if ended.Before(cert.NotAfter) {
		t.Fatalf("the stream ended %s before its certificate expired", cert.NotAfter.Sub(ended))
	}
	t.Logf("the stream ended %s after it opened, %s after NotAfter",
		ended.Sub(began).Round(10*time.Millisecond), ended.Sub(cert.NotAfter).Round(time.Millisecond))
}
