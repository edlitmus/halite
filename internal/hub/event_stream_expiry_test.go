package hub

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"testing"
	"time"

	"github.com/edlitmus/halite/internal/eventbus"
	"github.com/edlitmus/halite/internal/pki"
	"github.com/edlitmus/halite/internal/transport"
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
	der, err := l.ca.IssueOperator(key, "ed", 2*time.Second)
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
	err = op.FollowEvents(ctx, []string{"halite/**"}, eventbus.Earliest, true, 50,
		func(json.RawMessage) error { return nil })
	if lived := time.Since(began); lived < time.Second {
		t.Fatalf("the stream ended after %s, before its certificate expired: %v", lived, err)
	}
	if ctx.Err() != nil {
		t.Fatalf("the stream was still open %s after its certificate expired", time.Since(began)-2*time.Second)
	}
	t.Logf("the stream ended %s after it opened", time.Since(began).Round(10*time.Millisecond))
}
