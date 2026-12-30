package hub

import (
	"crypto/tls"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// The hub's port refuses a client that does not offer halite/1 (SPEC 6.1,
// DIVERGENCE 1.7), and admits one that does. Listen's own
// GetConfigForClient replaced the check ServerConfig installs, because
// crypto/tls never calls the callback of a configuration a callback
// returns, so from 5.788 an `h2`-only client completed the handshake
// (DIVERGENCE 5.803).
func TestTheHubPortRefusesAClientWithoutHaliteALPN(t *testing.T) {
	ca, err := pki.NewCA(pki.ECDSAP384, "test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := pki.GenerateKey(pki.ECDSAP384)
	der, err := ca.IssueHub(key, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := Listen("127.0.0.1:0", NewServingCert(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}),
		FixedRoots(ca.Cert), transport.NewDenylist())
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

	dial := func(protos ...string) (*tls.Conn, error) {
		return tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			InsecureSkipVerify: true, NextProtos: protos, MinVersion: tls.VersionTLS13,
		})
	}
	for _, offer := range [][]string{{"h2"}, {"h2", "http/1.1"}, nil} {
		conn, err := dial(offer...)
		if err == nil {
			conn.Close()
			t.Errorf("a client offering %v completed the handshake with the hub", offer)
			continue
		}
		// The client sees an alert, not the reason: TLS 1.3 has no way to
		// say it. What it must not see is a negotiated protocol.
		if strings.Contains(err.Error(), "certificate") {
			t.Errorf("offering %v was refused for a certificate, not for its ALPN: %v", offer, err)
		}
	}
	conn, err := dial(transport.ALPN, transport.Negotiated)
	if err != nil {
		t.Fatalf("a client offering halite/1 was refused: %v", err)
	}
	defer conn.Close()
	if got := conn.ConnectionState().NegotiatedProtocol; got != transport.Negotiated {
		t.Errorf("negotiated %q, want %q", got, transport.Negotiated)
	}
}
