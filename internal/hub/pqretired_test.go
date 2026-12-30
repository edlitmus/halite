package hub

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// The retired-CA check (5.863) asks whether a client's certificate chains
// to a CA the hub trusts now, on every request and again whenever the CAs
// change, and it counted only ca.crt's. The handshake has trusted the
// ML-DSA-87 CA since 5.804.3, so a node authenticated by its ML-DSA-87
// certificate was let in and then refused on every request as from "a CA
// the hub no longer trusts", and a P-384 rotation would have closed its
// stream. The ML-DSA-87 CA is not what a P-384 rotation retires: the node
// is served before it and after it, on the same stream (DIVERGENCE
// 5.804.4).
func TestAnMLDSA87CertificateIsServedThroughAP384Rotation(t *testing.T) {
	l := newLabCAs(t, nil, true)
	pqCA, _, err := l.files.EnsurePQCA("halostat enrollment CA (ML-DSA-87)", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	hubKey, _ := pki.GeneratePQKey()
	hubDER, err := pqCA.IssueHubPQ(hubKey, []string{"localhost", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	l.serving.StorePQ(tls.Certificate{Certificate: [][]byte{hubDER, pqCA.Cert.Raw}, PrivateKey: hubKey})

	// web1.example, accepted with both certificates, presenting only the
	// ML-DSA-87 one.
	key, _ := pki.GenerateKey(pki.ECDSAP384)
	pqKey, _ := pki.GeneratePQKey()
	der, _ := pki.NewNodeCSRBound(key, "web1.example", pqKey.Public())
	pqDER, _ := pki.NewNodeCSR(pqKey, "web1.example")
	if _, err := l.server.Authority.Enroll(keystore.Request{CSR: pki.EncodeCSR(der), PQCSR: pki.EncodeCSR(pqDER)}); !errors.Is(err, keystore.ErrPending) {
		t.Fatal(err)
	}
	rec, err := l.server.Authority.Accept("web1.example")
	if err != nil || rec.PQCert == "" {
		t.Fatalf("accepting: %v, ML-DSA-87 certificate %q", err, rec.PQCert)
	}
	pqPEM, _ := pki.EncodeKey(pqKey)
	pair, err := tls.X509KeyPair([]byte(rec.PQCert), pqPEM)
	if err != nil {
		t.Fatal(err)
	}
	node := &transport.Client{HubURL: l.url, CAs: transport.Roots{l.ca.Cert, pqCA.Cert}, Cert: &pair, Timeout: 10 * time.Second}
	t.Cleanup(node.CloseIdleConnections)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The lab keeps no node data, so the handler refuses the grains, after
	// the checks this is about have let the request through.
	served := func(when string) {
		t.Helper()
		err := node.PushGrains(ctx, transport.GrainsRequest{Grains: []byte(`{"os":"FreeBSD"}`)})
		if err == nil || !strings.Contains(err.Error(), "keeps no node data") {
			t.Errorf("%s, a request on the ML-DSA-87 certificate: %v", when, err)
		}
	}
	served("before the rotation")

	up := make(chan struct{})
	ended := make(chan error, 1)
	go func() {
		ended <- node.Subscribe(ctx, transport.SubscribeRequest{NodeID: "web1.example"}, func(msg transport.Message) error {
			if msg.T == transport.MsgPing {
				select {
				case <-up:
				default:
					close(up)
				}
			}
			return nil
		})
	}()
	select {
	case <-up:
	case err := <-ended:
		t.Fatalf("the node could not subscribe on its ML-DSA-87 certificate: %v", err)
	case <-ctx.Done():
		t.Fatal("the node never saw a ping")
	}

	rotateToFinish(t, l)
	if err := l.server.reconcileOnce(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ended:
		t.Fatalf("a P-384 rotation closed the stream the ML-DSA-87 certificate opened: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	served("after the rotation")
}
