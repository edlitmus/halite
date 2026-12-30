package hub

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// pqClientHub is a two-chain listener that verifies clients against both
// CAs, as `serve` does since issue 1209 (trustedCAs), and reports what it
// made of each handshake.
type pqClientHub struct {
	addr    string
	ec, pq  *pki.CA
	denied  *transport.Denylist
	results chan handshake
}

type handshake struct {
	err   error
	state tls.ConnectionState
}

func newPQClientHub(t *testing.T) *pqClientHub {
	t.Helper()
	two := newTwoChainHub(t)
	h := &pqClientHub{ec: two.ec, pq: two.pq, denied: transport.NewDenylist(), results: make(chan handshake, 8)}
	names := []string{"127.0.0.1"}
	ecKey, _ := pki.GenerateKey(pki.ECDSAP384)
	ecDER, _ := h.ec.IssueHub(ecKey, names, time.Hour)
	pqKey, _ := pki.GeneratePQKey()
	pqDER, _ := h.pq.IssueHubPQ(pqKey, names, time.Hour)
	serving := NewServingCert(tls.Certificate{Certificate: [][]byte{ecDER, h.ec.Cert.Raw}, PrivateKey: ecKey})
	serving.StorePQ(tls.Certificate{Certificate: [][]byte{pqDER, h.pq.Cert.Raw}, PrivateKey: pqKey})
	ln, err := Listen("127.0.0.1:0", serving, FixedRoots(h.ec.Cert, h.pq.Cert), h.denied)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				tc := c.(*tls.Conn)
				err := tc.Handshake()
				h.results <- handshake{err: err, state: tc.ConnectionState()}
				c.Close()
			}()
		}
	}()
	h.addr = ln.Addr().String()
	return h
}

// nodePQ is an ML-DSA-87 client certificate for n1, issued as the
// authority issues one.
func (h *pqClientHub) nodePQ(t *testing.T) tls.Certificate {
	t.Helper()
	key, _ := pki.GeneratePQKey()
	der, err := pki.NewNodeCSR(key, "n1")
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := x509.ParseCertificateRequest(der)
	cert, err := h.pq.IssueNodePQ(csr, "n1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: key}
}

// shake dials and returns the hub's side of the handshake.
func (h *pqClientHub) shake(t *testing.T, cfg *tls.Config) handshake {
	t.Helper()
	conn, err := tls.Dial("tcp", h.addr, cfg)
	if err == nil {
		// The client's side of the handshake finishes first; a read waits for the
		// hub's verdict on the client's certificate.
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Read(make([]byte, 1))
		conn.Close()
	}
	select {
	case r := <-h.results:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("the hub reported no handshake")
		return handshake{}
	}
}

// A node's ML-DSA-87 certificate authenticates it to the hub, on the
// ML-DSA-87 chain, with every link of both chains post-quantum -- which is
// what GODEBUG=tlsauth=pq needs -- and on the P-384 chain too. 5.804 left
// the ML-DSA-87 CA out of the client CAs; issue 1209 puts it in
// (DIVERGENCE 5.804.3).
func TestANodesPQCertificateAuthenticatesIt(t *testing.T) {
	h := newPQClientHub(t)
	leaf := h.nodePQ(t)

	for name, roots := range map[string]transport.Roots{
		"ML-DSA-87 chain": {h.ec.Cert, h.pq.Cert},
		"P-384 chain":     {h.ec.Cert},
	} {
		r := h.shake(t, transport.ClientConfig(leaf, roots, "127.0.0.1"))
		if r.err != nil {
			t.Errorf("%s: the hub refused the node's ML-DSA-87 certificate: %v", name, r.err)
			continue
		}
		if len(r.state.VerifiedChains) == 0 {
			t.Errorf("%s: the hub verified no chain for the node", name)
			continue
		}
		for _, c := range r.state.VerifiedChains[0] {
			if _, ok := c.PublicKey.(*mldsa.PublicKey); !ok {
				t.Errorf("%s: the node's verified chain holds a %T key", name, c.PublicKey)
			}
		}
	}
}

// A denied ML-DSA-87 serial is refused at the handshake, as a P-384 one
// is: revocation reaches the second certificate.
func TestADeniedPQSerialIsRefused(t *testing.T) {
	h := newPQClientHub(t)
	leaf := h.nodePQ(t)
	cert, _ := x509.ParseCertificate(leaf.Certificate[0])
	h.denied.Revoke(pki.SerialString(cert), "test")
	r := h.shake(t, transport.ClientConfig(leaf, transport.Roots{h.ec.Cert, h.pq.Cert}, "127.0.0.1"))
	if r.err == nil {
		t.Fatal("the hub accepted a denied ML-DSA-87 certificate")
	}
}

// A revocation made in another process reaches the running hub's denylist
// for the ML-DSA-87 serial too, through the reconcile loop, as it does for
// the P-384 one (TestTheServerFollowsTheStoreForRevocations).
func TestTheServerFollowsTheStoreForAPQRevocation(t *testing.T) {
	l := newLabCAs(t, nil, true)
	if _, _, err := l.files.EnsurePQCA("pq CA", time.Hour); err != nil {
		t.Fatal(err)
	}
	other := &keystore.Authority{Store: l.server.Authority.Store, CA: l.ca, CAFiles: &l.files, Mode: keystore.ModeManual}
	key, _ := pki.GenerateKey(pki.ECDSAP384)
	pqKey, _ := pki.GeneratePQKey()
	der, _ := pki.NewNodeCSRBound(key, "web1.example", pqKey.Public())
	pqDER, _ := pki.NewNodeCSR(pqKey, "web1.example")
	if _, err := other.Enroll(keystore.Request{CSR: pki.EncodeCSR(der), PQCSR: pki.EncodeCSR(pqDER)}); !errors.Is(err, keystore.ErrPending) {
		t.Fatal(err)
	}
	rec, err := other.Accept("web1.example")
	if err != nil || rec.PQSerial == "" {
		t.Fatalf("accepting: %v, ML-DSA-87 serial %q", err, rec.PQSerial)
	}
	if _, err := other.Revoke("web1.example", "revoked from the command line"); err != nil {
		t.Fatal(err)
	}
	if _, denied := l.denied.Revoked(rec.PQSerial); denied {
		t.Fatal("the running hub cannot have seen this yet; the test proves nothing")
	}
	if err := l.server.reconcileOnce(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{rec.Serial, rec.PQSerial} {
		if _, denied := l.denied.Revoked(s); !denied {
			t.Errorf("the running hub did not deny serial %s", s)
		}
	}
}
