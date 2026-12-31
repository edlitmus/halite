package hub

import (
	"context"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// twoChainHub is a listener serving a P-384 chain and an ML-DSA-87 one,
// as `serve` does once it has made the ML-DSA CA (DIVERGENCE 5.804).
type twoChainHub struct {
	addr   string
	ec, pq *pki.CA
	node   tls.Certificate
	ecLeaf []byte
	pqLeaf []byte
}

func newTwoChainHub(t *testing.T) *twoChainHub {
	t.Helper()
	ec, err := pki.NewCA(pki.ECDSAP384, "halostat enrollment CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := pki.NewPQCA("halostat enrollment CA (ML-DSA-87)", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"127.0.0.1"}
	ecKey, _ := pki.GenerateKey(pki.ECDSAP384)
	ecDER, err := ec.IssueHub(ecKey, names, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pqKey, _ := pki.GeneratePQKey()
	pqDER, err := pq.IssueHubPQ(pqKey, names, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	serving := NewServingCert(tls.Certificate{Certificate: [][]byte{ecDER, ec.Cert.Raw}, PrivateKey: ecKey})
	serving.StorePQ(tls.Certificate{Certificate: [][]byte{pqDER, pq.Cert.Raw}, PrivateKey: pqKey})

	nodeKey, _ := pki.GenerateKey(pki.ECDSAP384)
	csrDER, err := pki.NewNodeCSR(nodeKey, "n1")
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := x509.ParseCertificateRequest(csrDER)
	nodeDER, err := ec.IssueNode(csr, "n1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := Listen("127.0.0.1:0", serving, FixedRoots(ec.Cert), transport.NewDenylist())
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
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	return &twoChainHub{
		addr: ln.Addr().String(), ec: ec, pq: pq,
		node:   tls.Certificate{Certificate: [][]byte{nodeDER}, PrivateKey: nodeKey},
		ecLeaf: ecDER, pqLeaf: pqDER,
	}
}

func (h *twoChainHub) dial(t *testing.T, cfg *tls.Config) tls.ConnectionState {
	t.Helper()
	conn, err := tls.Dial("tcp", h.addr, cfg)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer conn.Close()
	return conn.ConnectionState()
}

// A node is shown the chain it can verify: P-384 while its bundle holds
// only the P-384 CA -- every node of this build until it is sent the
// ML-DSA CA, although it offers ML-DSA-87 in its signature algorithms --
// and ML-DSA-87 once it holds both. Either way it verifies the hub.
func TestANodeIsShownTheChainItsBundleCanVerify(t *testing.T) {
	h := newTwoChainHub(t)

	cases := []struct {
		name  string
		roots transport.Roots
		want  []byte
	}{
		{"P-384 CA only", transport.Roots{h.ec.Cert}, h.ecLeaf},
		{"both CAs", transport.Roots{h.ec.Cert, h.pq.Cert}, h.pqLeaf},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for label, cfg := range map[string]*tls.Config{
				"enrolled":  transport.ClientConfig(h.node, c.roots, "127.0.0.1"),
				"enrolling": transport.EnrollConfig(c.roots, "127.0.0.1"),
			} {
				state := h.dial(t, cfg)
				if got := state.PeerCertificates[0].Raw; string(got) != string(c.want) {
					t.Errorf("%s: shown a %T leaf", label, state.PeerCertificates[0].PublicKey)
				}
				if len(state.VerifiedChains) == 0 {
					t.Errorf("%s: no verified chain", label)
				}
				if state.NegotiatedProtocol != transport.Negotiated {
					t.Errorf("%s: negotiated %q, want %q: the ML-DSA token is read, never selected", label, state.NegotiatedProtocol, transport.Negotiated)
				}
			}
		})
	}

	// The node's own certificate is P-384 either way, and the hub
	// verified it: a mutual handshake on the ML-DSA chain is still mutual.
	state := h.dial(t, transport.ClientConfig(h.node, transport.Roots{h.ec.Cert, h.pq.Cert}, "127.0.0.1"))
	if _, ok := state.PeerCertificates[0].PublicKey.(*mldsa.PublicKey); !ok {
		t.Fatalf("a node holding both CAs was shown a %T leaf", state.PeerCertificates[0].PublicKey)
	}
}

// A node enrolling pins the P-384 CA's fingerprint, and the enrollment
// dial holds no ML-DSA CA, so it is shown the P-384 chain and finds what
// it pinned. If the hub chose by signature algorithms alone, this would
// be the ML-DSA chain and no node of this build could enroll.
func TestEnrollmentStillFindsThePinnedP384CA(t *testing.T) {
	h := newTwoChainHub(t)
	fp, err := pki.FingerprintCert(h.ec.Cert)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ca, err := transport.FetchCA(ctx, "https://"+h.addr, fp, 10*time.Second)
	if err != nil {
		t.Fatalf("FetchCA against a two-chain hub: %v", err)
	}
	if !ca.Equal(h.ec.Cert) {
		t.Errorf("FetchCA found %q, not the pinned P-384 CA", ca.Subject.CommonName)
	}
}

// The choice itself, from the ClientHello: the ML-DSA pair needs both the
// token and ML-DSA-87 among the signature algorithms; a hub with no
// ML-DSA pair serves P-384 to everybody.
func TestGetCertificateNeedsTheTokenAndTheAlgorithm(t *testing.T) {
	h := newTwoChainHub(t)
	ec, _ := pki.GenerateKey(pki.ECDSAP384)
	pq, _ := pki.GeneratePQKey()
	ecPair := tls.Certificate{Certificate: [][]byte{h.ecLeaf}, PrivateKey: ec}
	pqPair := tls.Certificate{Certificate: [][]byte{h.pqLeaf}, PrivateKey: pq}

	both := []tls.SignatureScheme{tls.MLDSA87, tls.ECDSAWithP384AndSHA384}
	cases := []struct {
		name   string
		protos []string
		algs   []tls.SignatureScheme
		wantPQ bool
	}{
		{"token and ML-DSA-87", []string{transport.ALPN, transport.ALPNMLDSA87, transport.Negotiated}, both, true},
		{"ML-DSA-87 without the token", []string{transport.ALPN, transport.Negotiated}, both, false},
		{"the token without ML-DSA-87", []string{transport.ALPN, transport.ALPNMLDSA87, transport.Negotiated},
			[]tls.SignatureScheme{tls.MLDSA65, tls.ECDSAWithP384AndSHA384}, false},
	}
	s := NewServingCert(ecPair)
	s.StorePQ(pqPair)
	for _, c := range cases {
		hello := &tls.ClientHelloInfo{
			SupportedProtos: c.protos, SignatureSchemes: c.algs,
			SupportedVersions: []uint16{tls.VersionTLS13},
		}
		got, err := s.GetCertificate(hello)
		if err != nil {
			t.Fatal(err)
		}
		_, isPQ := got.PrivateKey.(*mldsa.PrivateKey)
		if isPQ != c.wantPQ {
			t.Errorf("%s: served the ML-DSA pair = %v, want %v", c.name, isPQ, c.wantPQ)
		}
	}

	only := NewServingCert(ecPair)
	got, _ := only.GetCertificate(&tls.ClientHelloInfo{
		SupportedProtos: []string{transport.ALPNMLDSA87}, SignatureSchemes: both,
		SupportedVersions: []uint16{tls.VersionTLS13},
	})
	if _, ok := got.PrivateKey.(*ecdsa.PrivateKey); !ok {
		t.Error("a hub with no ML-DSA pair served something other than its P-384 one")
	}
}
