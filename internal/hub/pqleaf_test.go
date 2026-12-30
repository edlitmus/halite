package hub

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// leafSeen is what the hub's handler saw of one request: the node's leaf and
// the HTTP version.
type leafSeen struct {
	leafPQ bool
	proto  int
}

// leafHub serves HTTP on the hub's own Listen, verifying clients against
// both CAs, and serving the ML-DSA-87 chain only when servePQ is set: an
// unset one is a hub older than 5.804, which shows the P-384 chain
// whatever a node asks for.
func leafHub(t *testing.T, ec, pq *pki.CA, servePQ bool) (string, <-chan leafSeen) {
	t.Helper()
	names := []string{"127.0.0.1"}
	ecKey, _ := pki.GenerateKey(pki.ECDSAP384)
	ecDER, err := ec.IssueHub(ecKey, names, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	serving := NewServingCert(tls.Certificate{Certificate: [][]byte{ecDER, ec.Cert.Raw}, PrivateKey: ecKey})
	if servePQ {
		pqKey, _ := pki.GeneratePQKey()
		pqDER, err := pq.IssueHubPQ(pqKey, names, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		serving.StorePQ(tls.Certificate{Certificate: [][]byte{pqDER, pq.Cert.Raw}, PrivateKey: pqKey})
	}
	ln, err := Listen("127.0.0.1:0", serving, FixedRoots(ec.Cert, pq.Cert), transport.NewDenylist())
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan leafSeen, 8)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaf := r.TLS.PeerCertificates[0]
		got <- leafSeen{leafPQ: pki.IsMLDSA87(leaf.PublicKey), proto: r.ProtoMajor}
		_, _ = w.Write([]byte("ok"))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "https://" + ln.Addr().String(), got
}

// issued is a certificate for n1 from ca, on an ML-DSA-87 key when pq is
// set and a P-384 one otherwise.
func issued(t *testing.T, ca *pki.CA, pq bool) tls.Certificate {
	t.Helper()
	var key any
	var der []byte
	var err error
	if pq {
		k, _ := pki.GeneratePQKey()
		key = k
		der, err = pki.NewNodeCSR(k, "n1")
	} else {
		k, _ := pki.GenerateKey(pki.ECDSAP384)
		key = k
		der, err = pki.NewNodeCSR(k, "n1")
	}
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := x509.ParseCertificateRequest(der)
	var cert []byte
	if pq {
		cert, err = ca.IssueNodePQ(csr, "n1", time.Hour)
	} else {
		cert, err = ca.IssueNode(csr, "n1", time.Hour)
	}
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: key}
}

// A node holding both certificates presents the ML-DSA-87 one exactly
// when the hub showed it the ML-DSA-87 chain, over HTTP/2 either way:
// when it trusts the ML-DSA-87 CA and the hub serves that chain, and not
// when it does not trust that CA, nor when the hub serves only P-384
// (issue 1209, DIVERGENCE 5.804.5).
func TestANodePresentsItsPQCertificateOnlyOnThePQChain(t *testing.T) {
	two := newTwoChainHub(t)
	classical, pq := issued(t, two.ec, false), issued(t, two.pq, true)

	for _, c := range []struct {
		name    string
		servePQ bool
		roots   transport.Roots
		wantPQ  bool
	}{
		{"the hub serves ML-DSA-87 and the node trusts it", true, transport.Roots{two.ec.Cert, two.pq.Cert}, true},
		{"the node does not trust the ML-DSA-87 CA", true, transport.Roots{two.ec.Cert}, false},
		{"the hub serves only P-384", false, transport.Roots{two.ec.Cert, two.pq.Cert}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			url, got := leafHub(t, two.ec, two.pq, c.servePQ)
			client := &transport.Client{HubURL: url, CAs: c.roots, Cert: &classical, PQCert: &pq, Timeout: 10 * time.Second}
			defer client.CloseIdleConnections()
			for range 2 {
				if _, err := client.Health(context.Background()); err != nil {
					t.Fatalf("the request failed: %v", err)
				}
				s := <-got
				if s.leafPQ != c.wantPQ {
					t.Errorf("the node presented an ML-DSA-87 leaf: %v, want %v", s.leafPQ, c.wantPQ)
				}
				if s.proto != 2 {
					t.Errorf("the request went over HTTP/%d, want HTTP/2", s.proto)
				}
			}
		})
	}
}
