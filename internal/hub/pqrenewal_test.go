package hub

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/pki/pkitest"
	"github.com/halostat/halostat/internal/renewal"
	"github.com/halostat/halostat/internal/transport"
)

// pqLab is a lab hub that has an ML-DSA-87 CA and serves its chain, and
// one node, web1.example, enrolled on P-384 and holding its identity in
// files as halostat-node does.
type pqLab struct {
	*lab
	both  transport.Roots
	files pki.Files
	// first is the node's client from enrollment: P-384 only, trusting
	// both CAs.
	first *transport.Client
}

func newPQLab(t *testing.T) *pqLab {
	t.Helper()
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

	p := &pqLab{lab: l, both: transport.Roots{l.ca.Cert, pqCA.Cert}, files: pki.Files{Dir: t.TempDir()}}
	p.first = l.enrolled(t, "web1.example")
	p.first.CAs = p.both
	p.first.Reset()
	if err := p.files.WriteCert(pki.CACertFile, l.ca.Cert.Raw); err != nil {
		t.Fatal(err)
	}
	// What the node held before; renewal sets it aside.
	if err := p.files.WriteKey(pki.NodeKeyFile, pkitest.P256Key(t)); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *pqLab) renew(t *testing.T, c *transport.Client) renewal.Renewed {
	t.Helper()
	got, err := renewal.Identity(context.Background(), c, p.files, "web1.example", "")
	if err != nil {
		t.Fatalf("renewing: %v", err)
	}
	if got.PQErr != nil {
		t.Fatalf("the ML-DSA-87 pair: %v", got.PQErr)
	}
	return got
}

func (p *pqLab) pqSerial(t *testing.T) string {
	t.Helper()
	cert, err := p.files.ReadCert(pki.NodePQCertFile)
	if err != nil {
		t.Fatal(err)
	}
	return pki.SerialString(cert)
}

// reloaded is the node's client built from its files, as hubClient
// builds it: both pairs, verifying the hub against roots.
func (p *pqLab) reloaded(t *testing.T, roots transport.Roots) *transport.Client {
	t.Helper()
	pair, err := p.files.KeyPair(pki.NodeCertFile, pki.NodeKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := p.files.KeyPair(pki.NodePQCertFile, pki.NodePQKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	c := &transport.Client{HubURL: p.url, CAs: roots, Cert: &pair, PQCert: &pq, Timeout: 10 * time.Second}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

// A node that trusts the ML-DSA-87 CA asks for an ML-DSA-87 certificate
// at renewal, installs it beside the P-384 one, and is let in with it on
// the next renewal, which replaces it and has the hub deny the old one. A
// renewal that asks for none removes the pair, rather than leaving one
// the hub has just ended (issue 1209, DIVERGENCE 5.804.5).
//
// The second renewal is also the per-request half of 5.804.4: it goes out
// on a connection the ML-DSA-87 certificate opened, and the retired-CA
// check refused it as from "a CA the hub no longer trusts".
func TestARenewingNodeGetsUsesAndReplacesItsPQCertificate(t *testing.T) {
	p := newPQLab(t)

	if got := p.renew(t, p.first); !got.PQ {
		t.Fatal("a node trusting the ML-DSA-87 CA renewed and installed no ML-DSA-87 certificate")
	}
	first := p.pqSerial(t)
	rec, err := p.server.Authority.Store.Get("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	if rec.PQSerial != first {
		t.Fatalf("the node holds ML-DSA-87 serial %s and the hub's record says %s", first, rec.PQSerial)
	}

	// Renewing over the pair just installed: the hub shows this client its
	// ML-DSA-87 chain, so the ML-DSA-87 certificate is what authenticates
	// the renewal.
	if got := p.renew(t, p.reloaded(t, p.both)); !got.PQ {
		t.Fatal("the second renewal installed no ML-DSA-87 certificate")
	}
	if second := p.pqSerial(t); second == first {
		t.Fatal("the second renewal left the first ML-DSA-87 certificate in place")
	}
	if _, denied := p.denied.Revoked(first); !denied {
		t.Errorf("the hub does not deny the replaced ML-DSA-87 serial %s", first)
	}

	// A node that no longer trusts the ML-DSA-87 CA asks for none, and the
	// one it held -- which this renewal ends -- is removed.
	if got := p.renew(t, p.reloaded(t, transport.Roots{p.ca.Cert})); got.PQ {
		t.Error("a renewal that asked for no ML-DSA-87 certificate installed one")
	}
	if p.files.Exists(pki.NodePQCertFile) || p.files.Exists(pki.NodePQKeyFile) {
		t.Error("a renewal that ended the ML-DSA-87 certificate left the pair on disk")
	}
}
