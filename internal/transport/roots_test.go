package transport

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/certreload"
	"github.com/halostat/halostat/internal/pki"
)

func hubPairFrom(t *testing.T, ca *pki.CA) tls.Certificate {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.IssueHub(key, []string{"localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, _ := pki.EncodeKey(key)
	pair, err := tls.X509KeyPair(pki.EncodeCert(der), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func rotationCAs(t *testing.T) (old, next, stranger *pki.CA) {
	t.Helper()
	for _, p := range []struct {
		ca   **pki.CA
		alg  pki.KeyAlgorithm
		name string
	}{{&old, pki.ECDSAP384, "halostat enrollment CA"}, {&next, pki.ECDSAP384, "halostat enrollment CA G2"},
		{&stranger, pki.ECDSAP384, "somebody else's CA"}} {
		ca, err := pki.NewCA(p.alg, p.name, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		*p.ca = ca
	}
	return old, next, stranger
}

// presented wraps a server configuration so that the test can see
// whether the node's certificate reached the hub's verification: a Go
// client whose certificate is not from a CA the server names sends none
// at all, and the handshake then completes anonymously, so "the handshake
// worked" alone would pass for a hub that trusts only one of the CAs.
func presented(cfg *tls.Config) (*tls.Config, *atomic.Int32) {
	var n atomic.Int32
	inner := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) > 0 {
			n.Add(1)
		}
		return inner(cs)
	}
	return cfg, &n
}

// The two halves of a rotation at the handshake, with the hub's serving
// certificate on either CA: a hub that trusts both CAs takes a node
// certificate from either, a node that trusts both accepts a hub
// certificate from either, and a node on a CA in neither set is not
// authenticated. Every one of these was a pool of exactly one CA
// (DIVERGENCE 5.787).
func TestBothGenerationsOfARotationHandshake(t *testing.T) {
	old, next, stranger := rotationCAs(t)
	both := Roots{old.Cert, next.Cert}
	for _, hubCA := range []*pki.CA{old, next} {
		for _, nodeCA := range []*pki.CA{old, next} {
			server, seen := presented(ServerConfig(hubPairFrom(t, hubCA), both, NewDenylist()))
			client := ClientConfig(issueFrom(t, nodeCA, "web1.example", time.Hour), both, "localhost")
			if _, err := handshake(server, client); err != nil {
				t.Errorf("hub on %q, node on %q, both trusting both: %v",
					hubCA.Cert.Subject.CommonName, nodeCA.Cert.Subject.CommonName, err)
			} else if seen.Load() != 1 {
				t.Errorf("hub on %q, node on %q: the hub never received the node's certificate",
					hubCA.Cert.Subject.CommonName, nodeCA.Cert.Subject.CommonName)
			}
		}
		// A certificate from a CA the hub does not trust is not sent, so
		// the connection is anonymous: it is the hub's per-request check
		// that refuses it, as it refuses any connection with no identity.
		server, seen := presented(ServerConfig(hubPairFrom(t, hubCA), both, NewDenylist()))
		client := ClientConfig(issueFrom(t, stranger, "web1.example", time.Hour), both, "localhost")
		if _, err := handshake(server, client); err == nil && seen.Load() != 0 {
			t.Errorf("hub on %q authenticated a node certificate from a CA it does not trust",
				hubCA.Cert.Subject.CommonName)
		}
	}
	// And a node that trusts only the old CA refuses a hub on the new
	// one: which is why the hub must not move its own certificate until
	// every node holds the bundle.
	server := ServerConfig(hubPairFrom(t, next), both, NewDenylist())
	client := ClientConfig(issueFrom(t, old, "web1.example", time.Hour), Roots{old.Cert}, "localhost")
	if _, err := handshake(server, client); err == nil {
		t.Error("a node trusting only the old CA accepted a hub certificate from the new one")
	}
}

// A long-lived client -- a relay's upstream, the API's hub -- reads its
// CA bundle again when the file changes (CAFiles), so a rotation that
// writes the new bundle under it reaches the next request rather than
// the next restart.
func TestAClientFollowsItsCAFile(t *testing.T) {
	old, next, _ := rotationCAs(t)
	saved := certreload.Interval
	certreload.Interval = 0
	t.Cleanup(func() { certreload.Interval = saved })

	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, pki.EncodeCert(old.Cert.Raw), 0o644); err != nil {
		t.Fatal(err)
	}
	cas, err := certreload.NewCAs(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{HubURL: "https://localhost:1", CAs: cas.Load(), CAFiles: cas}
	if _, err := c.client(); err != nil {
		t.Fatal(err)
	}
	if !pki.SameCAs(c.CAs, Roots{old.Cert}) {
		t.Fatalf("the client trusts %s at the start", pki.Names(c.CAs))
	}

	bundle := append(pki.EncodeCert(old.Cert.Raw), pki.EncodeCert(next.Cert.Raw)...)
	if err := os.WriteFile(path, bundle, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.client(); err != nil {
		t.Fatal(err)
	}
	if !pki.SameCAs(c.CAs, Roots{old.Cert, next.Cert}) {
		t.Fatalf("after the bundle was written the client trusts %s", pki.Names(c.CAs))
	}

	// A file that cannot be read as CAs leaves the bundle in place.
	if err := os.WriteFile(path, []byte("not a certificate\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.client(); err != nil {
		t.Fatal(err)
	}
	if !pki.SameCAs(c.CAs, Roots{old.Cert, next.Cert}) {
		t.Fatalf("a broken file changed what the client trusts to %s", pki.Names(c.CAs))
	}
}
