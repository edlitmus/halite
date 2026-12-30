package main

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// writePQServing writes an ML-DSA-87 serving pair under its own CA, and
// answers with the CA and the two paths.
func writePQServing(t *testing.T, dir string) (*x509.Certificate, string, string) {
	t.Helper()
	ca, err := pki.NewPQCA("test CA (ML-DSA-87)", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pki.GeneratePQKey()
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.IssueHubPQ(key, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "metrics-mldsa87.crt"), filepath.Join(dir, "metrics-mldsa87.key")
	write(t, certPath, pki.EncodeCert(der), 0o644)
	write(t, keyPath, keyPEM, 0o600)
	return ca.Cert, certPath, keyPath
}

// metrics_listen serves the ML-DSA-87 pair in metrics_tls_cert_mldsa87 to
// a scraper that asks for that chain, and the P-384 one to a scraper that
// does not, as a stock Prometheus does not. Before 5.804.7 it had
// only the one, so a scraper under GODEBUG=tlsauth=pq could not scrape a
// node. Which pair a client is shown is transport.ChooseLeaf's, tested
// there with a client in that mode; this is that the agent passes it both.
func TestMetricsListenServesTheMLDSA87PairBesideTheP384One(t *testing.T) {
	ec := newTestCA(t)
	dir := t.TempDir()
	certFile, keyFile := ec.serving(t, dir, "node")
	pqCA, pqCert, pqKey := writePQServing(t, dir)

	m := nodeMetricsFor(t, "metrics_listen: '127.0.0.1:0'\n"+
		"metrics_tls_cert: "+certFile+"\nmetrics_tls_key: "+keyFile+"\n"+
		"metrics_tls_cert_mldsa87: "+pqCert+"\nmetrics_tls_key_mldsa87: "+pqKey+"\n")
	addr := serveForTest(t, m)

	shown := func(protos []string) string {
		t.Helper()
		pool := x509.NewCertPool()
		pool.AddCert(ec.cert)
		pool.AddCert(pqCA)
		c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", NextProtos: protos})
		if err != nil {
			t.Fatalf("offering %v: %v", protos, err)
		}
		defer c.Close()
		if _, ok := c.ConnectionState().PeerCertificates[0].PublicKey.(*mldsa.PublicKey); ok {
			return "ML-DSA-87"
		}
		return "P-384"
	}
	if got := shown([]string{"h2", transport.ALPNMLDSA87}); got != "ML-DSA-87" {
		t.Errorf("a scraper that asked for the ML-DSA-87 chain was shown the %s leaf", got)
	}
	if got := shown([]string{"h2"}); got != "P-384" {
		t.Errorf("a scraper that did not ask was shown the %s leaf", got)
	}
}

// One of the two settings alone is refused, rather than serving P-384
// only and saying nothing until a scraper under tlsauth=pq is refused; and
// a P-384 pair named as the ML-DSA-87 one is refused when it is loaded.
func TestMetricsListenRefusesAHalfOrWrongMLDSA87Pair(t *testing.T) {
	ec := newTestCA(t)
	dir := t.TempDir()
	certFile, keyFile := ec.serving(t, dir, "node")
	_, pqCert, _ := writePQServing(t, dir)
	base := "metrics_listen: '127.0.0.1:0'\n" +
		"metrics_tls_cert: " + certFile + "\nmetrics_tls_key: " + keyFile + "\n"

	for name, c := range map[string]struct{ extra, says string }{
		"the certificate without its key": {"metrics_tls_cert_mldsa87: " + pqCert + "\n", "go together"},
		"a P-384 pair": {"metrics_tls_cert_mldsa87: " + certFile + "\nmetrics_tls_key_mldsa87: " + keyFile + "\n",
			"not ML-DSA-87"},
	} {
		_, err := nodeMetricsFor(t, base+c.extra).serverTLS()
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: serverTLS gave %v, want an error saying %q", name, err, c.says)
		}
	}
}
