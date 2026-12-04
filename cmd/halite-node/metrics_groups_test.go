package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"
	"time"

	"github.com/edlitmus/halite/internal/fips"
	"github.com/edlitmus/halite/internal/transport"
)

// **metrics_listen allows only the transport's key exchange groups**
// (SPEC 25.3, 27.4, DIVERGENCE 5.783). It built its own configuration and
// never applied them: a real node's listener negotiated X25519MLKEM768 in
// both builds, so a FIPS build broke SPEC 27.4, and a scraper offering
// only X25519 or P-256 was served.
func TestTheMetricsListenerAllowsOnlyTheApprovedGroups(t *testing.T) {
	ca := newTestCA(t)
	dir := t.TempDir()
	certFile, keyFile := ca.serving(t, dir, "node")
	m := nodeMetricsFor(t, "metrics_listen: '127.0.0.1:0'\n"+
		"metrics_tls_cert: "+certFile+"\nmetrics_tls_key: "+keyFile+"\n")
	addr := serveForTest(t, m)

	scrape := func(curve tls.CurveID) (tls.CurveID, error) {
		pool := x509.NewCertPool()
		pool.AddCert(ca.cert)
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{curve}},
		}}
		res, err := client.Get("https://" + addr + "/v1/metrics")
		if err != nil {
			return 0, err
		}
		defer res.Body.Close()
		return res.TLS.CurveID, nil
	}
	for _, refused := range []tls.CurveID{tls.X25519, tls.CurveP256} {
		if got, err := scrape(refused); err == nil {
			t.Errorf("a scraper offering only %v was served on %v", refused, got)
		}
	}
	for _, allowed := range []tls.CurveID{tls.CurveP384, transport.MLKEM1024, tls.SecP384r1MLKEM1024} {
		if got, err := scrape(allowed); err != nil || got != allowed {
			t.Errorf("a scraper offering only %v: got %v, %v", allowed, got, err)
		}
	}
	got, err := scrape(tls.X25519MLKEM768)
	if fips.Restricted() {
		if err == nil {
			t.Errorf("in FIPS mode a scraper offering only X25519MLKEM768 was served on %v", got)
		}
	} else if err != nil || got != tls.X25519MLKEM768 {
		t.Errorf("a scraper offering only X25519MLKEM768: got %v, %v", got, err)
	}
}
