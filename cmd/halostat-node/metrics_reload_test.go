package main

import (
	"net/http"
	"os"
	"testing"

	"github.com/halostat/halostat/internal/certreload"
	"github.com/halostat/halostat/internal/pki"
)

// metrics_client_ca is read again when it changes. It is documented as
// typically this node's own ca.crt, which a CA rotation rewrites, and it
// was read once: a scraper issued from the new CA was refused until the
// agent restarted (DIVERGENCE 5.787).
func TestTheMetricsClientCAIsReadAgainWhenItChanges(t *testing.T) {
	saved := certreload.Interval
	certreload.Interval = 0
	t.Cleanup(func() { certreload.Interval = saved })

	old, next := newTestCA(t), newTestCA(t)
	dir := t.TempDir()
	certFile, keyFile := old.serving(t, dir, "node")
	caFile := old.certFile(t, dir)

	m := nodeMetricsFor(t, "metrics_listen: '127.0.0.1:0'\n"+
		"metrics_tls_cert: "+certFile+"\nmetrics_tls_key: "+keyFile+"\n"+
		"metrics_client_ca: "+caFile+"\n")
	addr := serveForTest(t, m)
	scraper := next.clientPair(t, t.TempDir(), "prometheus")
	scrape := func() error {
		res, err := old.client(t, &scraper).Get("https://" + addr + "/v1/metrics")
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("the scrape answered %d", res.StatusCode)
		}
		return nil
	}
	if scrape() == nil {
		t.Fatal("a scraper from a CA not in metrics_client_ca was served")
	}

	both, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	both = append(both, pki.EncodeCert(next.der)...)
	if err := os.WriteFile(caFile, both, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := scrape(); err != nil {
		t.Fatalf("after the new CA was added to metrics_client_ca, its scraper was refused: %v", err)
	}
}
