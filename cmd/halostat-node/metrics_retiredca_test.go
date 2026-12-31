package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"testing"

	"github.com/halostat/halostat/internal/certreload"
	"github.com/halostat/halostat/internal/pki"
)

// A scraper whose CA metrics_client_ca no longer holds is refused on the
// connection it already has, not only on its next one. The pool was read
// at each handshake and nowhere else, so after `keys rotate-ca finish`
// took the old CA out of the node's ca.crt, a scraper from it kept being
// served for as long as it kept its connection alive -- which Prometheus,
// scraping every few seconds, does. The hub closed this in 5.863 and
// recorded the node's listener as the same shape. DIVERGENCE 5.863.1.
func TestAScraperFromARetiredCAIsRefusedOnItsOpenConnection(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		name := "HTTP/1.1"
		if h2 {
			name = "HTTP/2"
		}
		t.Run(name, func(t *testing.T) { scraperFromARetiredCA(t, h2) })
	}
}

func scraperFromARetiredCA(t *testing.T, h2 bool) {
	saved := certreload.Interval
	certreload.Interval = 0
	t.Cleanup(func() { certreload.Interval = saved })

	old, next := newTestCA(t), newTestCA(t)
	dir := t.TempDir()
	certFile, keyFile := old.serving(t, dir, "node")
	caFile := old.certFile(t, dir)
	both, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	both = append(both, pki.EncodeCert(next.der)...)
	if err := os.WriteFile(caFile, both, 0o644); err != nil {
		t.Fatal(err)
	}

	m := nodeMetricsFor(t, "metrics_listen: '127.0.0.1:0'\n"+
		"metrics_tls_cert: "+certFile+"\nmetrics_tls_key: "+keyFile+"\n"+
		"metrics_client_ca: "+caFile+"\n")
	addr := serveForTest(t, m)

	retired := old.clientPair(t, t.TempDir(), "prometheus-old")
	current := next.clientPair(t, t.TempDir(), "prometheus-new")
	// One client each, kept, so the second scrape goes on the connection
	// the first made.
	// A transport with its own TLS configuration speaks HTTP/1.1 unless
	// told to try HTTP/2; Prometheus may negotiate either.
	client := func(pair *tls.Certificate) *http.Client {
		c := old.client(t, pair)
		c.Transport.(*http.Transport).ForceAttemptHTTP2 = h2
		return c
	}
	oldClient, newClient := client(&retired), client(&current)
	want := 1
	if h2 {
		want = 2
	}
	scrape := func(c *http.Client) (status int, reused bool, err error) {
		req, err := http.NewRequest(http.MethodGet, "https://"+addr+"/v1/metrics", nil)
		if err != nil {
			t.Fatal(err)
		}
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused },
		}))
		res, err := c.Do(req)
		if err != nil {
			return 0, reused, err
		}
		// Read to the end before closing: an HTTP/1.1 connection goes
		// back to be reused only once its body is read through, and a
		// body closed early is reused or not by how much of it had
		// arrived. That raced, and failed under CI load as "did not use
		// the open connection" or "reused false" (DIVERGENCE 5.863.2).
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.ProtoMajor != want {
			t.Fatalf("the scrape went over HTTP/%d, not HTTP/%d", res.ProtoMajor, want)
		}
		return res.StatusCode, reused, nil
	}
	for name, c := range map[string]*http.Client{"old": oldClient, "new": newClient} {
		if status, _, err := scrape(c); err != nil || status != http.StatusOK {
			t.Fatalf("while both CAs are trusted, the %s CA's scraper got %d, %v", name, status, err)
		}
	}

	// rotate-ca finish: the node's ca.crt holds the new CA only.
	if err := os.WriteFile(caFile, pki.EncodeCert(next.der), 0o644); err != nil {
		t.Fatal(err)
	}

	status, reused, err := scrape(oldClient)
	if !reused {
		t.Fatalf("the second scrape did not use the open connection (%d, %v), so this shows nothing", status, err)
	}
	if err == nil && status == http.StatusOK {
		t.Error("a scraper from the retired CA was served on the connection it held open")
	} else if err == nil && status != http.StatusForbidden {
		t.Errorf("the refusal was %d, not 403", status)
	}
	if status, reused, err := scrape(newClient); err != nil || status != http.StatusOK || !reused {
		t.Errorf("the new CA's scraper on its open connection got %d (reused %v), %v", status, reused, err)
	}
	if status, _, err := scrape(client(&retired)); err == nil && status == http.StatusOK {
		t.Error("a scraper from the retired CA was served on a new connection")
	}
}
