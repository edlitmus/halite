package transport

import (
	"crypto/tls"
	"io"
	"net/http"
	"testing"
)

// resumingClient is a client that keeps the session tickets the hub
// hands it, as halostat-node does not today: ClientConfig sets no session
// cache, so a node never offers a ticket. A different client, or a later
// halostat-node, could.
func (f *fixture) resumingClient(pair tls.Certificate, cache tls.ClientSessionCache) *http.Client {
	cfg := ClientConfig(pair, Roots{f.ca.Cert}, "localhost")
	cfg.ClientSessionCache = cache
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig:   cfg,
		ForceAttemptHTTP2: true,
	}}
}

// get reads one response through client and reports whether the
// connection it used was a resumed session.
func get(t *testing.T, client *http.Client, url string) (resumed bool, err error) {
	t.Helper()
	res, err := client.Get(url)
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	if _, err := io.ReadAll(res.Body); err != nil {
		return false, err
	}
	return res.TLS.DidResume, nil
}

// Go documents that VerifyPeerCertificate is not called on a resumed
// connection, and the revocation check at the handshake was made there,
// so a node holding a ticket from before its revocation completed the
// handshake by presenting it. verifyNotRevoked is a VerifyConnection now,
// which Go calls on every connection.
func TestARevokedNodeCannotResumeASessionItHeld(t *testing.T) {
	f := newFixture(t, http.HandlerFunc(echoIdentity))
	pair, serial := f.enrolledPair(t, "web1.example")
	cache := tls.NewLRUClientSessionCache(4)

	first := f.resumingClient(pair, cache)
	if _, err := get(t, first, f.url); err != nil {
		t.Fatalf("the certificate should work before it is revoked: %v", err)
	}
	first.CloseIdleConnections()

	// Prove the ticket is good: with nothing revoked, a new connection
	// from the same cache must resume. Otherwise the refusal below would
	// say nothing about resumption.
	warm := f.resumingClient(pair, cache)
	resumed, err := get(t, warm, f.url)
	if err != nil {
		t.Fatalf("the second connection should work: %v", err)
	}
	if !resumed {
		t.Fatal("the second connection did not resume, so this test is not testing resumption")
	}
	warm.CloseIdleConnections()

	f.denied.Revoke(serial, "operator revoked it")

	resumed, err = get(t, f.resumingClient(pair, cache), f.url)
	if err == nil {
		t.Fatalf("a revoked node got a response on a new connection (resumed=%v)", resumed)
	}
}
