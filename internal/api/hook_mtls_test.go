package api

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// mtlsLab is the API serving through its own Listen, with hook_client_ca
// set to senders, so the handshake that verifies a sender's certificate
// is the one the service really does. httptest would stand up its own
// TLS and test that instead.
type mtlsLab struct {
	url     string
	servers *x509.CertPool
	stub    *stubHub
	server  *Server
	// serverLog is what net/http said about connections it refused, which
	// is where a handshake refusal is recorded in the server's own words.
	serverLog *lockedBuffer
}

// lockedBuffer is a bytes.Buffer that the server's connection goroutines
// and the test can use at once.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newMTLSLab(t *testing.T, senders *pki.CA) *mtlsLab {
	t.Helper()
	l, hub := hookLab(t, "hooks:\n  deploy:\n    auth: mtls\n    client: ci.example\n")

	serverCA, err := pki.NewCA(pki.ECDSAP384, "api CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := pki.GenerateKey(pki.ECDSAP384)
	der, err := serverCA.IssueHub(key, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, _ := pki.EncodeKey(key)
	serving, err := tls.X509KeyPair(pki.EncodeCert(der), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(senders.Cert)

	ln, err := Listen("127.0.0.1:0", func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &serving, nil }, pool)
	if err != nil {
		t.Fatal(err)
	}
	serverLog := &lockedBuffer{}
	srv := &http.Server{Handler: l.server.Handler(), ErrorLog: log.New(serverLog, "", 0)}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	servers := x509.NewCertPool()
	servers.AddCert(serverCA.Cert)
	return &mtlsLab{url: "https://" + ln.Addr().String(), servers: servers, stub: hub, server: l.server,
		serverLog: serverLog}
}

// sender is a certificate a sender would present: issued by ca to name.
func sender(t *testing.T, ca *pki.CA, name string) tls.Certificate {
	t.Helper()
	key, _ := pki.GenerateKey(pki.ECDSAP384)
	csrDER, _ := pki.NewNodeCSR(key, name)
	csr, err := pki.DecodeCSR(pki.EncodeCSR(csrDER))
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.IssueNode(csr, name, time.Hour)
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

// deliverAs posts to the hook presenting certs, which may be none.
//
// The certificate is offered whatever the server's request names. Go's
// client by default sends one only if its issuer is among the CAs the
// server lists, so a test that left it to choose would never offer an
// untrusted one; curl and most other clients send what they are given.
func (m *mtlsLab) deliverAs(t *testing.T, certs ...tls.Certificate) (int, string, error) {
	t.Helper()
	cfg := &tls.Config{RootCAs: m.servers, MinVersion: tls.VersionTLS13}
	if len(certs) > 0 {
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &certs[0], nil }
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	defer client.CloseIdleConnections()
	res, err := client.Post(m.url+"/v1/hook/deploy", "application/json", strings.NewReader(`{"version":"1.2"}`))
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body), nil
}

func newSenderCA(t *testing.T, name string) *pki.CA {
	t.Helper()
	ca, err := pki.NewCA(pki.ECDSAP384, name, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// The four cases issue 767 names, through the real handshake: the
// sender the hook names is delivered; a certificate from the same CA
// naming somebody else, a certificate from a CA nobody configured, and no
// certificate at all are not.
func TestAnMTLSHookAdmitsOnlyTheSenderItNames(t *testing.T) {
	senders := newSenderCA(t, "hook senders")
	lab := newMTLSLab(t, senders)

	t.Run("the named sender", func(t *testing.T) {
		status, body, err := lab.deliverAs(t, sender(t, senders, "ci.example"))
		if err != nil || status != http.StatusAccepted {
			t.Fatalf("got %d %s %v, want the delivery accepted", status, body, err)
		}
		if !strings.Contains(body, "halostat/hook/deploy") {
			t.Errorf("the answer is %s", body)
		}
	})
	t.Run("another holder of the same CA", func(t *testing.T) {
		status, body, err := lab.deliverAs(t, sender(t, senders, "build.example"))
		if err != nil || status != http.StatusUnauthorized || !strings.Contains(body, "does not name ci.example") {
			t.Errorf("got %d %s %v, want 401 saying the certificate names somebody else", status, body, err)
		}
	})
	t.Run("a CA nobody configured", func(t *testing.T) {
		// Refused at the handshake, before any handler runs: the
		// listener verifies an offered certificate against
		// hook_client_ca, and this one does not chain to it.
		//
		// The reason is read from the server, not from the client's
		// error. Under TLS 1.3 the client hears of the refusal only at
		// its first read, as the server's alert, and on windows-2022 the
		// connection was reset before that alert was read: `wsarecv: An
		// existing connection was forcibly closed by the remote host`,
		// which says nothing about certificates (CI run 53190775940,
		// 2027-01-01). The server's handshake error names the
		// certificate on every platform.
		status, body, err := lab.deliverAs(t, sender(t, newSenderCA(t, "somebody else"), "ci.example"))
		if err == nil {
			t.Fatalf("got %d %s, want the connection refused", status, body)
		}
		t.Logf("the client was refused with: %v", err)
		// The server writes its log from the connection's goroutine,
		// which may finish after the client has its error.
		deadline := time.Now().Add(5 * time.Second)
		for !handshakeRefusedOverCertificate(lab.serverLog.String()) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if said := lab.serverLog.String(); !handshakeRefusedOverCertificate(said) {
			t.Errorf("the server did not refuse the handshake over the certificate; it logged: %q", said)
		}
	})
	t.Run("no certificate", func(t *testing.T) {
		status, body, err := lab.deliverAs(t)
		if err != nil || status != http.StatusUnauthorized || !strings.Contains(body, "needs a client certificate") {
			t.Errorf("got %d %s %v, want 401 asking for a certificate", status, body, err)
		}
	})
}

// handshakeRefusedOverCertificate is whether net/http logged a handshake
// it refused because the client's certificate did not verify.
func handshakeRefusedOverCertificate(serverLog string) bool {
	for _, line := range strings.Split(serverLog, "\n") {
		if strings.Contains(line, "TLS handshake error") && strings.Contains(line, "certificate") {
			return true
		}
	}
	return false
}

// The listener asks for a certificate and does not require one, so an
// operator with only a token is not turned away by the handshake that
// mtls hooks need.
func TestAClientWithNoCertificateStillReachesTheRestOfTheAPI(t *testing.T) {
	lab := newMTLSLab(t, newSenderCA(t, "hook senders"))
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: lab.servers, MinVersion: tls.VersionTLS13},
	}}
	defer client.CloseIdleConnections()
	res, err := client.Get(lab.url + PathHealthz)
	if err != nil {
		t.Fatalf("a client with no certificate was refused at the handshake: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("health answered %d", res.StatusCode)
	}
}
