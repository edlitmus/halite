package transport

import (
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/certreload"
	"github.com/halostat/halostat/internal/pki"
)

// twoPairs writes a P-384 and an ML-DSA-87 serving pair, each under its
// own CA, the way an operator would point tls_cert and tls_cert_mldsa87
// at them.
type twoPairs struct {
	ecCA, pqCA    *x509.Certificate
	ecCert, ecKey string
	pqCert, pqKey string
}

func writeTwoPairs(t *testing.T) twoPairs {
	t.Helper()
	dir := t.TempDir()
	ec, err := pki.NewCA(pki.ECDSAP384, "test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := pki.NewPQCA("test CA (ML-DSA-87)", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"127.0.0.1"}
	write := func(base string, der []byte, ca *x509.Certificate, key crypto.Signer) (string, string) {
		keyPEM, err := pki.EncodeKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certPath, keyPath := filepath.Join(dir, base+".crt"), filepath.Join(dir, base+".key")
		if err := os.WriteFile(certPath, append(pki.EncodeCert(der), pki.EncodeCert(ca.Raw)...), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		return certPath, keyPath
	}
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
	p := twoPairs{ecCA: ec.Cert, pqCA: pq.Cert}
	p.ecCert, p.ecKey = write("serving", ecDER, ec.Cert, ecKey)
	p.pqCert, p.pqKey = write("serving-mldsa87", pqDER, pq.Cert, pqKey)
	return p
}

// listenLeaves serves GetLeaf over the pairs, pq left out when withPQ is
// false, and answers each handshake.
func listenLeaves(t *testing.T, p twoPairs, withPQ bool) string {
	t.Helper()
	classical, err := certreload.New(p.ecCert, p.ecKey, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var pq *certreload.Reloader
	if withPQ {
		if pq, err = certreload.NewPQ(p.pqCert, p.pqKey, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		GetCertificate: GetLeaf(classical, pq),
		MinVersion:     tls.VersionTLS13,
		NextProtos:     []string{"h2", "http/1.1"},
	})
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
	return ln.Addr().String()
}

// leafKey dials addr and says which kind of key the leaf it was shown has.
func leafKey(addr string, roots []*x509.Certificate, protos []string) (string, error) {
	pool := x509.NewCertPool()
	for _, r := range roots {
		pool.AddCert(r)
	}
	c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", NextProtos: protos})
	if err != nil {
		return "", err
	}
	defer c.Close()
	if _, ok := c.ConnectionState().PeerCertificates[0].PublicKey.(*mldsa.PublicKey); ok {
		return "ML-DSA-87", nil
	}
	return "P-384", nil
}

// A listener with both pairs shows the ML-DSA-87 one to a client that asks
// for it, and the P-384 one to every client that did not ask -- including
// a plain Go 1.27 client, which offers ML-DSA-87 by default and trusts
// only the P-384 CA here, so that choosing by signature algorithms alone
// would show it a chain it cannot verify. DIVERGENCE 5.804.7.
func TestALeafIsChosenByWhatTheClientCanVerify(t *testing.T) {
	p := writeTwoPairs(t)
	addr := listenLeaves(t, p, true)

	for _, c := range []struct {
		name   string
		roots  []*x509.Certificate
		protos []string
		want   string
	}{
		{"a client that trusts only the P-384 CA", []*x509.Certificate{p.ecCA}, []string{"h2"}, "P-384"},
		{"a client that trusts both and does not ask", []*x509.Certificate{p.ecCA, p.pqCA}, []string{"h2"}, "P-384"},
		{"a client that asks for the ML-DSA-87 chain", []*x509.Certificate{p.ecCA, p.pqCA}, []string{"h2", ALPNMLDSA87}, "ML-DSA-87"},
	} {
		got, err := leafKey(addr, c.roots, c.protos)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		} else if got != c.want {
			t.Errorf("%s was shown the %s leaf, want %s", c.name, got, c.want)
		}
	}
}

// A client under GODEBUG=tlsauth=pq verifies ML-DSA alone, and is shown
// the ML-DSA-87 pair without asking for it: before 5.804.7 the API and a
// node's metrics_listen had only the P-384 pair, and refused it at the
// handshake.
//
// The client runs as a child process of this test binary, because
// crypto/tls reads GODEBUG at start: t.Setenv set it too late, and the
// control below caught that, a client that went on accepting P-384.
//
// The control is the point of the second half. The setting is read by
// crypto/tls, not by this code, and a test that sets it and passes proves
// nothing unless the same client is seen to fail where there is no
// ML-DSA-87 pair to show it.
func TestAClientUnderTLSAuthPQIsShownTheMLDSA87Pair(t *testing.T) {
	if addr := os.Getenv("HALOSTAT_TEST_PQ_CLIENT"); addr != "" {
		pqClientChild(addr)
		return
	}
	p := writeTwoPairs(t)
	both := listenLeaves(t, p, true)
	classicalOnly := listenLeaves(t, p, false)

	dial := func(addr string) (string, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestAClientUnderTLSAuthPQIsShownTheMLDSA87Pair$", "-test.count=1")
		cmd.Env = append(os.Environ(), "GODEBUG=tlsauth=pq", "HALOSTAT_TEST_PQ_CLIENT="+addr,
			"HALOSTAT_TEST_PQ_ROOTS="+p.ecCert+string(os.PathListSeparator)+p.pqCert)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, _ := dial(classicalOnly); !strings.Contains(out, "refused:") {
		t.Fatalf("under tlsauth=pq the client did not refuse a P-384 chain, so the setting "+
			"did not reach crypto/tls and this test shows nothing:\n%s", out)
	}
	out, err := dial(both)
	if err != nil || !strings.Contains(out, "leaf: ML-DSA-87") {
		t.Errorf("a client under tlsauth=pq against a listener with both pairs: %v\n%s", err, out)
	}
}

// pqClientChild is the client half: it trusts the CAs at the end of each
// file in HALOSTAT_TEST_PQ_ROOTS, dials, and prints what it was shown.
func pqClientChild(addr string) {
	var roots []*x509.Certificate
	for _, path := range filepath.SplitList(os.Getenv("HALOSTAT_TEST_PQ_ROOTS")) {
		raw, err := os.ReadFile(path)
		if err != nil {
			fmt.Println("refused:", err)
			return
		}
		certs, err := pki.DecodeCerts(raw)
		if err != nil {
			fmt.Println("refused:", err)
			return
		}
		roots = append(roots, certs[len(certs)-1])
	}
	if kind, err := leafKey(addr, roots, []string{"h2"}); err != nil {
		fmt.Println("refused:", err)
	} else {
		fmt.Println("leaf:", kind)
	}
}

// A P-384 pair named as the ML-DSA-87 one is refused when it is loaded:
// served, it would be shown to every client that asks for the ML-DSA-87
// chain, and each would refuse it.
func TestAPQReloaderRefusesAP384Pair(t *testing.T) {
	p := writeTwoPairs(t)
	if _, err := certreload.NewPQ(p.ecCert, p.ecKey, nil, nil); err == nil {
		t.Fatal("NewPQ loaded a P-384 pair")
	}
}
