package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/certreload"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	hlog "github.com/halostat/halostat/internal/log"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// twoChainUpstream serves both chains as a hub does (transport.ChooseLeaf),
// accepts a client certificate from either CA, and answers each request
// with the key type and serial of the one it arrived with.
func twoChainUpstream(t *testing.T, ca, pqCA *pki.CA) string {
	t.Helper()
	names := []string{"127.0.0.1", "localhost"}
	pair := func(der []byte, key crypto.Signer) tls.Certificate {
		t.Helper()
		keyPEM, err := pki.EncodeKey(key)
		if err != nil {
			t.Fatal(err)
		}
		p, err := tls.X509KeyPair(pki.EncodeCert(der), keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	ecKey, _ := pki.GenerateKey(pki.ECDSAP384)
	ecDER, err := ca.IssueHub(ecKey, names, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pqKey, _ := pki.GeneratePQKey()
	pqDER, err := pqCA.IssueHubPQ(pqKey, names, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	classical, pq := pair(ecDER, ecKey), pair(pqDER, pqKey)
	cfg := transport.ServerConfig(classical, transport.Roots{ca.Cert, pqCA.Cert}, transport.NewDenylist())
	cfg.Certificates = nil
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return transport.ChooseLeaf(hello, &classical, &pq), nil
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaf := r.TLS.PeerCertificates[0]
		kind := "p384"
		if pki.IsMLDSA87(leaf.PublicKey) {
			kind = "mldsa87"
		}
		fmt.Fprintf(w, "%s %s", kind, pki.SerialString(leaf))
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

// A relay presents the ML-DSA-87 pair its renewal writes to relay_pki_dir
// where the upstream shows its ML-DSA-87 chain, from the request after it
// appears and without a restart, and stops presenting it the moment it is
// gone: a renewal removes the old pair, whose serial the upstream has just
// revoked, before it writes a new one, and may write none. A P-384 pair at
// those names is not presented. Before, a relay presented P-384 only, and
// an upstream under GODEBUG=tlsauth=pq refused it (DIVERGENCE 5.804.9).
func TestARelayPresentsItsMLDSA87PairUpstreamAsItComesAndGoes(t *testing.T) {
	old := certreload.Interval
	certreload.Interval = 0 // each change must show on the next request
	t.Cleanup(func() { certreload.Interval = old })
	ca, err := pki.NewCA(pki.ECDSAP384, "upstream CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pqCA, err := pki.NewPQCA("upstream CA (ML-DSA-87)", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	addr := twoChainUpstream(t, ca, pqCA)

	// relay_pki_dir as `halostat-node enroll` leaves it against an upstream
	// with both CAs: node.crt, node.key, and both CAs in ca.crt.
	dir := t.TempDir()
	files := pki.RoleFiles(dir, pki.RoleNode)
	if err := os.MkdirAll(files.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	const nodeID = "relay1.example"
	ecKey, _ := pki.GenerateKey(pki.ECDSAP384)
	csrDER, _ := pki.NewNodeCSR(ecKey, nodeID)
	csr, err := pki.DecodeCSR(pki.EncodeCSR(csrDER))
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := ca.IssueNode(csr, nodeID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := files.WriteKey(pki.NodeKeyFile, ecKey); err != nil {
		t.Fatal(err)
	}
	if err := files.WriteCertPEM(pki.NodeCertFile, pki.EncodeCert(ecDER)); err != nil {
		t.Fatal(err)
	}
	bundle := append(pki.EncodeCert(ca.Cert.Raw), pki.EncodeCert(pqCA.Cert.Raw)...)
	if err := os.WriteFile(files.Path(pki.CACertFile), bundle, 0o644); err != nil {
		t.Fatal(err)
	}
	classical, _ := pki.DecodeCert(pki.EncodeCert(ecDER))

	writePQ := func(issuer *pki.CA, key crypto.Signer) string {
		t.Helper()
		csrDER, err := pki.NewNodeCSR(key, nodeID)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			t.Fatal(err)
		}
		var der []byte
		if issuer == pqCA {
			der, err = issuer.IssueNodePQ(csr, nodeID, time.Hour)
		} else {
			der, err = issuer.IssueNode(csr, nodeID, time.Hour)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := files.WriteKey(pki.NodePQKeyFile, key); err != nil {
			t.Fatal(err)
		}
		if err := files.WriteCertPEM(pki.NodePQCertFile, pki.EncodeCert(der)); err != nil {
			t.Fatal(err)
		}
		cert, _ := pki.DecodeCert(pki.EncodeCert(der))
		return pki.SerialString(cert)
	}
	removePQ := func() {
		t.Helper()
		for _, name := range []string{pki.NodePQCertFile, pki.NodePQKeyFile} {
			if err := os.Remove(files.Path(name)); err != nil {
				t.Fatal(err)
			}
		}
	}

	path := filepath.Join(t.TempDir(), "hub.yaml")
	if err := os.WriteFile(path, []byte("relay_pki_dir: "+dir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.Hub, config.LoadOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	logger, err := hlog.New(hlog.Options{Level: hlog.Info, Format: hlog.JSON, Stderr: &logged})
	if err != nil {
		t.Fatal(err)
	}
	h := &hubContext{cfg: cfg, log: logger}
	args := &cli.Args{Flags: map[string]string{"upstream-server-name": "localhost"}}
	client, _ := relayUpstream(h, args, addr)
	t.Cleanup(client.CloseIdleConnections)
	ask := func(step string) string {
		t.Helper()
		got, err := client.Health(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		return strings.TrimSpace(got)
	}
	p384 := "p384 " + pki.SerialString(classical)

	if got := ask("before any renewal"); got != p384 {
		t.Errorf("with no ML-DSA-87 pair the relay presented %q, want %s", got, p384)
	}
	pqKey, _ := pki.GeneratePQKey()
	first := writePQ(pqCA, pqKey)
	if got := ask("pair written"); got != "mldsa87 "+first {
		t.Errorf("after a renewal wrote the pair the relay presented %q, want its ML-DSA-87 certificate %s", got, first)
	}
	removePQ()
	if got := ask("pair removed"); got != p384 {
		t.Errorf("with the pair removed the relay presented %q, want %s, not the removed one", got, p384)
	}
	pqKey, _ = pki.GeneratePQKey()
	second := writePQ(pqCA, pqKey)
	if got := ask("pair rewritten"); got != "mldsa87 "+second {
		t.Errorf("after a second renewal the relay presented %q, want %s", got, second)
	}
	// No request between the removal and the write, so the reloader never
	// sees the gap: it must not fall back to the pair it last presented,
	// which a renewal has replaced and the upstream revoked.
	removePQ()
	wrongKey, _ := pki.GenerateKey(pki.ECDSAP384)
	misplaced := writePQ(ca, wrongKey)
	if got := ask("P-384 pair at the ML-DSA-87 names"); got != p384 {
		t.Errorf("the relay presented %q, want %s; the misplaced P-384 pair is %s", got, p384, misplaced)
	}
	if !strings.Contains(logged.String(), "cannot be loaded, so none is being presented") {
		t.Errorf("the misplaced pair was not said:\n%s", logged.String())
	}
}
