package main

import (
	"context"
	"crypto"
	"crypto/tls"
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
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/pki/pkitest"
	"github.com/halostat/halostat/internal/transport"
)

// twoChainHub is a hub endpoint serving both chains as the hub does
// (transport.ChooseLeaf), accepting a client certificate from either CA,
// and answering each request with the key type and serial of the client
// certificate it arrived with.
func twoChainHub(t *testing.T, ca, pqCA *pki.CA) string {
	t.Helper()
	pair := func(issuer *pki.CA, key crypto.Signer, pq bool) tls.Certificate {
		t.Helper()
		names := []string{"127.0.0.1", "localhost"}
		var der []byte
		var err error
		if pq {
			der, err = issuer.IssueHubPQ(key, names, time.Hour)
		} else {
			der, err = issuer.IssueHub(key, names, time.Hour)
		}
		if err != nil {
			t.Fatal(err)
		}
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
	classicalKey, _ := pki.GenerateKey(pki.ECDSAP384)
	pqKey, _ := pki.GeneratePQKey()
	classical, pq := pair(ca, classicalKey, false), pair(pqCA, pqKey, true)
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

// writeOperatorPQ writes an ML-DSA-87 operator pair where `keys operator
// create` leaves it, beside operator-<name>.crt, signed by issuer with key,
// and answers with the serial.
func writeOperatorPQ(t *testing.T, issuer *pki.CA, key crypto.Signer, files pki.Files, name string) string {
	t.Helper()
	var der []byte
	var err error
	if pki.IsMLDSA87(key.Public()) {
		der, err = issuer.IssueOperatorPQ(key, name, time.Hour)
	} else {
		der, err = issuer.IssueOperator(key, name, time.Hour)
	}
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		t.Fatal(err)
	}
	base := pki.OperatorPQBase(files.Path(pki.OperatorPrefix + name))
	if err := os.WriteFile(base+".key", keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+".crt", pki.EncodeCert(der), 0o644); err != nil {
		t.Fatal(err)
	}
	cert, _ := pki.DecodeCert(pki.EncodeCert(der))
	return pki.SerialString(cert)
}

// The API's own client to the hub presents the ML-DSA-87 operator pair
// beside its P-384 one on the hub's ML-DSA-87 chain, and a pair re-issued
// in place from the next request, as the P-384 one is (5.271). Without it
// the API presented P-384 only, and a hub under GODEBUG=tlsauth=pq refused
// every request it made (DIVERGENCE 5.804.8). A P-384 pair at the
// ML-DSA-87 names is not presented as that chain's; the API goes on with
// P-384 rather than failing to start.
func TestTheAPIPresentsItsMLDSA87OperatorPairToTheHub(t *testing.T) {
	old := certreload.Interval
	certreload.Interval = 0 // a re-issue must show on the next request
	t.Cleanup(func() { certreload.Interval = old })
	ca, err := pki.NewCA(pki.ECDSAP384, "hub CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pqCA, err := pki.NewPQCA("hub CA (ML-DSA-87)", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	addr := twoChainHub(t, ca, pqCA)

	// newAPI answers with the serial of the P-384 operator certificate too.
	newAPI := func(t *testing.T) (pki.Files, string, func() *transport.Client) {
		root := t.TempDir()
		files := pki.RoleFiles(filepath.Join(root, "pki"), pki.RoleHub)
		if err := os.MkdirAll(files.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, c := range map[string]*pki.CA{pki.CACertFile: ca, pki.PQCACertFile: pqCA} {
			if err := os.WriteFile(files.Path(name), pki.EncodeCert(c.Cert.Raw), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		classical := issueOperatorFiles(t, ca, files, "api")
		if err := os.WriteFile(filepath.Join(root, "api.yaml"), []byte("hub: "+addr+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return files, classical, func() *transport.Client {
			cfg, err := config.Load(config.API, config.LoadOptions{Root: root, AllowMissing: true})
			if err != nil {
				t.Fatal(err)
			}
			args := &cli.Args{Flags: map[string]string{"root": root, "server-name": "localhost"}}
			client, err := hubClient(&service{cfg: cfg, root: root}, args)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.CloseIdleConnections)
			return client
		}
	}
	ask := func(t *testing.T, client *transport.Client) string {
		t.Helper()
		got, err := client.Health(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(got)
	}

	t.Run("the pair is presented and followed", func(t *testing.T) {
		files, _, build := newAPI(t)
		key, _ := pki.GeneratePQKey()
		first := writeOperatorPQ(t, pqCA, key, files, "api")
		client := build()
		if got := ask(t, client); got != "mldsa87 "+first {
			t.Fatalf("the API presented %q, want its ML-DSA-87 certificate %s", got, first)
		}
		key, _ = pki.GeneratePQKey()
		second := writeOperatorPQ(t, pqCA, key, files, "api")
		if got := ask(t, client); got != "mldsa87 "+second {
			t.Errorf("after a re-issue the API presented %q, want %s (the old was %s)", got, second, first)
		}
	})

	t.Run("a P-384 pair at the ML-DSA-87 names is not presented", func(t *testing.T) {
		files, classical, build := newAPI(t)
		key, _ := pki.GenerateKey(pki.ECDSAP384)
		misplaced := writeOperatorPQ(t, ca, key, files, "api")
		if got := ask(t, build()); got != "p384 "+classical {
			t.Errorf("the API presented %q, want its P-384 operator certificate %s (the misplaced one is %s)",
				got, classical, misplaced)
		}
	})
}

// halostat-api refuses P-256 certificates by default (`//go:debug
// tlsauth=no256ecc`, DIVERGENCE 5.804.10), so its client to a hub whose CA
// is still P-256 could never connect. hubClient says so, naming the
// remedy, rather than leaving the handshake to answer `bad certificate`.
// This test binary carries the package's `//go:debug` default.
func TestTheAPIRefusesAP256HubCA(t *testing.T) {
	root := t.TempDir()
	files := pki.RoleFiles(filepath.Join(root, "pki"), pki.RoleHub)
	if err := os.MkdirAll(files.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ca := pkitest.P256CA(t, "old CA", time.Hour)
	if err := os.WriteFile(files.Path(pki.CACertFile), pki.EncodeCert(ca.Cert.Raw), 0o644); err != nil {
		t.Fatal(err)
	}
	p384, err := pki.NewCA(pki.ECDSAP384, "operator issuer", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	issueOperatorFiles(t, p384, files, "api")
	if err := os.WriteFile(filepath.Join(root, "api.yaml"), []byte("hub: 127.0.0.1:4510\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.API, config.LoadOptions{Root: root, AllowMissing: true})
	if err != nil {
		t.Fatal(err)
	}
	args := &cli.Args{Flags: map[string]string{"root": root}}
	_, err = hubClient(&service{cfg: cfg, root: root}, args)
	if err == nil || !strings.Contains(err.Error(), "P-256") || !strings.Contains(err.Error(), "GODEBUG=tlsauth=all") {
		t.Errorf("a P-256 hub CA gave %v", err)
	}
}
