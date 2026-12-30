package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/keystore"
	hlog "github.com/halostat/halostat/internal/log"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/pki/pkitest"
)

// halostat-hub refuses P-256 certificates by default (`//go:debug
// tlsauth=no256ecc`, DIVERGENCE 5.804.10), so a hub whose enrollment CA is
// still P-256 would verify no node and no operator. `serve` says so and
// stops, naming the remedy, rather than running and answering nobody; with
// GODEBUG=tlsauth=all it goes on (here, to a listen address already
// taken, so that it stops on its own). A P-384 CA is not refused.
func TestServeRefusesAP256EstateUnlessTLSAuthAll(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()

	hub := func(t *testing.T, p256 bool) string {
		t.Helper()
		root := t.TempDir()
		files := pki.RoleFiles(filepath.Join(root, "pki"), pki.RoleHub)
		if p256 {
			pkitest.CreateP256CA(t, files, "old CA", time.Hour)
		} else if _, err := files.CreateCA(pki.ECDSAP384, "new CA", time.Hour); err != nil {
			t.Fatal(err)
		}
		config := filepath.Join(root, "hub.yaml")
		body := fmt.Sprintf("listen: %s\npki_dir: %s\nstate_dir: %s\ncache_dir: %s\n", taken.Addr(),
			filepath.Join(root, "pki"), filepath.Join(root, "state"), filepath.Join(root, "cache"))
		if err := os.WriteFile(config, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return config
	}
	const refusal = "holds a P-256 certificate"
	// The hub's own words for the taken address; the OS's differ (Windows
	// says "Only one usage of each socket address").
	listenFailed := "listening on " + taken.Addr().String() + ": "

	t.Run("P-256 CA, the default", func(t *testing.T) {
		res := run(t, "serve", "--config", hub(t, true))
		if res.code == 0 || !strings.Contains(res.stderr, refusal) || !strings.Contains(res.stderr, "GODEBUG=tlsauth=all") {
			t.Errorf("exit %d; want the P-256 refusal and its remedy:\n%s", res.code, res.stderr)
		}
	})
	t.Run("P-256 CA, GODEBUG=tlsauth=all", func(t *testing.T) {
		t.Setenv("GODEBUG", "tlsauth=all")
		res := run(t, "serve", "--config", hub(t, true))
		if strings.Contains(res.stderr, refusal) {
			t.Errorf("refused under tlsauth=all:\n%s", res.stderr)
		}
		if !strings.Contains(res.stderr, listenFailed) {
			t.Errorf("did not get as far as listening:\n%s", res.stderr)
		}
	})
	t.Run("P-384 CA, the default", func(t *testing.T) {
		res := run(t, "serve", "--config", hub(t, false))
		if strings.Contains(res.stderr, refusal) {
			t.Errorf("a P-384 CA was refused:\n%s", res.stderr)
		}
		if !strings.Contains(res.stderr, listenFailed) {
			t.Errorf("did not get as far as listening:\n%s", res.stderr)
		}
	})
}

// The hub names, at start, the accepted nodes whose certificate is still
// P-256: each is refused under the default tlsauth=no256ecc and cannot
// renew its way off it (5.804.10). This test binary carries the package's
// `//go:debug` default, so it refuses P-256 as the hub does.
func TestServeNamesTheNodesStillOnP256(t *testing.T) {
	ca := pkitest.P256CA(t, "old CA", time.Hour)
	store, err := keystore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	put := func(nodeID string, key crypto.Signer) {
		t.Helper()
		// Made directly: IssueNode no longer certifies a P-256 key (5.789),
		// and the certificate stands for one it certified before that.
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: nodeID},
			URIs:         []*url.URL{pki.NodeURI(nodeID)},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(time.Hour),
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Key)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Put(&keystore.Record{NodeID: nodeID, State: keystore.Accepted,
			Cert: string(pki.EncodeCert(der))}); err != nil {
			t.Fatal(err)
		}
	}
	put("old1.example", pkitest.P256Key(t))
	p384, _ := pki.GenerateKey(pki.ECDSAP384)
	put("new1.example", p384)

	var logged bytes.Buffer
	logger, err := hlog.New(hlog.Options{Level: hlog.Info, Format: hlog.JSON, Stderr: &logged})
	if err != nil {
		t.Fatal(err)
	}
	warnOfP256Nodes(store, logger)
	got := logged.String()
	if !strings.Contains(got, "old1.example") || !strings.Contains(got, `"count":1`) {
		t.Errorf("the P-256 node was not named:\n%s", got)
	}
	if strings.Contains(got, "new1.example") {
		t.Errorf("a P-384 node was named:\n%s", got)
	}
}

// The operator command line names a P-256 CA bundle, or a P-256 operator
// certificate, rather than leaving the handshake to say `bad certificate`:
// this binary refuses P-256 certificates (5.804.10). The hub it names is
// a closed port, so without the check the command would fail connecting,
// and say nothing of P-256 (issue 1239).
func TestTheOperatorCommandNamesAP256Certificate(t *testing.T) {
	setup := func(t *testing.T, p256CA, p256Operator bool) string {
		t.Helper()
		root := t.TempDir()
		files := pki.RoleFiles(filepath.Join(root, "pki"), pki.RoleHub)
		var ca *pki.CA
		if p256CA {
			ca = pkitest.CreateP256CA(t, files, "old CA", time.Hour)
		} else {
			var err error
			if ca, err = files.CreateCA(pki.ECDSAP384, "new CA", time.Hour); err != nil {
				t.Fatal(err)
			}
		}
		var key crypto.Signer
		var der []byte
		if p256Operator {
			// Made directly: IssueOperator no longer certifies a P-256 key
			// (5.789), and this stands for one it certified before that.
			key = pkitest.P256Key(t)
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(time.Now().UnixNano()),
				Subject:      pkix.Name{CommonName: "ed"},
				NotBefore:    time.Now().Add(-time.Minute),
				NotAfter:     time.Now().Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}
			var err error
			if der, err = x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Key); err != nil {
				t.Fatal(err)
			}
		} else {
			key, _ = pki.GenerateKey(pki.ECDSAP384)
			var err error
			if der, err = ca.IssueOperator(key, "ed", time.Hour); err != nil {
				t.Fatal(err)
			}
		}
		if err := files.WriteKey("operator-ed.key", key); err != nil {
			t.Fatal(err)
		}
		if err := files.WriteCertPEM("operator-ed.crt", pki.EncodeCert(der)); err != nil {
			t.Fatal(err)
		}
		config := filepath.Join(root, "hub.yaml")
		if err := os.WriteFile(config, []byte(fmt.Sprintf("listen: 127.0.0.1:1\npki_dir: %s\n", filepath.Join(root, "pki"))), 0o644); err != nil {
			t.Fatal(err)
		}
		return config
	}
	for name, c := range map[string]struct {
		p256CA, p256Operator bool
		names                string
	}{
		"a P-256 CA bundle":            {p256CA: true, names: "the hub's CA bundle"},
		"a P-256 operator certificate": {p256Operator: true, names: "the operator certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			res := run(t, "run", "*", "test.ping", "--config", setup(t, c.p256CA, c.p256Operator), "--as", "ed")
			if res.code == 0 || !strings.Contains(res.stderr, c.names) ||
				!strings.Contains(res.stderr, "holds a P-256 certificate") || !strings.Contains(res.stderr, "GODEBUG=tlsauth=all") {
				t.Errorf("exit %d; want %s named as P-256, with the remedy:\n%s", res.code, c.names, res.stderr)
			}
		})
	}
}

// A relay names a P-256 upstream CA bundle and stops, rather than running
// with an upstream it can never verify. Its own CA is P-384, so the hub's
// own check passes. The hub binds its listener before it starts the relay,
// so a taken address would stop `serve` before the check; the address is
// free instead, and the run is bounded: without the check the relay runs
// on, retrying an upstream it cannot verify (issue 1239).
func TestARelayNamesAP256UpstreamCA(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := probe.Addr().String()
	probe.Close()
	root := t.TempDir()
	own := pki.RoleFiles(filepath.Join(root, "pki"), pki.RoleHub)
	if _, err := own.CreateCA(pki.ECDSAP384, "relay CA", time.Hour); err != nil {
		t.Fatal(err)
	}
	upstream := pki.RoleFiles(filepath.Join(root, "relay-pki"), pki.RoleNode)
	if err := os.MkdirAll(upstream.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeRelayPair(t, upstream.Dir, "relay1.example")
	old := pkitest.P256CA(t, "old upstream CA", time.Hour)
	if err := os.WriteFile(upstream.Path(pki.CACertFile), pki.EncodeCert(old.Cert.Raw), 0o644); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(root, "hub.yaml")
	body := fmt.Sprintf("listen: %s\npki_dir: %s\nstate_dir: %s\ncache_dir: %s\nrelay: true\nrelay_upstream: 192.0.2.1:4510\nrelay_pki_dir: %s\n",
		listen, filepath.Join(root, "pki"), filepath.Join(root, "state"), filepath.Join(root, "cache"), filepath.Join(root, "relay-pki"))
	if err := os.WriteFile(config, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "serve", "--config", config)
	cmd.Env = append(os.Environ(), reexec+"=1")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err = cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("the relay was still running after 20s with a P-256 upstream CA:\n%s", stderr.String())
	}
	if err == nil || !strings.Contains(stderr.String(), "this relay's upstream CA bundle") ||
		!strings.Contains(stderr.String(), "holds a P-256 certificate") {
		t.Errorf("serve ended with %v; want the relay's upstream CA named as P-256:\n%s", err, stderr.String())
	}
}
