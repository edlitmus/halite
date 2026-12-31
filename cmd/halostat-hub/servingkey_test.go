package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/keystore"
	hlog "github.com/halostat/halostat/internal/log"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/pki/pkitest"
)

// servingHub is a hub context over a PKI directory holding a P-256 CA
// and a P-256 serving key with its certificate: a hub made before 5.724,
// as the lab rotation of 2026-12-07 had one.
func servingHub(t *testing.T) (*hubContext, *bytes.Buffer) {
	t.Helper()
	base := t.TempDir()
	files := pki.Files{Dir: filepath.Join(base, "pki")}
	ca := pkitest.CreateP256CA(t, files, "halostat enrollment CA", 24*time.Hour)
	key := pkitest.P256Key(t)
	if err := files.WriteKey(pki.HubKeyFile, key); err != nil {
		t.Fatal(err)
	}
	der, err := ca.IssueHub(key, []string{"hub.example"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := files.WriteCert(pki.HubCertFile, der); err != nil {
		t.Fatal(err)
	}
	store, err := keystore.Open(filepath.Join(base, "state", "keys"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.Hub, config.LoadOptions{Root: base, AllowMissing: true})
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger, err := hlog.New(hlog.Options{Stderr: &logs})
	if err != nil {
		t.Fatal(err)
	}
	return &hubContext{cfg: cfg, log: logger, files: files, store: store,
		auth: &keystore.Authority{Store: store, CA: ca, CAFiles: &files}}, &logs
}

func curveOf(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	k, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("the hub's certificate is over a %T key", cert.PublicKey)
	}
	return k.Curve.Params().Name
}

// **The hub's serving key moves off P-256** (DIVERGENCE 5.789). It was
// kept across every renewal, so `keys rotate-ca` moved the CA and every
// node to P-384 and left the hub -- and a relay, which is a hub --
// serving TLS on the P-256 key it was first given. A P-256 key now makes
// the hub's certificate due at once, at start, and the renewal replaces
// the key, leaving no copy of the old one behind.
func TestAP256ServingKeyIsReplacedAtStart(t *testing.T) {
	h, logs := servingHub(t)
	pair, err := servingCertificate(h, []string{"hub.example"}, time.Now())
	if err != nil {
		t.Fatalf("%v\n%s", err, logs)
	}
	served, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if got := curveOf(t, served); got != elliptic.P384().Params().Name {
		t.Errorf("the hub serves a %s key after starting; want P-384", got)
	}
	key, err := h.files.ReadKey(pki.HubKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.AlgorithmOf(key); err != nil {
		t.Errorf("hub.key on disk is still not P-384: %v", err)
	}
	onDisk, err := h.files.ReadCert(pki.HubCertFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk.Raw, served.Raw) {
		t.Error("the hub serves a certificate other than the one in hub.crt")
	}
	entries, err := os.ReadDir(h.files.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), pki.HubKeyFile+".") {
			t.Errorf("the replaced key was left behind as %s", e.Name())
		}
	}
	// Issued by the P-256 CA, which is still the one issuing: the key
	// moves without waiting for a rotation.
	if err := served.CheckSignatureFrom(h.auth.CA.Cert); err != nil {
		t.Errorf("the new certificate is not from the hub's CA: %v", err)
	}
}

// A hub stopped after writing its new key and before its certificate
// finds the two not pairing at its next start, and issues a certificate
// for the key rather than failing to start on files it wrote itself.
func TestAKeyAndCertificateThatDoNotPairAreMendedAtStart(t *testing.T) {
	h, logs := servingHub(t)
	// What the window leaves: hub.key new, hub.crt for the key before
	// it. Both P-384, so that nothing but the mismatch makes the
	// certificate due: built on the P-256 hub, the test passed with the
	// mismatch check taken out, because the P-256 certificate was due
	// anyway.
	if err := os.Remove(h.files.Path(pki.HubKeyFile)); err != nil {
		t.Fatal(err)
	}
	before, err := pki.GenerateKey(pki.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	der, err := h.auth.CA.IssueHub(before, []string{"hub.example"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.files.WriteCert(pki.HubCertFile, der); err != nil {
		t.Fatal(err)
	}
	fresh, err := pki.GenerateKey(pki.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.files.WriteKey(pki.HubKeyFile, fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := h.files.KeyPair(pki.HubCertFile, pki.HubKeyFile); err == nil {
		t.Fatal("the test did not make a pair that fails to load")
	}
	pair, err := servingCertificate(h, []string{"hub.example"}, time.Now())
	if err != nil {
		t.Fatalf("the hub would not start on its own half-written pair: %v\n%s", err, logs)
	}
	served, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !served.PublicKey.(*ecdsa.PublicKey).Equal(fresh.Public()) {
		t.Error("the certificate issued is not for the key on disk")
	}
}
