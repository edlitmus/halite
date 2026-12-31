package certreload

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writePair writes a fresh self-signed certificate and its key to the two
// paths and answers with the certificate's serial.
func writePair(t *testing.T, certPath, keyPath string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 96))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return serial.String()
}

// serve listens on loopback with the reloader and answers with the
// address. Each accepted connection completes its handshake and closes.
func serve(t *testing.T, r *Reloader) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: r.GetCertificate, MinVersion: tls.VersionTLS13})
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

// served is the serial a fresh handshake is presented with. Verification
// is off on purpose: the question is which certificate, not whether it is
// trusted.
func served(t *testing.T, addr string) string {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
}

// A pair replaced in place, and one replaced by rename, is served from
// the next connection. DIVERGENCE 5.248, 5.250.
func TestAReplacedPairIsServedFromTheNextConnection(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	first := writePair(t, certPath, keyPath)
	var said int
	r, err := New(certPath, keyPath, func(string, ...any) { said++ }, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.recheck = 0 // these tests look for a change on the very next connection
	addr := serve(t, r)
	if got := served(t, addr); got != first {
		t.Fatalf("served %s, the file holds %s", got, first)
	}

	second := writePair(t, certPath, keyPath)
	if got := served(t, addr); got != second {
		t.Errorf("after an in-place replacement: served %s, want %s", got, second)
	}

	staged := t.TempDir()
	sc, sk := filepath.Join(staged, "tls.crt"), filepath.Join(staged, "tls.key")
	third := writePair(t, sc, sk)
	if err := os.Rename(sk, keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(sc, certPath); err != nil {
		t.Fatal(err)
	}
	if got := served(t, addr); got != third {
		t.Errorf("after a replacement by rename: served %s, want %s", got, third)
	}
	if said != 2 {
		t.Errorf("two reloads were said %d times", said)
	}
}

// A pair that will not load leaves the previous one in service, is said
// once however often it is met, and a good pair afterwards is picked up.
func TestAnUnloadablePairKeepsThePreviousOne(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	first := writePair(t, certPath, keyPath)
	var warned int
	r, err := New(certPath, keyPath, nil, func(string, ...any) { warned++ })
	if err != nil {
		t.Fatal(err)
	}
	r.recheck = 0 // these tests look for a change on the very next connection
	addr := serve(t, r)

	staged := t.TempDir()
	sc, sk := filepath.Join(staged, "tls.crt"), filepath.Join(staged, "tls.key")
	next := writePair(t, sc, sk)
	if err := os.Rename(sk, keyPath); err != nil { // the key alone: a mismatched pair
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if got := served(t, addr); got != first {
			t.Fatalf("with a mismatched pair on disk the listener served %s, not the previous %s", got, first)
		}
	}
	if warned != 1 {
		t.Errorf("a mismatched pair met three times was said %d times", warned)
	}
	if err := os.Rename(sc, certPath); err != nil {
		t.Fatal(err)
	}
	if got := served(t, addr); got != next {
		t.Errorf("once the certificate arrived: served %s, want %s", got, next)
	}
}

// A pair that cannot be used at startup is an error then, as it was
// before there was a reloader.
func TestAnUnusablePairAtStartupIsAnError(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if _, err := New(certPath, keyPath, nil, nil); err == nil {
		t.Error("missing files were accepted at startup")
	}
}

// Every handshake used to read both files. Within the interval a changed
// pair is not looked for; once it has passed, it is.
func TestTheDiskIsNotReadOnEveryHandshake(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certPath, keyPath)
	clock := time.Now()
	r, err := New(certPath, keyPath, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.now = func() time.Time { return clock }
	r.checked = clock
	before := r.Load()

	writePair(t, certPath, keyPath)
	for i := 0; i < 50; i++ {
		if r.Load() != before {
			t.Fatalf("handshake %d read the disk inside the interval", i)
		}
	}
	clock = clock.Add(Interval + time.Second)
	if r.Load() == before {
		t.Error("the replaced pair was not picked up once the interval had passed")
	}
}

// writePairOn is writePair on a chosen curve.
func writePairOn(t *testing.T, curve elliptic.Curve, certPath, keyPath string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 96))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return serial.String()
}

const p256Child = "HALOSTAT_TEST_CERTRELOAD_P256_CHILD"

// In a process that refuses P-256 certificates (tlsauth=no256ecc, the
// default of halostat-hub and halostat-api), a P-256 pair is refused at start
// and, written over a working pair, is refused at the reload too: the
// working pair is kept, and the refusal is said once. It used to be taken
// up, and the process then served nobody (DIVERGENCE 5.804.14, issue
// 1240). This test binary keeps Go's default, under which the other tests
// here serve P-256 pairs, so it runs itself again under the setting.
func TestAP256PairIsRefusedWhereThisProcessRefusesP256(t *testing.T) {
	if os.Getenv(p256Child) == "" {
		cmd := exec.Command(os.Args[0], "-test.run", "^TestAP256PairIsRefusedWhereThisProcessRefusesP256$", "-test.count=1")
		cmd.Env = append(os.Environ(), p256Child+"=1", "GODEBUG=tlsauth=no256ecc")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("under tlsauth=no256ecc:\n%s", out)
		}
		return
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")

	writePairOn(t, elliptic.P256(), certPath, keyPath)
	if _, err := New(certPath, keyPath, nil, nil); err == nil || !strings.Contains(err.Error(), "holds a P-256 certificate") {
		t.Errorf("a P-256 pair at start gave %v", err)
	}

	first := writePairOn(t, elliptic.P384(), certPath, keyPath)
	var warnings []string
	r, err := New(certPath, keyPath, nil, func(msg string, kv ...any) { warnings = append(warnings, fmt.Sprint(msg, kv)) })
	if err != nil {
		t.Fatal(err)
	}
	r.recheck = 0
	writePairOn(t, elliptic.P256(), certPath, keyPath)
	for i := 0; i < 3; i++ {
		if got := r.Load().Leaf.SerialNumber.String(); got != first {
			t.Fatalf("with a P-256 pair on disk the reloader answered %s, not the P-384 %s", got, first)
		}
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "holds a P-256 certificate") {
		t.Errorf("the P-256 pair was said %d times: %q", len(warnings), warnings)
	}
}
