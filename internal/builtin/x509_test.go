package builtin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/fips"
	"github.com/halostat/halostat/internal/value"
)

func x509Call(t *testing.T, r *Registries, fn string, args *value.Map) any {
	t.Helper()
	out, err := r.Exec.Call(newCtx(false), fn, args)
	if err != nil {
		t.Fatalf("%s: %v", fn, err)
	}
	return out
}

// SPEC 15.2 sets a floor rather than a default: a tree asking for a weak
// key is told it is wrong, not quietly given a strong one, because the
// tree will otherwise keep asking.
func TestWeakKeysAreRefused(t *testing.T) {
	r := New()
	for _, args := range []*value.Map{
		value.MapOf("algo", "rsa", "keysize", int64(1024)),
		value.MapOf("algo", "rsa", "keysize", int64(2047)),
		value.MapOf("algo", "rsa", "keysize", int64(2048)), // Salt's default; below CNSA 1.0's floor (5.798)
		value.MapOf("algo", "rsa", "keysize", int64(3064)),
		value.MapOf("algo", "ec", "keysize", int64(224)),
		value.MapOf("algo", "ec", "keysize", int64(256)), // Salt's default curve; refused since 5.798
		value.MapOf("algo", "dsa"),
	} {
		if _, err := r.Exec.Call(newCtx(false), "x509.create_private_key", args); err == nil {
			t.Errorf("%v was accepted; it should be refused", args.StringKeys())
		}
	}

	// And the floor is a floor, not a ceiling.
	if _, err := r.Exec.Call(newCtx(false), "x509.create_private_key",
		value.MapOf("algo", "rsa", "keysize", int64(3072))); err != nil {
		t.Errorf("3072 bits is the minimum and should be accepted: %v", err)
	}
}

func TestPrivateKeyIsWrittenUnreadableToOthers(t *testing.T) {
	r := New()
	path := filepath.Join(t.TempDir(), "key.pem")
	x509Call(t, r, "x509.create_private_key",
		value.MapOf("path", path, "algo", "ec", "keysize", int64(384)))

	// A private key must not be readable by anyone else, asked in the
	// platform's own terms.
	assertMode(t, path, 0o600)

	key, err := loadPrivateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := key.(*ecdsa.PrivateKey); !ok {
		t.Errorf("key = %T, want an ECDSA key", key)
	}
}

func TestEveryAlgorithmRoundTrips(t *testing.T) {
	r := New()
	for _, args := range []*value.Map{
		value.MapOf("algo", "rsa", "keysize", int64(3072)),
		value.MapOf("algo", "ec", "keysize", int64(384)),
		value.MapOf("algo", "ec", "keysize", int64(521)),
		value.MapOf("algo", "ed25519"),
	} {
		// Every algorithm, in FIPS mode too: Ed25519 is approved under
		// FIPS 186-5 and generated there (5.723). `make fips-test` runs
		// this as a FIPS build, which is the run that matters.
		out := x509Call(t, r, "x509.create_private_key", args)
		pemText, ok := out.(string)
		if !ok || !strings.Contains(pemText, "BEGIN PRIVATE KEY") {
			t.Fatalf("%v -> %#v", args.StringKeys(), out)
		}
		if _, err := loadPrivateKey(pemText); err != nil {
			t.Errorf("%v: the key it wrote does not load back: %v", args.StringKeys(), err)
		}
	}
}

// An Ed25519 CA signs an Ed25519 leaf, and the leaf verifies, in whatever
// FIPS mode the test runs in.
//
// This module refused Ed25519 in FIPS mode on SPEC 27.4's word that it was
// not approved (5.723). FIPS 186-5 approves it and the Go Cryptographic
// Module certifies it, so key generation alone would not show that the
// module also signs and verifies with it under fips140=on: this does. It
// is the `make fips-test` run that exercises that, and the log line says
// which mode this run was in, so a pass is not read as more than it was.
func TestEd25519SignsAndVerifiesInEveryMode(t *testing.T) {
	t.Logf("FIPS mode: %v", fips.Enabled())
	r := New()
	dir := t.TempDir()

	caKey := filepath.Join(dir, "ca.key")
	caCert := filepath.Join(dir, "ca.pem")
	x509Call(t, r, "x509.create_private_key", value.MapOf("path", caKey, "algo", "ed25519"))
	x509Call(t, r, "x509.create_certificate", value.MapOf(
		"path", caCert, "private_key", caKey, "CN", "Ed25519 CA", "ca", true, "days_valid", int64(30)))

	leafKey := filepath.Join(dir, "leaf.key")
	leafCert := filepath.Join(dir, "leaf.pem")
	x509Call(t, r, "x509.create_private_key", value.MapOf("path", leafKey, "algo", "ed25519"))
	x509Call(t, r, "x509.create_certificate", value.MapOf(
		"path", leafCert, "private_key", leafKey,
		"signing_cert", caCert, "signing_private_key", caKey, "CN", "ed.example.com"))

	if got := x509Call(t, r, "x509.verify_signature",
		value.MapOf("certificate", leafCert, "signing_cert", caCert)); got != true {
		t.Error("an Ed25519 leaf should verify against its Ed25519 CA")
	}
	if got := x509Call(t, r, "x509.verify_signature",
		value.MapOf("certificate", leafCert, "signing_cert", leafCert)); got != false {
		t.Error("the leaf should not verify against itself")
	}
}

// A whole small PKI, because the parts only matter together: a CA, a leaf
// signed by it, and the checks a tree makes on the result.
func TestCASignedCertificate(t *testing.T) {
	r := New()
	dir := t.TempDir()

	caKey := filepath.Join(dir, "ca.key")
	caCert := filepath.Join(dir, "ca.pem")
	x509Call(t, r, "x509.create_private_key", value.MapOf("path", caKey, "algo", "ec"))
	x509Call(t, r, "x509.create_certificate", value.MapOf(
		"path", caCert, "private_key", caKey, "CN", "Test CA", "O", "halostat",
		"ca", true, "days_valid", int64(3650)))

	leafKey := filepath.Join(dir, "leaf.key")
	leafCert := filepath.Join(dir, "leaf.pem")
	x509Call(t, r, "x509.create_private_key", value.MapOf("path", leafKey, "algo", "ec"))
	x509Call(t, r, "x509.create_certificate", value.MapOf(
		"path", leafCert, "private_key", leafKey,
		"signing_cert", caCert, "signing_private_key", caKey,
		"CN", "web.example.com",
		"subject_alt_names", []any{"web.example.com", "IP:10.0.0.1", "admin@example.com"},
		"ext_key_usage", []any{"serverAuth"}))

	// The CA signed it, and a different CA did not.
	if got := x509Call(t, r, "x509.verify_signature",
		value.MapOf("certificate", leafCert, "signing_cert", caCert)); got != true {
		t.Error("the leaf should verify against its CA")
	}
	if got := x509Call(t, r, "x509.verify_signature",
		value.MapOf("certificate", leafCert, "signing_cert", leafCert)); got != false {
		t.Error("the leaf should not verify against itself")
	}

	fields := x509Call(t, r, "x509.read_certificate", value.MapOf("certificate", leafCert)).(*value.Map)
	if cn, _ := fields.Get("common_name"); cn != "web.example.com" {
		t.Errorf("common_name = %#v", cn)
	}
	if ca, _ := fields.Get("is_ca"); ca != false {
		t.Errorf("the leaf should not be a CA")
	}
	if ss, _ := fields.Get("self_signed"); ss != false {
		t.Errorf("the leaf is not self-signed")
	}
	sans, _ := fields.Get("subject_alt_names")
	list, _ := sans.([]any)
	want := map[string]bool{"DNS:web.example.com": true, "IP:10.0.0.1": true, "email:admin@example.com": true}
	if len(list) != len(want) {
		t.Fatalf("subject_alt_names = %v", list)
	}
	for _, s := range list {
		if !want[s.(string)] {
			t.Errorf("unexpected alt name %v", s)
		}
	}
	// The fingerprint is what an operator compares by eye.
	fp, _ := fields.Get("sha256_fingerprint")
	if s, _ := fp.(string); len(s) != 95 || !strings.Contains(s, ":") {
		t.Errorf("sha256_fingerprint = %q", fp)
	}
}

// A CA that is not a CA cannot sign, and the message says so rather than
// producing a certificate nothing will trust.
func TestSigningWithANonCAIsRefused(t *testing.T) {
	r := New()
	dir := t.TempDir()
	key := filepath.Join(dir, "k.pem")
	leaf := filepath.Join(dir, "leaf.pem")
	x509Call(t, r, "x509.create_private_key", value.MapOf("path", key, "algo", "ec"))
	x509Call(t, r, "x509.create_certificate", value.MapOf("path", leaf, "private_key", key, "CN", "not-a-ca"))

	_, err := r.Exec.Call(newCtx(false), "x509.create_certificate", value.MapOf(
		"private_key", key, "signing_cert", leaf, "signing_private_key", key, "CN", "x"))
	if err == nil {
		t.Fatal("a non-CA should not be able to sign")
	}
	if !strings.Contains(err.Error(), "not a CA") {
		t.Errorf("the error should say why: %v", err)
	}

	// A real CA, named without its key, is refused too, rather than
	// silently self-signing and looking like it worked.
	ca := filepath.Join(dir, "ca.pem")
	x509Call(t, r, "x509.create_certificate",
		value.MapOf("path", ca, "private_key", key, "CN", "ca", "ca", true))
	_, err = r.Exec.Call(newCtx(false), "x509.create_certificate", value.MapOf(
		"private_key", key, "signing_cert", ca, "CN", "x"))
	if err == nil || !strings.Contains(err.Error(), "signing_private_key") {
		t.Errorf("a CA named without its key should be refused: %v", err)
	}
}

func TestCSRRoundTrip(t *testing.T) {
	r := New()
	dir := t.TempDir()
	key := filepath.Join(dir, "k.pem")
	x509Call(t, r, "x509.create_private_key", value.MapOf("path", key, "algo", "ec"))

	csrPEM := x509Call(t, r, "x509.create_csr", value.MapOf(
		"private_key", key, "CN", "req.example.com",
		"subject_alt_names", []any{"req.example.com", "alt.example.com"})).(string)

	fields := x509Call(t, r, "x509.read_csr", value.MapOf("csr", csrPEM)).(*value.Map)
	if cn, _ := fields.Get("common_name"); cn != "req.example.com" {
		t.Errorf("common_name = %#v", cn)
	}

	// A request whose signature does not verify is not a request; it is a
	// name someone else chose.
	block, _ := pem.Decode([]byte(csrPEM))
	block.Bytes[len(block.Bytes)-1] ^= 0xff
	tampered := string(pem.EncodeToMemory(block))
	if _, err := r.Exec.Call(newCtx(false), "x509.read_csr", value.MapOf("csr", tampered)); err == nil {
		t.Error("a tampered CSR should be refused")
	}
}

func TestExpiresAndPublicKey(t *testing.T) {
	r := New()
	dir := t.TempDir()
	key := filepath.Join(dir, "k.pem")
	cert := filepath.Join(dir, "c.pem")
	x509Call(t, r, "x509.create_private_key", value.MapOf("path", key, "algo", "ec"))
	x509Call(t, r, "x509.create_certificate",
		value.MapOf("path", cert, "private_key", key, "CN", "x", "days_valid", int64(10)))

	if got := x509Call(t, r, "x509.expires", value.MapOf("certificate", cert, "days", int64(5))); got != false {
		t.Error("a certificate with 10 days left does not expire within 5")
	}
	if got := x509Call(t, r, "x509.expires", value.MapOf("certificate", cert, "days", int64(30))); got != true {
		t.Error("a certificate with 10 days left does expire within 30")
	}

	// The public key is the same whichever of the three carries it.
	fromKey := x509Call(t, r, "x509.get_public_key", value.MapOf("source", key)).(string)
	fromCert := x509Call(t, r, "x509.get_public_key", value.MapOf("source", cert)).(string)
	if fromKey != fromCert {
		t.Errorf("the certificate's public key differs from its private key's:\n%s\n%s", fromKey, fromCert)
	}
}

func TestEncryptedKeyIsRefusedClearly(t *testing.T) {
	// An encrypted key is a real thing to find on disk, and "no PEM
	// block" would send the reader looking for the wrong problem.
	enc := string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("x")}))
	_, err := loadPrivateKey(enc)
	if err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Errorf("error = %v, want one naming the encryption", err)
	}
}

func TestSANParsing(t *testing.T) {
	dns, ips, emails, uris, err := parseSANs([]string{
		"plain.example.com", "DNS:tagged.example.com", "10.0.0.1", "IP:192.168.0.1",
		"user@example.com", "email:other@example.com", "URI:https://example.com/x", "",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(dns) != 2 || len(ips) != 2 || len(emails) != 2 || len(uris) != 1 {
		t.Errorf("dns=%v ips=%v emails=%v uris=%v", dns, ips, emails, uris)
	}
	if _, _, _, _, err := parseSANs([]string{"IP:not-an-address"}); err == nil {
		t.Error("a malformed IP should be refused rather than becoming a DNS name")
	}
}

func TestKeyUsageParsing(t *testing.T) {
	// The several spellings a tree may use all mean the same thing.
	for _, name := range []string{"digitalSignature", "digital_signature", "Digital Signature"} {
		u, err := parseKeyUsage([]string{name})
		if err != nil || u != x509.KeyUsageDigitalSignature {
			t.Errorf("%q -> %v %v", name, u, err)
		}
	}
	if _, err := parseKeyUsage([]string{"nonsense"}); err == nil {
		t.Error("an unknown key usage should be refused, not ignored")
	}
	if _, err := parseExtKeyUsage([]string{"nonsense"}); err == nil {
		t.Error("an unknown extended key usage should be refused")
	}
}

func TestDefaultKeyUsageFollowsThePurpose(t *testing.T) {
	r := New()
	dir := t.TempDir()
	key := filepath.Join(dir, "k.pem")
	x509Call(t, r, "x509.create_private_key", value.MapOf("path", key, "algo", "ec"))

	caPEM := x509Call(t, r, "x509.create_certificate",
		value.MapOf("private_key", key, "CN", "ca", "ca", true)).(string)
	ca, err := loadCertificate(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	if ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("a CA with no stated key usage should still be able to sign certificates")
	}
	if !ca.MaxPathLenZero {
		t.Error("a CA should carry a path length, so it cannot mint further CAs unnoticed")
	}

	leafPEM := x509Call(t, r, "x509.create_certificate",
		value.MapOf("private_key", key, "CN", "leaf")).(string)
	leaf, _ := loadCertificate(leafPEM)
	if leaf.KeyUsage&x509.KeyUsageCertSign != 0 {
		t.Error("a leaf certificate should not be able to sign certificates")
	}
}

func TestSerialsAreUnguessable(t *testing.T) {
	r := New()
	dir := t.TempDir()
	key := filepath.Join(dir, "k.pem")
	x509Call(t, r, "x509.create_private_key", value.MapOf("path", key, "algo", "ec"))

	seen := map[string]bool{}
	for i := 0; i < 8; i++ {
		pemText := x509Call(t, r, "x509.create_certificate",
			value.MapOf("private_key", key, "CN", "x")).(string)
		cert, err := loadCertificate(pemText)
		if err != nil {
			t.Fatal(err)
		}
		s := cert.SerialNumber.String()
		if seen[s] {
			t.Fatalf("serial %s was issued twice", s)
		}
		seen[s] = true
		if cert.SerialNumber.BitLen() < 96 {
			t.Errorf("serial %s is only %d bits; a guessable serial is a certificate an attacker can predict",
				s, cert.SerialNumber.BitLen())
		}
	}
}

func TestRSAKeyIsTheRequestedSize(t *testing.T) {
	r := New()
	pemText := x509Call(t, r, "x509.create_private_key",
		value.MapOf("algo", "rsa", "keysize", int64(3072))).(string)
	key, err := loadPrivateKey(pemText)
	if err != nil {
		t.Fatal(err)
	}
	rk, ok := key.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("key = %T", key)
	}
	if rk.N.BitLen() != 3072 {
		t.Errorf("key is %d bits, want 3072", rk.N.BitLen())
	}
}

// The failure people actually hit with Salt's x509 is a certificate state
// that re-issues on every highstate: a re-issued certificate has a new
// serial and a new expiry, so it never matches what the last run left and
// the run never converges. These states answer the question before they
// act, so a second run does nothing.
func TestX509StatesConvergeOnASecondRun(t *testing.T) {
	r := New()
	dir := t.TempDir()
	key := filepath.Join(dir, "key.pem")
	cert := filepath.Join(dir, "cert.pem")

	keyArgs := value.MapOf("name", key, "algo", "ec", "keysize", int64(384))
	certArgs := func() *value.Map {
		return value.MapOf("name", cert, "private_key", key, "CN", "web.example.com",
			"days_valid", int64(365), "days_remaining", int64(30))
	}

	// First run: both change.
	res, err := r.States.Call(newCtx(false), "x509.private_key_managed", keyArgs)
	if err != nil {
		t.Fatal(err)
	}
	if !res.HasChanges() {
		t.Fatalf("the first run should create the key: %+v", res)
	}
	res, err = r.States.Call(newCtx(false), "x509.certificate_managed", certArgs())
	if err != nil {
		t.Fatal(err)
	}
	if !res.HasChanges() {
		t.Fatalf("the first run should create the certificate: %+v", res)
	}

	before, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}

	// Second run: neither changes, and the certificate on disk is
	// untouched — same serial, same expiry.
	for _, fn := range []struct {
		name string
		args *value.Map
	}{{"x509.private_key_managed", keyArgs}, {"x509.certificate_managed", certArgs()}} {
		res, err := r.States.Call(newCtx(false), fn.name, fn.args)
		if err != nil {
			t.Fatal(err)
		}
		if res.HasChanges() {
			t.Errorf("%s changed on a converged run: %+v", fn.name, res)
		}
		if !res.Succeeded() {
			t.Errorf("%s failed on a converged run: %s", fn.name, res.Comment)
		}
	}
	after, _ := os.ReadFile(cert)
	if string(before) != string(after) {
		t.Error("the certificate was rewritten on a converged run; its serial and expiry would change every highstate")
	}

	// Test mode against a converged pair predicts nothing.
	res, _ = r.States.Call(newCtx(true), "x509.certificate_managed", certArgs())
	if res.Result == nil || res.HasChanges() {
		t.Errorf("test mode on a converged certificate should be a plain success: %+v", res)
	}
}

func TestPrivateKeyManagedNoticesTheWrongKey(t *testing.T) {
	r := New()
	dir := t.TempDir()
	path := filepath.Join(dir, "key.pem")

	// An RSA key where the tree asked for EC is not the tree's key.
	if _, err := r.States.Call(newCtx(false), "x509.private_key_managed",
		value.MapOf("name", path, "algo", "rsa", "keysize", int64(3072))); err != nil {
		t.Fatal(err)
	}
	res, err := r.States.Call(newCtx(true), "x509.private_key_managed",
		value.MapOf("name", path, "algo", "ec", "keysize", int64(384)))
	if err != nil {
		t.Fatal(err)
	}
	if res.Result != nil {
		t.Fatalf("test mode should predict a replacement: %+v", res)
	}
	if !strings.Contains(res.Comment, "rsa 3072") {
		t.Errorf("the comment should name what is there: %q", res.Comment)
	}
	// Test mode changed nothing: the RSA key is still on disk.
	key, _ := loadPrivateKey(path)
	if describeKey(key) != "rsa 3072" {
		t.Errorf("test mode replaced the key; it is now %s", describeKey(key))
	}

	// An RSA key of the wrong size is also wrong.
	res, _ = r.States.Call(newCtx(true), "x509.private_key_managed",
		value.MapOf("name", path, "algo", "rsa", "keysize", int64(4096)))
	if res.Result != nil {
		t.Errorf("a 3072-bit key where 4096 was asked for should be replaced: %+v", res)
	}
}

// **A P-256 key a tree did not name a curve for is replaced with a P-384
// one.** That is what moving the default means for a key already on disk
// (DIVERGENCE 5.798): the state compares the key with the spec, and the
// spec's curve is now P-384. The certificate for it is then re-issued,
// because it no longer matches the key. Written down as a test because it
// is the change an operator sees on the first run after upgrading, and it
// should not be one anybody discovers.
func TestAnUnnamedCurveReplacesAnExistingP256Key(t *testing.T) {
	r := New()
	path := filepath.Join(t.TempDir(), "key.pem")
	old, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemText, err := encodePrivateKey(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pemText, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := r.States.Call(newCtx(false), "x509.private_key_managed", value.MapOf("name", path, "algo", "ec"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.HasChanges() || !strings.Contains(res.Comment, "ec p256, not ec p384") {
		t.Fatalf("the P-256 key was not replaced, or the comment does not say why: %+v", res)
	}
	key, _ := loadPrivateKey(path)
	if got := describeKey(key); got != "ec p384" {
		t.Errorf("the key is now %s", got)
	}
}

// A certificate whose private key has been replaced is not the tree's
// certificate, whatever else is right about it.
func TestCertificateManagedNoticesAKeyChange(t *testing.T) {
	r := New()
	dir := t.TempDir()
	key := filepath.Join(dir, "key.pem")
	cert := filepath.Join(dir, "cert.pem")
	certArgs := value.MapOf("name", cert, "private_key", key, "CN", "x", "days_remaining", int64(0))

	r.States.Call(newCtx(false), "x509.private_key_managed", value.MapOf("name", key, "algo", "ec"))
	r.States.Call(newCtx(false), "x509.certificate_managed", certArgs)

	// Replace the key underneath it.
	r.States.Call(newCtx(false), "x509.private_key_managed",
		value.MapOf("name", key, "algo", "ec", "new", true))

	res, err := r.States.Call(newCtx(true), "x509.certificate_managed", certArgs)
	if err != nil {
		t.Fatal(err)
	}
	if res.Result != nil {
		t.Fatalf("the certificate no longer matches its key and should be re-issued: %+v", res)
	}
	if !strings.Contains(res.Comment, "private key") {
		t.Errorf("the comment should say why: %q", res.Comment)
	}
}

// The renewal window is the whole point of the state: a certificate close
// to expiry is re-issued before it lapses, and one that is not is left
// alone.
func TestCertificateManagedRenewsBeforeExpiry(t *testing.T) {
	r := New()
	dir := t.TempDir()
	key := filepath.Join(dir, "key.pem")
	cert := filepath.Join(dir, "cert.pem")
	r.States.Call(newCtx(false), "x509.private_key_managed", value.MapOf("name", key, "algo", "ec"))
	r.States.Call(newCtx(false), "x509.certificate_managed", value.MapOf(
		"name", cert, "private_key", key, "CN", "x", "days_valid", int64(10), "days_remaining", int64(0)))

	// A 30-day window against a 10-day certificate: re-issue.
	res, _ := r.States.Call(newCtx(true), "x509.certificate_managed", value.MapOf(
		"name", cert, "private_key", key, "CN", "x", "days_remaining", int64(30)))
	if res.Result != nil {
		t.Errorf("a certificate inside the renewal window should be re-issued: %+v", res)
	}
	if !strings.Contains(res.Comment, "expires") {
		t.Errorf("the comment should say why: %q", res.Comment)
	}

	// A 5-day window: leave it.
	res, _ = r.States.Call(newCtx(true), "x509.certificate_managed", value.MapOf(
		"name", cert, "private_key", key, "CN", "x", "days_remaining", int64(5)))
	if res.Result == nil || res.HasChanges() {
		t.Errorf("a certificate outside the renewal window should be left alone: %+v", res)
	}
}

// `keysize` carries Salt's double meaning -- RSA bits, or the size of an
// EC curve -- and the danger in one argument meaning two things is that a
// wrong reading still produces a key. So this asserts the key that comes
// back, not that the call succeeded.
func TestKeysizeSelectsTheRSASizeAndTheECCurve(t *testing.T) {
	r := New()
	for _, tc := range []struct {
		algo    string
		keysize int64
		want    string
	}{
		{"rsa", 3072, "rsa 3072"},
		{"rsa", 0, "rsa 4096"}, // the algorithm's default, Salt's None
		{"ec", 0, "ec p384"},   // likewise, and a different number; P-256 until 5.798
		{"ec", 384, "ec p384"},
		{"ec", 521, "ec p521"},
	} {
		args := value.MapOf("algo", tc.algo)
		if tc.keysize != 0 {
			args.Set("keysize", tc.keysize)
		}
		out := x509Call(t, r, "x509.create_private_key", args)
		key, err := loadPrivateKey(out.(string))
		if err != nil {
			t.Fatalf("%s/%d: %v", tc.algo, tc.keysize, err)
		}
		if got := describeKey(key); got != tc.want {
			t.Errorf("algo %s keysize %d produced %s, want %s", tc.algo, tc.keysize, got, tc.want)
		}
	}
}

// The two ways a tree can write a keysize that cannot mean what it says.
// Both are refused by name: a curve chosen by rounding, or a size
// silently dropped, is the accept-but-ignore defect with a key at the end
// of it.
func TestAKeysizeThatCannotBeHonouredIsRefused(t *testing.T) {
	r := New()
	for _, tc := range []struct {
		args *value.Map
		want string
	}{
		{value.MapOf("algo", "ec", "keysize", int64(512)), "there is no 512-bit curve"},
		{value.MapOf("algo", "ec", "keysize", int64(2048)), "has no curve"},
		{value.MapOf("algo", "ec", "keysize", int64(256)), "does not generate P-256 keys"},
		{value.MapOf("algo", "rsa", "keysize", int64(2048)), "3072 is the minimum"},
		{value.MapOf("algo", "ed25519", "keysize", int64(256)), "ed25519 keys have one size"},
	} {
		_, err := r.Exec.Call(newCtx(false), "x509.create_private_key", tc.args)
		if err == nil {
			t.Errorf("%v was accepted", tc.args.StringKeys())
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v was refused with %q, which does not say %q", tc.args.StringKeys(), err, tc.want)
		}
	}
}

// The x509 and tls modules spell a key size differently, and both
// spellings are Salt's. salt.modules.tls.create_ca takes `bits`;
// salt.states.x509_v2.private_key_managed takes `keysize` and `algo`.
// Sharing one parameter set between them looks like tidying and silently
// breaks whichever module does not get its own name -- which is a way of
// refusing a tree that is written correctly.
func TestTheTwoModulesKeepSaltsTwoSpellings(t *testing.T) {
	r := New()
	params := func(fn string) map[string]bool {
		t.Helper()
		sig, ok := r.Exec.Signatures().Lookup(fn)
		if !ok {
			if s, sok := r.States.Signatures().Lookup(fn); sok {
				sig = s
			} else {
				t.Fatalf("%s is not registered", fn)
			}
		}
		out := map[string]bool{}
		for _, p := range sig.Params {
			out[p.Name] = true
		}
		return out
	}

	for _, fn := range []string{"x509.create_private_key", "x509.private_key_managed"} {
		p := params(fn)
		for _, want := range []string{"algo", "keysize"} {
			if !p[want] {
				t.Errorf("%s has no %q; that is Salt's x509 spelling", fn, want)
			}
		}
		for _, unwanted := range []string{"bits", "curve", "algorithm"} {
			if p[unwanted] {
				t.Errorf("%s has %q, which is the tls module's spelling, not x509's", fn, unwanted)
			}
		}
	}

	for _, fn := range []string{"tls.create_ca", "tls.create_ca_signed_cert"} {
		p := params(fn)
		if !p["bits"] {
			t.Errorf("%s has no \"bits\"; that is what Salt's tls module takes", fn)
		}
		if p["keysize"] {
			t.Errorf("%s has \"keysize\", which Salt's tls module does not take", fn)
		}
	}
}

// And the tls spelling has to reach the key, not merely be accepted.
func TestTlsBitsReachesTheGeneratedKey(t *testing.T) {
	spec, err := tlsKeySpecFrom(value.MapOf("algorithm", "rsa", "bits", int64(3072)))
	if err != nil {
		t.Fatal(err)
	}
	if got := spec.describe(); got != "rsa 3072" {
		t.Errorf("tls bits 3072 produced %s", got)
	}
	// Salt's tls.create_ca default, and below the floor since 5.798.
	if _, err := tlsKeySpecFrom(value.MapOf("algorithm", "rsa", "bits", int64(2048))); err == nil {
		t.Error("tls bits 2048 was accepted")
	}
	// No curve named is P-384, and p256 named is refused by name.
	if spec, err := tlsKeySpecFrom(value.MapOf("algorithm", "ec")); err != nil || spec.describe() != "ec p384" {
		t.Errorf("tls ec with no curve produced %v, %v; want ec p384", spec.describe(), err)
	}
	if _, err := tlsKeySpecFrom(value.MapOf("algorithm", "ec", "curve", "p256")); err == nil ||
		!strings.Contains(err.Error(), "does not generate P-256") {
		t.Errorf("tls curve p256 was not refused by name: %v", err)
	}
	spec, err = tlsKeySpecFrom(value.MapOf("algorithm", "ec", "curve", "p384"))
	if err != nil {
		t.Fatal(err)
	}
	if got := spec.describe(); got != "ec p384" {
		t.Errorf("tls curve p384 produced %s", got)
	}
}

// A certificate that exists, matches its key, is outside the renewal window
// and was signed by the right CA was "already in place" whatever the state
// asked it to say. A tree that added a name to subject_alt_names saw nothing
// happen until the certificate came up for renewal, two months later for a
// 90-day certificate. Now the requested names and usages are compared too.
// DIVERGENCE 5.249.
func TestCertificateManagedReissuesWhenWhatItAsksForChanges(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before []any
		after  []any
		reason string
	}{
		{"an address added to the names",
			[]any{"subject_alt_names", []any{"DNS:mail.example"}},
			[]any{"subject_alt_names", []any{"DNS:mail.example", "IP:10.1.2.3"}},
			"subject alternative names"},
		{"the common name",
			[]any{"CN", "old.example"},
			[]any{"CN", "new.example"},
			"subject"},
		{"an extended key usage added",
			[]any{"ext_key_usage", []any{"serverAuth"}},
			[]any{"ext_key_usage", []any{"serverAuth", "clientAuth"}},
			"extended key usage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := New()
			dir := t.TempDir()
			key := filepath.Join(dir, "key.pem")
			cert := filepath.Join(dir, "cert.pem")
			args := func(extra []any) *value.Map {
				m := value.MapOf("name", cert, "private_key", key, "CN", "x.example",
					"days_valid", int64(90), "days_remaining", int64(30))
				for i := 0; i+1 < len(extra); i += 2 {
					m.Set(extra[i].(string), extra[i+1])
				}
				return m
			}
			r.States.Call(newCtx(false), "x509.private_key_managed", value.MapOf("name", key, "algo", "ec"))
			if res, _ := r.States.Call(newCtx(false), "x509.certificate_managed", args(tc.before)); !res.HasChanges() {
				t.Fatalf("the first run did not issue: %+v", res)
			}

			// Unchanged arguments: nothing, as before.
			if res, _ := r.States.Call(newCtx(false), "x509.certificate_managed", args(tc.before)); res.HasChanges() {
				t.Fatalf("unchanged arguments reissued: %s", res.Comment)
			}

			// Test mode says it would reissue, and why.
			res, _ := r.States.Call(newCtx(true), "x509.certificate_managed", args(tc.after))
			if res.Result != nil || !strings.Contains(res.Comment, tc.reason) {
				t.Fatalf("test mode on a changed request: %+v", res)
			}

			res, _ = r.States.Call(newCtx(false), "x509.certificate_managed", args(tc.after))
			if !res.HasChanges() || !strings.Contains(res.Comment, tc.reason) {
				t.Fatalf("a changed request was not reissued, or not said: %+v", res)
			}

			// And it converges: the new certificate is what was asked for.
			before, _ := os.ReadFile(cert)
			if res, _ := r.States.Call(newCtx(false), "x509.certificate_managed", args(tc.after)); res.HasChanges() {
				t.Errorf("the reissued certificate does not satisfy its own arguments, so the state "+
					"would reissue on every run: %s", res.Comment)
			}
			if after, _ := os.ReadFile(cert); string(before) != string(after) {
				t.Error("the converged run rewrote the certificate")
			}
		})
	}
}

// Salt's single-string spellings reach the template by another path than
// the list arguments, so a certificate written from them has to compare
// equal to them too, or a tree carried over from Salt would reissue its
// certificate on every highstate.
func TestCertificateManagedWithSaltsStringFormsConverges(t *testing.T) {
	r := New()
	dir := t.TempDir()
	key := filepath.Join(dir, "key.pem")
	cert := filepath.Join(dir, "cert.pem")
	args := func() *value.Map {
		return value.MapOf("name", cert, "private_key", key, "CN", "web.example",
			"subjectAltName", "DNS:web.example, IP:10.1.2.3, email:ops@example.com",
			"keyUsage", "critical, digitalSignature, keyEncipherment",
			"extendedKeyUsage", "serverAuth, clientAuth",
			"days_valid", int64(90), "days_remaining", int64(30))
	}
	r.States.Call(newCtx(false), "x509.private_key_managed", value.MapOf("name", key, "algo", "ec"))
	if res, _ := r.States.Call(newCtx(false), "x509.certificate_managed", args()); !res.HasChanges() {
		t.Fatalf("the first run did not issue: %+v", res)
	}
	if res, _ := r.States.Call(newCtx(false), "x509.certificate_managed", args()); res.HasChanges() {
		t.Errorf("a certificate from Salt's string forms is reissued on the next run: %s", res.Comment)
	}

	// A CA with Salt's basicConstraints converges as well.
	caKey := filepath.Join(dir, "ca.key")
	caCert := filepath.Join(dir, "ca.crt")
	caArgs := func() *value.Map {
		return value.MapOf("name", caCert, "private_key", caKey, "CN", "a CA",
			"basicConstraints", "critical, CA:true, pathlen:1", "days_valid", int64(365))
	}
	r.States.Call(newCtx(false), "x509.private_key_managed", value.MapOf("name", caKey, "algo", "ec"))
	r.States.Call(newCtx(false), "x509.certificate_managed", caArgs())
	if res, _ := r.States.Call(newCtx(false), "x509.certificate_managed", caArgs()); res.HasChanges() {
		t.Errorf("a CA from basicConstraints is reissued on the next run: %s", res.Comment)
	}
}

// **An RSA key signs over SHA-384**, a certificate and a request alike,
// and every other key over the hash its curve takes. Go's choice for RSA
// is SHA-256, as is Salt's `digest` default, and until DIVERGENCE 5.798
// this module took it: an RSA CA's certificates were SHA-256 while a
// P-384 CA's were SHA-384. Read back from the DER Go wrote, so the test
// is of what a verifier sees.
func TestEachKeySignsOverItsProfileHash(t *testing.T) {
	r := New()
	dir := t.TempDir()
	for _, tc := range []struct {
		args *value.Map
		want x509.SignatureAlgorithm
	}{
		{value.MapOf("algo", "rsa", "keysize", int64(3072)), x509.SHA384WithRSA},
		{value.MapOf("algo", "rsa"), x509.SHA384WithRSA},
		{value.MapOf("algo", "ec"), x509.ECDSAWithSHA384},
		{value.MapOf("algo", "ec", "keysize", int64(521)), x509.ECDSAWithSHA512},
		{value.MapOf("algo", "ed25519"), x509.PureEd25519},
	} {
		key := filepath.Join(dir, tc.want.String()+".key")
		tc.args.Set("path", key)
		x509Call(t, r, "x509.create_private_key", tc.args)

		certPEM := x509Call(t, r, "x509.create_certificate",
			value.MapOf("signing_private_key", key, "CN", "self")).(string)
		cert, err := loadCertificate(certPEM)
		if err != nil {
			t.Fatal(err)
		}
		if cert.SignatureAlgorithm != tc.want {
			t.Errorf("%v: the certificate is signed with %v, want %v", tc.args.StringKeys(), cert.SignatureAlgorithm, tc.want)
		}

		csrPEM := x509Call(t, r, "x509.create_csr", value.MapOf("private_key", key, "CN", "req")).(string)
		block, _ := pem.Decode([]byte(csrPEM))
		if block == nil {
			t.Fatalf("no PEM in %q", csrPEM)
		}
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if csr.SignatureAlgorithm != tc.want {
			t.Errorf("%v: the request is signed with %v, want %v", tc.args.StringKeys(), csr.SignatureAlgorithm, tc.want)
		}
		if err := csr.CheckSignature(); err != nil {
			t.Errorf("%v: the request does not verify: %v", tc.args.StringKeys(), err)
		}
	}
}

// An existing P-256 CA key still signs: only making a P-256 key is
// refused. A tree whose CA predates the change keeps issuing until it
// moves its CA, and its certificates take the hash P-256 takes.
func TestAnExistingP256KeyStillSigns(t *testing.T) {
	r := New()
	path := filepath.Join(t.TempDir(), "old-ca.key")
	old, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemText, err := encodePrivateKey(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pemText, 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := loadCertificate(x509Call(t, r, "x509.create_certificate",
		value.MapOf("signing_private_key", path, "CN", "old", "ca", true)).(string))
	if err != nil {
		t.Fatal(err)
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Errorf("an existing P-256 key signed with %v", cert.SignatureAlgorithm)
	}
}
