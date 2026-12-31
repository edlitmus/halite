package pki

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func testCA(t *testing.T) *CA {
	t.Helper()
	ca, err := NewCA(ECDSAP384, "halostat test CA", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestIssueAndVerifyANodeCertificate(t *testing.T) {
	ca := testCA(t)
	key, err := GenerateKey(ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := NewNodeCSR(key, "web1.example")
	if err != nil {
		t.Fatal(err)
	}
	csr, err := DecodeCSR(EncodeCSR(csrDER))
	if err != nil {
		t.Fatal(err)
	}

	der, err := ca.IssueNode(csr, "web1.example", 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := DecodeCert(EncodeCert(der))
	if err != nil {
		t.Fatal(err)
	}

	// The identity lives in the URI SAN, and only there.
	id, err := NodeIDFromCert(cert)
	if err != nil {
		t.Fatal(err)
	}
	if id != "web1.example" {
		t.Errorf("identity = %q", id)
	}

	// It chains to the CA and is good for client authentication.
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Errorf("the certificate should chain to its CA: %v", err)
	}
}

// A request cannot ask for an identity by putting one in the CSR. That
// mistake turns an enrollment system into an identity free-for-all: the
// operator accepts "web1" and the node has asked to be "hub".
func TestTheRequestCannotChooseItsOwnIdentity(t *testing.T) {
	ca := testCA(t)
	key, _ := GenerateKey(ECDSAP384)
	csrDER, _ := NewNodeCSR(key, "attacker-chosen")
	csr, err := DecodeCSR(EncodeCSR(csrDER))
	if err != nil {
		t.Fatal(err)
	}

	der, err := ca.IssueNode(csr, "what-the-hub-decided", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := DecodeCert(EncodeCert(der))
	id, err := NodeIDFromCert(cert)
	if err != nil {
		t.Fatal(err)
	}
	if id != "what-the-hub-decided" {
		t.Errorf("the issued identity is %q; the CSR asked for another and got it", id)
	}
	if cert.Subject.CommonName != "what-the-hub-decided" {
		t.Errorf("the common name is %q", cert.Subject.CommonName)
	}
	if len(cert.URIs) != 1 {
		t.Errorf("the certificate carries %d URIs; one identity means one", len(cert.URIs))
	}
}

// A certificate with no URI SAN has no identity here, whatever its
// common name says. Falling back to the common name would mean a
// certificate could carry two identities and the checker picks one.
func TestACommonNameIsNotAnIdentity(t *testing.T) {
	cert := &x509.Certificate{}
	cert.Subject.CommonName = "web1.example"
	if _, err := NodeIDFromCert(cert); err == nil {
		t.Error("a common name alone should not be read as an identity")
	} else if !strings.Contains(err.Error(), "halite://node/") {
		t.Errorf("the error should say where the identity lives: %v", err)
	}
}

// A request whose signature does not verify proves nothing about who
// holds the key, and the proof is the whole point of the request.
func TestAnUnsignedRequestIsRefused(t *testing.T) {
	key, _ := GenerateKey(ECDSAP384)
	csrDER, _ := NewNodeCSR(key, "web1")
	pemBytes := EncodeCSR(csrDER)

	// Corrupt the signature by flipping a byte near the end, which is
	// where it lives.
	broken := append([]byte{}, csrDER...)
	broken[len(broken)-1] ^= 0xff
	if _, err := DecodeCSR(EncodeCSR(broken)); err == nil {
		t.Error("a request with a broken signature should be refused")
	}
	if _, err := DecodeCSR(pemBytes); err != nil {
		t.Errorf("the intact request should still verify: %v", err)
	}
}

// The fingerprint is of the public key, not of the request: the request
// is rebuilt on every retry and its bytes change while the key stays the
// same, and a fingerprint that changes when nothing changed is one
// nobody checks.
func TestFingerprintFollowsTheKeyNotTheRequest(t *testing.T) {
	key, _ := GenerateKey(ECDSAP384)
	first, _ := NewNodeCSR(key, "web1")
	second, _ := NewNodeCSR(key, "web1")

	a, err := fingerprintOf(t, first)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := fingerprintOf(t, second)
	if a != b {
		t.Errorf("two requests for one key fingerprinted differently:\n  %s\n  %s", a, b)
	}
	if strings.Count(a, ":") != 31 {
		t.Errorf("a fingerprint should be 32 colon-separated pairs, for reading aloud: %s", a)
	}

	other, _ := GenerateKey(ECDSAP384)
	otherCSR, _ := NewNodeCSR(other, "web1")
	c, _ := fingerprintOf(t, otherCSR)
	if c == a {
		t.Error("two different keys fingerprinted the same")
	}
}

func fingerprintOf(t *testing.T, csrDER []byte) (string, error) {
	t.Helper()
	csr, err := DecodeCSR(EncodeCSR(csrDER))
	if err != nil {
		return "", err
	}
	return FingerprintCSR(csr)
}

func TestKeyAlgorithmNames(t *testing.T) {
	for name, want := range map[string]KeyAlgorithm{
		// The default, unnamed or named only "ecdsa", is P-384 (5.724).
		"": ECDSAP384, "ecdsa": ECDSAP384, "p384": ECDSAP384, "ECDSA-P384": ECDSAP384,
	} {
		got, err := ParseKeyAlgorithm(name)
		if err != nil || got != want {
			t.Errorf("%q = %v, %v; want %v", name, got, err, want)
		}
	}
	// P-256 is no longer issued (5.789), and asking for it is refused
	// rather than answered with P-384: a configuration that names P-256
	// was written by somebody who wanted it. The refusal names the way
	// off a P-256 estate, which is the thing the operator needs next.
	for _, name := range []string{"p256", "ecdsa-p256", "ECDSA-P256"} {
		if got, err := ParseKeyAlgorithm(name); err == nil {
			t.Errorf("%q = %v; P-256 should be refused", name, got)
		} else if !strings.Contains(err.Error(), "rotate-ca") {
			t.Errorf("%q: the refusal should name `keys rotate-ca`: %v", name, err)
		}
	}
	// The hub's PKI issues ECDSA only (5.722); asking for Ed25519 should
	// say so rather than quietly give ECDSA.
	if _, err := ParseKeyAlgorithm("ed25519"); err == nil {
		t.Error("an algorithm this build does not issue should be refused by name")
	}
}

// An address is an IP SAN and a name is a DNS SAN. Issuing a
// certificate that put "127.0.0.1" in the DNS list produced one that
// verified for nothing, and the tests did not see it because they all
// dialled by name.
func TestAHubCertificateCoversAddressesAndNames(t *testing.T) {
	ca, err := NewCA(ECDSAP384, "test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, err := GenerateKey(ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.IssueHub(key, []string{"hub.example", "127.0.0.1", "::1", "localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"hub.example", "localhost", "127.0.0.1", "::1"} {
		if err := cert.VerifyHostname(name); err != nil {
			t.Errorf("the hub certificate does not cover %s: %v", name, err)
		}
	}
	if err := cert.VerifyHostname("elsewhere.example"); err == nil {
		t.Error("the hub certificate covers a name it was not issued for")
	}
	if len(cert.IPAddresses) != 2 {
		t.Errorf("%d IP SANs, want 2", len(cert.IPAddresses))
	}
}

// An operator copies a fingerprint from wherever it is written down.
// `keys fingerprint` prints colon-separated pairs; a configuration file
// or a ticket may carry bare hex or a `sha256:` prefix, and all three
// are the same digest.
func TestAFingerprintIsRecognisedInEverySpelling(t *testing.T) {
	ca, err := NewCA(ECDSAP384, "test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	spaced, err := FingerprintCert(ca.Cert)
	if err != nil {
		t.Fatal(err)
	}
	bare := strings.ReplaceAll(spaced, ":", "")
	for _, spelling := range []string{spaced, bare, "sha256:" + bare, strings.ToUpper(spaced), " " + spaced + "\n"} {
		if !FingerprintEqual(spelling, spaced) {
			t.Errorf("%q was not recognised as the same fingerprint", spelling)
		}
	}
	// Mutated by construction, not by replacing a character that may
	// not be there: the CA key is fresh on every run, so a digest
	// without an "a" in it made this assertion pass for the wrong
	// reason.
	other := "0" + bare[1:]
	if other == bare {
		other = "1" + bare[1:]
	}
	if FingerprintEqual(spaced, other) {
		t.Error("two different digests compared equal")
	}
}

// What the default *generates*, not only what it parses to: the hub's CA,
// its certificate, operators and nodes all come from GenerateKey, and a
// default that parsed to P-384 while GenerateKey still fell through to
// P-256 would pass TestKeyAlgorithmNames and issue the old curve (5.724).
func TestTheDefaultKeyIsP384(t *testing.T) {
	alg, err := ParseKeyAlgorithm("")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []KeyAlgorithm{alg, ECDSAP384} {
		key, err := GenerateKey(a)
		if err != nil {
			t.Fatal(err)
		}
		got, err := AlgorithmOf(key)
		if err != nil {
			t.Fatal(err)
		}
		want := a
		if got != want {
			t.Errorf("GenerateKey(%s) made a %s key", a, got)
		}
	}
	if alg != ECDSAP384 {
		t.Errorf("the default is %s; want %s", alg, ECDSAP384)
	}
	// An algorithm nobody set reaches GenerateKey unparsed in tests and
	// library callers. Every production caller parses first, so this is
	// GenerateKey's own default, and it must be the same one. A first
	// version of this test missed it: swapping GenerateKey's branches back
	// changed nothing for the two named algorithms and passed.
	key, err := GenerateKey("")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := AlgorithmOf(key); got != ECDSAP384 {
		t.Errorf("GenerateKey(\"\") made a %s key; want %s", got, ECDSAP384)
	}
	// And nothing makes a P-256 key, by any name it used to have (5.789).
	for _, a := range []KeyAlgorithm{"ecdsa-p256", "p256"} {
		if key, err := GenerateKey(a); err == nil {
			t.Errorf("GenerateKey(%q) made a key (%T); it should be refused", a, key.Public())
		}
	}
}
