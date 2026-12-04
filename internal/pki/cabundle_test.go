package pki

import (
	"bytes"
	"crypto/x509"
	"os"
	"strings"
	"testing"
	"time"
)

func twoCAs(t *testing.T) (*CA, *CA) {
	t.Helper()
	old, err := NewCA(ECDSAP256, "halite enrollment CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	next, err := NewCA(ECDSAP384, "halite enrollment CA G2", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return old, next
}

func bundle(cas ...*CA) []byte {
	var b bytes.Buffer
	for _, c := range cas {
		b.Write(EncodeCert(c.Cert.Raw))
	}
	return b.Bytes()
}

// DecodeCert read the first block of whatever it was given and ignored
// the rest, so a two-CA ca.crt would have been trusted as its first CA
// wherever it was read. It refuses a second block now, and DecodeCerts
// reads them all (DIVERGENCE 5.786).
func TestDecodeCertRefusesABundleAndDecodeCertsReadsIt(t *testing.T) {
	old, next := twoCAs(t)
	two := bundle(old, next)
	if _, err := DecodeCert(two); err == nil {
		t.Fatal("DecodeCert took a two-certificate bundle as one certificate")
	}
	certs, err := DecodeCerts(two)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 || !bytes.Equal(certs[0].Raw, old.Cert.Raw) || !bytes.Equal(certs[1].Raw, next.Cert.Raw) {
		t.Fatalf("DecodeCerts read %d certificates, not the two in order", len(certs))
	}
	if _, err := DecodeCert(bundle(old)); err != nil {
		t.Errorf("DecodeCert refused one certificate: %v", err)
	}
}

func TestDecodeCertsRefusesWhatIsNotOnlyCertificates(t *testing.T) {
	old, _ := twoCAs(t)
	keyPEM, err := EncodeKey(old.Key)
	if err != nil {
		t.Fatal(err)
	}
	var many []byte
	for range MaxCABundle + 1 {
		many = append(many, bundle(old)...)
	}
	refused := map[string][]byte{
		"a key beside the certificate":    append(bundle(old), keyPEM...),
		"text after the last certificate": append(bundle(old), []byte("trailing\n")...),
		"nothing":                         nil,
		"more than MaxCABundle":           many,
	}
	for name, data := range refused {
		if _, err := DecodeCerts(data); err == nil {
			t.Errorf("DecodeCerts accepted %s", name)
		}
	}
}

// The continuity rule, through a whole rotation: a bundle that holds a
// CA the node trusts is adopted, the old CA moves to ca-retired.crt when
// the hub drops it, and a bundle that shares nothing is refused and
// changes nothing.
func TestAdoptCABundleFollowsARotationAndRefusesAStranger(t *testing.T) {
	old, next := twoCAs(t)
	files := Files{Dir: t.TempDir()}
	if err := files.WriteCert(CACertFile, old.Cert.Raw); err != nil {
		t.Fatal(err)
	}
	trusted := func() []*x509.Certificate {
		t.Helper()
		cas, err := files.ReadCAs(CACertFile)
		if err != nil {
			t.Fatal(err)
		}
		return cas
	}

	// The hub begins a rotation: old and new together.
	changed, err := files.AdoptCABundle(bundle(old, next), trusted())
	if err != nil || !changed {
		t.Fatalf("the begin bundle: changed %v, %v", changed, err)
	}
	if got := trusted(); !SameCAs(got, []*x509.Certificate{old.Cert, next.Cert}) {
		t.Fatalf("after begin the node trusts %s", Names(got))
	}
	if files.Exists(CARetiredFile) {
		t.Fatal("nothing was dropped, and something was retired")
	}

	// The same bundle again changes nothing.
	if changed, err := files.AdoptCABundle(bundle(old, next), trusted()); err != nil || changed {
		t.Fatalf("the same bundle twice: changed %v, %v", changed, err)
	}

	// The hub finishes: the new CA alone. It continues the new one, so
	// it is adopted, and the old one is kept as retired.
	if changed, err := files.AdoptCABundle(bundle(next), trusted()); err != nil || !changed {
		t.Fatalf("the finish bundle: changed %v, %v", changed, err)
	}
	if got := trusted(); !SameCAs(got, []*x509.Certificate{next.Cert}) {
		t.Fatalf("after finish the node trusts %s", Names(got))
	}
	retired, err := files.ReadRetiredCAs()
	if err != nil {
		t.Fatal(err)
	}
	if !SameCAs(retired, []*x509.Certificate{old.Cert}) {
		t.Fatalf("after finish the retired CAs are %s, want the old one", Names(retired))
	}

	// A stranger: shares no CA with what the node trusts.
	stranger, err := NewCA(ECDSAP384, "somebody else's CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(files.Path(CACertFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files.AdoptCABundle(bundle(stranger), trusted()); err == nil {
		t.Fatal("a bundle sharing no CA with the node's was adopted")
	} else if !strings.Contains(err.Error(), "none of the CAs this node trusts") {
		t.Errorf("the refusal does not say why: %v", err)
	}
	after, err := os.ReadFile(files.Path(CACertFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("a refused bundle changed ca.crt")
	}
}

func TestAdoptCABundleRefusesWhatIsNotACAAndANodeThatTrustsNothing(t *testing.T) {
	old, _ := twoCAs(t)
	files := Files{Dir: t.TempDir()}
	if _, err := files.AdoptCABundle(bundle(old), nil); err == nil {
		t.Error("a node that trusts no CA adopted one from a hub")
	}
	key, err := GenerateKey(ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := old.IssueOperator(key, "alice", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	withLeaf := append(bundle(old), EncodeCert(leaf)...)
	if _, err := files.AdoptCABundle(withLeaf, []*x509.Certificate{old.Cert}); err == nil {
		t.Error("a bundle holding a leaf certificate was adopted as CAs")
	}
	if files.Exists(CACertFile) {
		t.Error("a refused bundle wrote ca.crt")
	}
}

// A node's hub_fingerprint names the CA it pinned at first contact. After
// a rotation that CA is in ca-retired.crt, and the pin is still held to
// it rather than refused.
func TestPinMatchesACARetiredByARotation(t *testing.T) {
	old, next := twoCAs(t)
	pin, err := FingerprintCert(old.Cert)
	if err != nil {
		t.Fatal(err)
	}
	current := []*x509.Certificate{next.Cert}
	if ok, err := PinMatches(pin, current); err != nil || ok {
		t.Fatalf("the old pin matched the new CA alone: %v, %v", ok, err)
	}
	if ok, err := PinMatches(pin, current, []*x509.Certificate{old.Cert}); err != nil || !ok {
		t.Fatalf("the old pin did not match the retired CA: %v, %v", ok, err)
	}
}
