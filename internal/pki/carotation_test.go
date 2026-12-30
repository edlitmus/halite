package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"os"
	"strings"
	"testing"
	"time"
)

// newHubCA is a hub's PKI directory with a P-256 CA in it, as every hub
// made before item 4 of the crypto profile has.
func newHubCA(t *testing.T) (Files, *CA) {
	t.Helper()
	f := Files{Dir: t.TempDir()}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.WriteKey(CAKeyFile, key); err != nil {
		t.Fatal(err)
	}
	// Finished over the P-256 key, as a hub finds a CA key without its
	// certificate: the one way left to make a P-256 CA (5.789).
	ca, err := f.CreateCA(ECDSAP384, "halostat enrollment CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return f, ca
}

func mustSet(t *testing.T, f Files) *CASet {
	t.Helper()
	set, err := f.LoadCASet(nil)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// The whole of a rotation, phase by phase, as the files say it: what the
// hub trusts, what it issues from, and what a revocation list can be
// signed by.
func TestARotationMovesTheIssuerOnlyAtSwitch(t *testing.T) {
	f, old := newHubCA(t)
	now := time.Now()

	r, next, err := f.BeginRotation(ECDSAP384, "halostat enrollment CA 2", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if r.Phase != RotationTrust {
		t.Fatalf("phase after begin = %q", r.Phase)
	}
	set := mustSet(t, f)
	if !set.Issuer.Cert.Equal(old.Cert) {
		t.Errorf("after begin the hub issues from %s, not the old CA", set.Issuer.Cert.Subject.CommonName)
	}
	if len(set.Trusted) != 2 || !sameSet(set.Trusted, []*x509.Certificate{old.Cert, next.Cert}) {
		t.Errorf("after begin ca.crt holds %s, not both CAs", Names(set.Trusted))
	}
	if len(set.Signers) != 2 {
		t.Errorf("after begin the hub can sign for %d CAs, not 2", len(set.Signers))
	}
	if set.Rotation == nil || set.Rotation.Phase != RotationTrust {
		t.Errorf("after begin the rotation reads as %+v", set.Rotation)
	}

	if _, err := f.SwitchRotation(now); err != nil {
		t.Fatal(err)
	}
	set = mustSet(t, f)
	if !set.Issuer.Cert.Equal(next.Cert) {
		t.Errorf("after switch the hub issues from %s, not the new CA", set.Issuer.Cert.Subject.CommonName)
	}
	if !set.Trusted[0].Equal(next.Cert) || len(set.Trusted) != 2 {
		t.Errorf("after switch ca.crt is %s, not the new CA first and the old still trusted", Names(set.Trusted))
	}
	if len(set.Signers) != 2 || set.SignerOf(old.Cert) == nil {
		t.Errorf("after switch the old CA cannot sign its own revocation list: signers %d", len(set.Signers))
	}
	if f.Exists(CANextKeyFile) || f.Exists(CANextCertFile) {
		t.Error("after switch the next CA's files are still there")
	}
	if err := f.AbortRotation(); err == nil {
		t.Error("abort after switch was allowed")
	}

	if err := f.FinishRotation(); err != nil {
		t.Fatal(err)
	}
	set = mustSet(t, f)
	if len(set.Trusted) != 1 || !set.Trusted[0].Equal(next.Cert) || !set.Issuer.Cert.Equal(next.Cert) {
		t.Errorf("after finish ca.crt is %s, not the new CA alone", Names(set.Trusted))
	}
	if set.Rotation != nil || f.Exists(CAPrevKeyFile) {
		t.Errorf("after finish the rotation (%+v) or the old key (%v) is still there", set.Rotation, f.Exists(CAPrevKeyFile))
	}
	retired, err := f.ReadRetiredCAs()
	if err != nil || len(retired) != 1 || !retired[0].Equal(old.Cert) {
		t.Errorf("after finish ca-retired.crt holds %d CAs (%v), not the old one", len(retired), err)
	}
}

// switch writes the old key aside and then the new key over ca.key. Run
// again after an interruption between that and the phase being recorded,
// it must not copy ca.key -- the new key by then -- over the old one:
// that would lose the old CA's key while every node still trusts it.
func TestASwitchRunTwiceKeepsTheOldKey(t *testing.T) {
	f, old := newHubCA(t)
	now := time.Now()
	_, next, err := f.BeginRotation(ECDSAP384, "halostat enrollment CA 2", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	// The interrupted switch: the old key aside, the new key in place,
	// and nothing else.
	if err := f.WriteKey(CAPrevKeyFile, old.Key); err != nil {
		t.Fatal(err)
	}
	if err := f.replaceCAKey(next.Key); err != nil {
		t.Fatal(err)
	}
	// The hub, meanwhile, issues from the key it holds.
	if set := mustSet(t, f); !set.Issuer.Cert.Equal(next.Cert) {
		t.Errorf("with ca.key replaced the hub issues from %s", set.Issuer.Cert.Subject.CommonName)
	}
	if _, err := f.SwitchRotation(now); err != nil {
		t.Fatal(err)
	}
	prev, err := f.ReadKey(CAPrevKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if !keyMatches(old.Cert, prev) {
		t.Fatal("a second switch replaced ca-prev.key with the new CA's key: the old CA's key is gone")
	}
}

func TestAbortBeforeSwitchPutsTheOneCABack(t *testing.T) {
	f, old := newHubCA(t)
	if _, _, err := f.BeginRotation(ECDSAP384, "halostat enrollment CA 2", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.AbortRotation(); err != nil {
		t.Fatal(err)
	}
	set := mustSet(t, f)
	if len(set.Trusted) != 1 || !set.Trusted[0].Equal(old.Cert) || set.Rotation != nil || len(set.Signers) != 1 {
		t.Errorf("after abort: trusted %s, rotation %+v, signers %d", Names(set.Trusted), set.Rotation, len(set.Signers))
	}
	for _, name := range []string{CANextKeyFile, CANextCertFile, CARotationFile} {
		if f.Exists(name) {
			t.Errorf("after abort %s is still there", name)
		}
	}
	if err := f.AbortRotation(); err == nil {
		t.Error("a second abort, with nothing to abort, succeeded")
	}
}

func TestBeginRefusesWhatItWouldWriteOver(t *testing.T) {
	f, _ := newHubCA(t)
	if _, _, err := f.BeginRotation(ECDSAP384, "two", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.BeginRotation(ECDSAP384, "three", time.Hour, time.Now()); err == nil ||
		!strings.Contains(err.Error(), "already in progress") {
		t.Errorf("a second begin = %v", err)
	}
	// A begin interrupted before the phase was recorded leaves a key and
	// nothing naming it. Begin again would write over it; it refuses.
	if err := os.Remove(f.Path(CARotationFile)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.BeginRotation(ECDSAP384, "three", time.Hour, time.Now()); err == nil ||
		!strings.Contains(err.Error(), "abort") {
		t.Errorf("begin over a leftover ca-next.key = %v", err)
	}
	if err := f.AbortRotation(); err != nil {
		t.Errorf("abort of a begin that left only files: %v", err)
	}
}

// A ca.crt that holds no certificate for ca.key is refused by name, rather
// than the hub issuing from whichever came first.
func TestLoadCASetRefusesABundleWithoutTheIssuer(t *testing.T) {
	f, _ := newHubCA(t)
	other, err := NewCA(ECDSAP384, "someone else", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.WriteCert(CACertFile, other.Cert.Raw); err != nil {
		t.Fatal(err)
	}
	if _, err := f.LoadCASet(nil); err == nil || !strings.Contains(err.Error(), "cannot tell which CA it issues from") {
		t.Errorf("LoadCASet = %v", err)
	}
}

// A ca.crt that already holds the ML-DSA-87 CA, as one a node's bundle
// was written over did (#997), must not send it twice (#1037).
func TestBundleSendsTheMLDSACAOnceWhateverCACrtHolds(t *testing.T) {
	f, _ := newHubCA(t)
	if _, _, err := f.EnsurePQCA("pq CA", time.Hour); err != nil {
		t.Fatal(err)
	}
	set := mustSet(t, f)
	if set.PQ == nil {
		t.Fatal("this hub has no ML-DSA-87 CA, so there is nothing to duplicate")
	}
	if got := len(set.Bundle()); got != len(set.Trusted)+1 {
		t.Fatalf("a fresh hub's bundle has %d certificates, want %d", got, len(set.Trusted)+1)
	}
	set.Trusted = append(set.Trusted, set.PQ.Cert)
	count := 0
	for _, c := range set.Bundle() {
		if c.Equal(set.PQ.Cert) {
			count++
		}
	}
	if count != 1 {
		t.Errorf("the ML-DSA-87 CA is in the bundle %d times, want once", count)
	}
}

// A ca.crt holding the ML-DSA-87 CA, as a node's bundle written over the
// hub's left it in issue 997: the hub leaves that CA out of what it trusts,
// says so, sends it once, and can still begin a rotation, which it refused
// with "holds 2 CAs" while the CA counted as trusted (DIVERGENCE 5.864).
func TestACACrtHoldingTheMLDSACAIgnoresItAndCanStillRotate(t *testing.T) {
	f, _ := newHubCA(t)
	if _, _, err := f.EnsurePQCA("pq CA", time.Hour); err != nil {
		t.Fatal(err)
	}
	before := mustSet(t, f)
	written := append(append([]*x509.Certificate(nil), before.Trusted...), before.PQ.Cert)
	if err := os.WriteFile(f.Path(CACertFile), EncodeCerts(written), 0o644); err != nil {
		t.Fatal(err)
	}

	set := mustSet(t, f)

	if len(set.Trusted) != 1 || !set.Trusted[0].Equal(before.Trusted[0]) {
		t.Errorf("trusted is %s, want the classical CA alone", Names(set.Trusted))
	}
	if len(set.Ignored) != 1 || !set.Ignored[0].Equal(before.PQ.Cert) {
		t.Errorf("ignored is %s, want the ML-DSA-87 CA", Names(set.Ignored))
	}
	if got := len(set.Bundle()); got != 2 {
		t.Errorf("the bundle has %d certificates, want the classical CA and the ML-DSA-87 CA once each", got)
	}
	if _, _, err := f.BeginRotation(ECDSAP384, "halostat enrollment CA 2", time.Hour, time.Now()); err != nil {
		t.Errorf("a rotation could not begin: %v", err)
	}
}
