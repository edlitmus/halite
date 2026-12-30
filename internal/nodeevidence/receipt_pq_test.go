package nodeevidence

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// pqCAs is a hub's two CAs, as 5.804 gives it.
func pqCAs(t *testing.T) (ec, pq *pki.CA) {
	t.Helper()
	ec, err := pki.NewCA(pki.ECDSAP384, "halostat enrollment CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pq, err = pki.NewPQCA("halostat enrollment CA (ML-DSA-87)", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return ec, pq
}

// The rule for a fresh receipt (DIVERGENCE 5.805): the P-384 half always;
// the ML-DSA-87 half once the node trusts the hub's ML-DSA CA, and then
// it must verify; ignored, and filed, by a node not yet sent that CA.
func TestAFreshReceiptNeedsBothHalvesOnceTheNodeTrustsTheMLDSACA(t *testing.T) {
	ec, pq := pqCAs(t)
	other, err := pki.NewPQCA("somebody else's ML-DSA CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	received := ReceivedNow(time.Now())
	sign := func(pqKey *pki.CA, seq uint64) string {
		t.Helper()
		var key = pqKeyOf(pqKey)
		sig, err := SignReceipt(ec.Key, key, "web1.example", seq, someHash, received)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	hybrid := sign(pq, 7)
	p384 := sign(nil, 7)
	strangers := sign(other, 7)
	// The ML-DSA half of receipt 8 put on receipt 7: it verifies, over
	// another payload.
	moved := strings.Fields(p384)[0] + " " + strings.Fields(sign(pq, 8))[1]

	if n := len(strings.Fields(hybrid)); n != 2 {
		t.Fatalf("a receipt from a hub with both CAs has %d fields", n)
	}
	both := []*x509.Certificate{ec.Cert, pq.Cert}
	only := []*x509.Certificate{ec.Cert}
	cases := []struct {
		name string
		cas  []*x509.Certificate
		sig  string
		ok   bool
	}{
		{"hybrid, node holds both CAs", both, hybrid, true},
		{"hybrid, node not yet sent the ML-DSA CA", only, hybrid, true},
		{"P-384 only, node holds both CAs", both, p384, false},
		{"P-384 only, node holds the P-384 CA", only, p384, true},
		{"ML-DSA half from another CA", both, strangers, false},
		{"ML-DSA half of another receipt", both, moved, false},
		{"ML-DSA half of another receipt, unchecked without the CA", only, moved, true},
	}
	for _, c := range cases {
		err := VerifyReceiptFrom(c.cas, "web1.example", 7, someHash, received, c.sig)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok %v", c.name, err, c.ok)
		}
	}
	if err := VerifyReceiptFrom(both, "web1.example", 7, someHash, received, p384); !errors.Is(err, ErrNoPQHalf) {
		t.Errorf("a P-384-only receipt is refused with %v, not ErrNoPQHalf", err)
	}
	// The ML-DSA CA alone cannot check the first half.
	if err := VerifyReceiptFrom([]*x509.Certificate{pq.Cert}, "web1.example", 7, someHash, received, hybrid); err == nil {
		t.Error("a receipt verified against the ML-DSA CA alone: its P-384 half was not checked")
	}
}

// pqKeyOf returns the interface, not *mldsa.PrivateKey: a nil pointer in a
// crypto.Signer is not a nil Signer, and SignReceipt would sign with it.
func pqKeyOf(ca *pki.CA) crypto.Signer {
	if ca == nil {
		return nil
	}
	return ca.Key.(*mldsa.PrivateKey)
}

// A signature that is not one P-384 half and at most one ML-DSA-87 half
// is refused before anything is verified.
func TestAMalformedReceiptSignatureIsRefusedByShape(t *testing.T) {
	ec, pq := pqCAs(t)
	received := ReceivedNow(time.Now())
	hybrid, err := SignReceipt(ec.Key, pqKeyOf(pq), "web1.example", 7, someHash, received)
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(hybrid)
	small, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	payload, _ := ReceiptPayload("web1.example", 7, someHash, received)
	sig65, _ := small.Sign(nil, payload, nil)
	for name, sig := range map[string]string{
		"three fields":      hybrid + " " + f[1],
		"two P-384 halves":  f[0] + " " + f[0],
		"two ML-DSA halves": f[1] + " " + f[1],
		"no P-384 half":     f[1],
		"empty":             "",
		"an ML-DSA-65 half": f[0] + " " + base64.StdEncoding.EncodeToString(sig65),
		"not base64":        f[0] + " !!",
	} {
		if err := VerifyReceiptFrom([]*x509.Certificate{ec.Cert, pq.Cert}, "web1.example", 7, someHash, received, sig); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	// SignReceipt refuses a second key that is not ML-DSA-87.
	if _, err := SignReceipt(ec.Key, small, "web1.example", 7, someHash, received); err == nil {
		t.Error("SignReceipt signed a second half with an ML-DSA-65 key")
	}
}

// **The stored-receipt ratchet.** A chain keeps the P-384-only receipts a
// node filed before its hub had an ML-DSA CA, and they hold; once a
// receipt in the chain carried an ML-DSA half that verified, a later
// receipt with only a P-384 half is a break -- the hub signed every
// receipt after that one with both, so somebody able to forge P-384 made
// it.
func TestOnceAChainHoldsAHybridReceiptLaterOnesNeedOne(t *testing.T) {
	ec, pq := pqCAs(t)
	dir := t.TempDir()
	log, err := Open(dir, Options{NodeID: "web1.example"})
	if err != nil {
		t.Fatal(err)
	}
	var anchors []Anchor
	receipt := func(withPQ bool) uint64 {
		t.Helper()
		if err := log.Append(KindJobAccepted, map[string]string{"jid": "20261209T120000000001", "fun": "test.ping"}); err != nil {
			t.Fatal(err)
		}
		seq, hash := log.Head()
		received := ReceivedNow(time.Now())
		var key crypto.Signer
		if withPQ {
			key = pqKeyOf(pq)
		}
		sig, err := SignReceipt(ec.Key, key, "web1.example", seq, hash, received)
		if err != nil {
			t.Fatal(err)
		}
		anchors = append(anchors, Anchor{Seq: seq, Hash: hash, Received: received, Result: AnchorAccepted, Receipt: sig, Line: len(anchors) + 1})
		if err := log.Append(KindAnchorReceipt, map[string]string{
			ReceiptAnchoredSeq: strconv.FormatUint(seq, 10), ReceiptAnchoredHash: hash,
			ReceiptNode: "web1.example", ReceiptReceived: received, ReceiptSignature: sig,
		}); err != nil {
			t.Fatal(err)
		}
		at, _ := log.Head()
		return at
	}
	before := receipt(false) // the hub before its ML-DSA CA
	receipt(true)            // after
	forged := receipt(false) // a P-384-only receipt after a hybrid one
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	check, err := CheckAnchors(dir, "web1.example.jsonl", anchors, []*x509.Certificate{ec.Cert, pq.Cert})
	if err != nil {
		t.Fatal(err)
	}
	if check.Receipts != 3 {
		t.Fatalf("checked %d receipts, want 3", check.Receipts)
	}
	var broke []uint64
	for _, b := range check.Breaks {
		broke = append(broke, b.Seq)
		if b.Seq == forged && !strings.Contains(b.Reason, "an earlier receipt in this chain carried one") {
			t.Errorf("the break does not say why the half was required: %s", b.Reason)
		}
	}
	if len(broke) != 1 || broke[0] != forged {
		t.Fatalf("breaks at %v, want only the P-384-only receipt after the hybrid one (%d); the one before it (%d) holds",
			broke, forged, before)
	}

	// A node that has not been sent the ML-DSA CA checks the P-384 halves
	// alone, and all three hold.
	check, err = CheckAnchors(dir, "web1.example.jsonl", anchors, []*x509.Certificate{ec.Cert})
	if err != nil {
		t.Fatal(err)
	}
	if len(check.Breaks) != 0 {
		t.Errorf("without the ML-DSA CA: %+v", check.Breaks)
	}
}

// **The ML-DSA half, checked by OpenSSL** rather than by the code that
// made it: `pkeyutl -verify -rawin` over the payload, with the ML-DSA
// CA's public key, as an auditor holding ca.crt and nothing of halostat's
// would check it.
//
// Skipped where openssl has no ML-DSA-87, as jobsign's check is: 3.5 was
// the first to have it, and the CI runners' (Ubuntu 24.04's 3.0, the
// macOS image's) do not, so there this test reported a missing algorithm
// as a receipt that does not verify.
func TestTheReceiptMLDSAHalfVerifiesInOpenSSL(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not on this machine, so the foreign check cannot run here")
	}
	if out, err := exec.Command(openssl, "list", "-signature-algorithms").CombinedOutput(); err != nil ||
		!strings.Contains(string(out), "ML-DSA-87") {
		first, _, _ := strings.Cut(string(out), "\n")
		t.Skipf("this openssl has no ML-DSA-87, so the foreign check cannot run here: %s", first)
	}
	ec, pq := pqCAs(t)
	received := ReceivedNow(time.Now())
	sig, err := SignReceipt(ec.Key, pqKeyOf(pq), "web1.example", 7, someHash, received)
	if err != nil {
		t.Fatal(err)
	}
	half, _ := base64.StdEncoding.DecodeString(strings.Fields(sig)[1])
	payload, _ := ReceiptPayload("web1.example", 7, someHash, received)
	other, _ := ReceiptPayload("web1.example", 8, someHash, received)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	caPath := write("ca.crt", pki.EncodeCert(pq.Cert.Raw))
	sigPath := write("receipt.sig", half)
	pubPath := filepath.Join(dir, "ca.pub")
	if out, err := exec.Command(openssl, "x509", "-in", caPath, "-pubkey", "-noout", "-out", pubPath).CombinedOutput(); err != nil {
		t.Fatalf("openssl x509 -pubkey: %v: %s", err, out)
	}
	for name, c := range map[string]struct {
		data []byte
		ok   bool
	}{"its payload": {payload, true}, "another receipt's payload": {other, false}} {
		out, err := exec.Command(openssl, "pkeyutl", "-verify", "-pubin", "-inkey", pubPath, "-rawin",
			"-in", write("payload", c.data), "-sigfile", sigPath).CombinedOutput()
		if got := err == nil && strings.Contains(string(out), "Signature Verified Successfully"); got != c.ok {
			t.Errorf("openssl pkeyutl over %s: verified %v, want %v: %s", name, got, c.ok, out)
		}
	}
}
