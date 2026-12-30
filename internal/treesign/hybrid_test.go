package treesign

import (
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/jobsign"
)

func hybridTreeSigner(t *testing.T, name string) (*jobsign.PrivateKey, []jobsign.SignerKey, []jobsign.SignerKey) {
	t.Helper()
	k, err := jobsign.GenerateKey("")
	if err != nil {
		t.Fatal(err)
	}
	lines, err := jobsign.FormatSignerKeys(name, k)
	if err != nil {
		t.Fatal(err)
	}
	keys, skipped := jobsign.ParseSignerKeys(lines)
	if len(skipped) != 0 || len(keys) != 2 {
		t.Fatalf("%d keys, skipped %v", len(keys), skipped)
	}
	return k, keys, keys[:1]
}

// **A hybrid key signs a manifest in two lines, and a node checks both
// once it trusts the ML-DSA key** (DIVERGENCE 5.801): a P-384 line alone
// is refused then, and accepted by a node that trusts only P-384.
func TestAHybridTreeSignatureIsTwoLinesAndBothAreChecked(t *testing.T) {
	raw := sampleManifest(t)
	k, both, p384 := hybridTreeSigner(t, "ci")
	sig, err := SignatureLines(k, raw)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(sig, "\n")
	if len(lines) != 2 {
		t.Fatalf("a hybrid key wrote %d lines; want 2", len(lines))
	}
	for name, trusted := range map[string][]jobsign.SignerKey{"both": both, "p384 only": p384} {
		if signer, err := Verify(trusted, raw, []byte(sig+"\n")); err != nil || signer != "ci" {
			t.Errorf("%s: %q, %v", name, signer, err)
		}
	}
	if _, err := Verify(both, raw, []byte(lines[0]+"\n")); err == nil ||
		!strings.Contains(err.Error(), "only a P-384 half") {
		t.Errorf("a P-384 line alone on a node that trusts an ML-DSA key: %v", err)
	}
	// The ML-DSA line covers the manifest: one flipped byte, with a
	// P-384 line made for the flipped bytes, is refused.
	flipped := append([]byte{}, raw...)
	flipped[len(flipped)-3] ^= 1
	forged, _ := SignatureLines(&jobsign.PrivateKey{EC: k.EC}, flipped)
	if _, err := Verify(both, flipped, []byte(forged+"\n"+lines[1]+"\n")); err == nil {
		t.Error("an ML-DSA line for one manifest verified on another")
	}
}

// **The signature file still holds MaxSignatures lines when every one is
// ML-DSA-87.** It held two at the old 16 KiB cap, so the room for "M of
// N" that the package comment promises had gone with the first
// post-quantum signer.
func TestTheSignatureCapHoldsSixteenMLDSALines(t *testing.T) {
	raw := sampleManifest(t)
	k, both, _ := hybridTreeSigner(t, "ci")
	sig, _ := SignatureLines(k, raw)
	lines := strings.Split(sig, "\n")
	file := lines[0] + "\n" + strings.Repeat(lines[1]+"\n", MaxSignatures-1)
	if len(file) > MaxSignatureBytes {
		t.Fatalf("%d lines are %d bytes, over the %d cap", MaxSignatures, len(file), MaxSignatureBytes)
	}
	if _, err := Verify(both, raw, []byte(file)); err != nil {
		t.Fatalf("a file of %d lines, %d bytes: %v", MaxSignatures, len(file), err)
	}
}
