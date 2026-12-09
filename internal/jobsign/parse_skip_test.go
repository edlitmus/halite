package jobsign

import (
	"strings"
	"testing"
)

// ParseSignerKeys keeps what parses and reports the rest, in order and
// each with its own reason, so that the node can skip and warn about every
// unusable line of job_signer_keys and state_signer_keys (DIVERGENCE 5.793).
func TestParseSignerKeysKeepsWhatParsesAndReportsTheRest(t *testing.T) {
	key, err := GenerateKey("ecdsa-p384")
	if err != nil {
		t.Fatal(err)
	}
	good, err := FormatSignerKey("ops", &key.EC.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keys, skipped := ParseSignerKeys([]string{"typo", good, "typo not-base64!!", good[:len(good)-8] + "AAAA"})
	if len(keys) != 1 || keys[0].Name != "ops" {
		t.Errorf("kept %+v, want only the P-384 key", keys)
	}
	if len(skipped) != 3 {
		t.Fatalf("skipped %d lines, want 3: %v", len(skipped), skipped)
	}
	for i, want := range []string{`"typo"`, "not base64", "SubjectPublicKeyInfo"} {
		if !strings.Contains(skipped[i].Error(), want) {
			t.Errorf("skipped line %d says %q, want it to say %s", i, skipped[i], want)
		}
	}
}
