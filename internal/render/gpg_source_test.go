package render

import (
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/value"
)

// The gpg stage decrypts only the messages written in the file. A
// template stage before it puts the node's own grains into the value, so
// a node that set a grain to a message encrypted to the hub's key had it
// decrypted into its pillar (finding 86 of the 2026-12-10 audit,
// DIVERGENCE 5.922).
func TestGPGDecryptsOnlyWhatTheFileItselfHolds(t *testing.T) {
	home, recipient := gpgKeyring(t)
	mine := gpgEncrypt(t, home, recipient, "this-files-secret")
	theirs := gpgEncrypt(t, home, recipient, "another-nodes-secret")
	indented := strings.ReplaceAll(strings.TrimRight(mine, "\n"), "\n", "\n  ")
	opts := func(grain string) Options {
		g := value.NewMap(1)
		g.Set("evil", grain)
		return Options{File: "secrets.sls", GPG: GPGOptions{Home: home}, Grains: g}
	}

	own := "#!jinja|yaml|gpg\npassword: |\n  " + indented + "\n"
	res, err := Render([]byte(own), opts("harmless"))
	if err != nil {
		t.Fatalf("a message written in the file: %v", err)
	}
	if got, _ := res.Value.(*value.Map).Get("password"); got != "this-files-secret" {
		t.Errorf("password = %#v, want the plaintext", got)
	}

	planted := "#!jinja|yaml|gpg\nstolen: {{ grains['evil'] | json }}\n"
	res, err = Render([]byte(planted), opts(theirs))
	if err == nil {
		t.Fatalf("a grain's message was decrypted: %#v", res.Value)
	}
	if strings.Contains(err.Error(), "another-nodes-secret") || !strings.Contains(err.Error(), "not written in this file") {
		t.Errorf("the refusal: %v", err)
	}
}
