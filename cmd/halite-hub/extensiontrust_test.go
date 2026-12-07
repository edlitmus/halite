package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edlitmus/halite/internal/config"
	"github.com/edlitmus/halite/internal/extension"
	hlog "github.com/edlitmus/halite/internal/log"
)

// The hub's half of the node's TestARetiredTrustKeyIsSkippedNotFatal: an
// Ed25519 trust key left in hub.yaml after an upgrade past DIVERGENCE
// 5.791 is skipped with a warning, because a hub that would not start
// over it is an estate that has stopped, and the P-384 key beside it is
// still trusted.
func TestARetiredTrustKeyIsSkippedByTheHub(t *testing.T) {
	old, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	current, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	line, err := extension.FormatTrustKey("current", &current.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "hub.yaml")
	body := "extension_trust_keys:\n" +
		"  - 'old " + base64.StdEncoding.EncodeToString(old) + "'\n" +
		"  - '" + line + "'\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.Hub, config.LoadOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	logger, err := hlog.New(hlog.Options{Level: hlog.Info, Format: hlog.JSON, Stderr: &logged})
	if err != nil {
		t.Fatal(err)
	}
	h := &hubContext{cfg: cfg, log: logger}

	opts := h.extensionLoadOptions()
	if len(opts.TrustKeys) != 1 || opts.TrustKeys[0].Name != "current" {
		t.Fatalf("the hub trusts %+v, want only the P-384 key", opts.TrustKeys)
	}
	for _, want := range []string{"skipped", "old", "Ed25519"} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("the warning does not say %q: %s", want, logged.String())
		}
	}
}
