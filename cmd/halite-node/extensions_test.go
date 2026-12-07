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
)

// --root moves the configuration root and what is written in terms of
// it; state_dir, and so the extension cache, is under /var and does not
// follow it (DIVERGENCE 5.143, `docs/configuration.md`). Issue 312 read
// the cache warning from a `--root <tmpdir>` run as a defect; this holds
// that it is the design, and that setting state_dir is how a run is
// isolated from the real cache.
func TestTheExtensionCacheDoesNotFollowRoot(t *testing.T) {
	root, state := t.TempDir(), t.TempDir()
	load := func(extra string) *node {
		path := filepath.Join(t.TempDir(), "node.yaml")
		if err := os.WriteFile(path, []byte(extra), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(config.Node, config.LoadOptions{Path: path, Root: root})
		if err != nil {
			t.Fatal(err)
		}
		return &node{cfg: cfg}
	}
	if got, want := load("{}\n").extensionDir(), filepath.Join(config.DefaultStateDir, "ext"); got != want {
		t.Errorf("extensionDir() under --root %s = %q, want %q: --root must not relocate it", root, got, want)
	}
	if got, want := load("state_dir: "+state+"\n").extensionDir(), filepath.Join(state, "ext"); got != want {
		t.Errorf("extensionDir() with state_dir = %q, want %q", got, want)
	}
}

// A node upgraded past DIVERGENCE 5.791 with an Ed25519 trust key still
// in its configuration -- which is every node that trusted an extension
// before -- skips that key with a warning and starts. extensionLoadOptions
// runs as the node starts (openExtensions), and a node that stopped there
// is one the highstate that removes the line can never reach. The P-384
// key beside it is still trusted. A malformed key is fatal, as it was.
func TestARetiredTrustKeyIsSkippedNotFatal(t *testing.T) {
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
	path := filepath.Join(t.TempDir(), "node.yaml")
	body := "extension_trust_keys:\n" +
		"  - 'old " + base64.StdEncoding.EncodeToString(old) + "'\n" +
		"  - '" + line + "'\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.Node, config.LoadOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	n := &node{cfg: cfg, log: testLogger(t, &logged)}

	opts := n.extensionLoadOptions()
	if len(opts.TrustKeys) != 1 || opts.TrustKeys[0].Name != "current" {
		t.Fatalf("the node trusts %+v, want only the P-384 key", opts.TrustKeys)
	}
	for _, want := range []string{"skipped", "old", "Ed25519"} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("the warning does not say %q: %s", want, logged.String())
		}
	}
}
