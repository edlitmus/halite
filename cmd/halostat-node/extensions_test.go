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

	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/extension"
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
	if got, want := load("{}\n").extensionDir(), filepath.Join(config.DefaultNodeStateDir, "ext"); got != want {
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
// key beside it is still trusted. A malformed key is skipped too, since
// 5.792: TestAMalformedTrustKeyDoesNotStopTheNode.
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

// A trust line that does not parse at all -- a word missing, a key
// pasted with a character lost, a key truncated in the copy -- is skipped
// with a warning, and the node starts. It stopped the node until
// DIVERGENCE 5.792: openExtensions runs as the node starts, so a typo in
// one line took the node off the estate, where the highstate that
// corrects the line cannot reach it.
//
// The real program, run as an operator runs it, because the claim is
// that the node does not exit and cli.Fatalf is an os.Exit: an in-process
// call would take the test binary down with it rather than fail. The
// P-384 line beside the bad ones is still trusted; extensionLoadOptions,
// which syncExtensions also calls, is checked in-process for that.
func TestAMalformedTrustKeyDoesNotStopTheNode(t *testing.T) {
	current, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	line, err := extension.FormatTrustKey("current", &current.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	malformed := []string{
		"typo",                      // the key itself missing
		"typo not-base64!!",         // a character that is not base64
		line[:len(line)-8] + "AAAA", // a key cut short in the copy: base64, and not a key
	}
	dir := t.TempDir()
	body := "state_dir: " + filepath.Join(dir, "state") + "\n" +
		"cache_dir: " + filepath.Join(dir, "cache") + "\n" +
		"extension_trust_keys:\n"
	for _, l := range append(malformed, line) {
		body += "  - '" + l + "'\n"
	}
	cfg := writeConfig(t, dir, body)

	empty := t.TempDir()
	got := run(t, "call", "test.ping", "--out", "json", "--local",
		"--file-root", empty, "--pillar-root", empty, "--root", empty, "--config", cfg)
	if got.code != 0 || !strings.Contains(got.stdout, "true") {
		t.Fatalf("a node with a malformed extension trust key did not run test.ping: %+v", got)
	}
	if n := strings.Count(got.stderr, "an extension trust key was skipped"); n != len(malformed) {
		t.Errorf("%d skipped-key warnings, want one for each of the %d malformed lines:\n%s",
			n, len(malformed), got.stderr)
	}

	loaded, err := config.Load(config.Node, config.LoadOptions{Path: cfg})
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	n := &node{cfg: loaded, log: testLogger(t, &logged)}
	opts := n.extensionLoadOptions()
	if len(opts.TrustKeys) != 1 || opts.TrustKeys[0].Name != "current" {
		t.Errorf("the node trusts %+v, want only the well-formed P-384 key", opts.TrustKeys)
	}
}
