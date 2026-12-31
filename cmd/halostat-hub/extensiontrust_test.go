package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/extension"
	hlog "github.com/halostat/halostat/internal/log"
	"github.com/halostat/halostat/internal/metrics"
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

// A trust line that does not parse is skipped by the hub with a warning,
// as it is by the node (DIVERGENCE 5.792). It stopped the hub until
// then, at startup and in `extensions sync`, both of which read the
// lines through extensionLoadOptions.
//
// Run as `extensions sync` with a bundle really signed, because two
// things have to be shown and only a real bundle shows the second: that
// the hub carries on past the bad lines and still accepts what the good
// key signed, and that skipping fails closed -- a hub whose only line
// for the signing key is the mangled one refuses the bundle.
func TestAMalformedTrustKeyIsSkippedByTheHub(t *testing.T) {
	signer, build, tree := t.TempDir(), t.TempDir(), t.TempDir()
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(build, exeName()), self, 0o755); err != nil {
		t.Fatal(err)
	}
	got := run(t, "extensions", "key", "create", "release", "--root", signer)
	if got.code != 0 {
		t.Fatalf("key create: %+v", got)
	}
	match := regexp.MustCompile(`(?m)^  - '(release [A-Za-z0-9+/=]+)'$`).FindStringSubmatch(got.stdout)
	if match == nil {
		t.Fatalf("key create printed no extension_trust_keys line:\n%s", got.stdout)
	}
	release := match[1]
	got = run(t, "extensions", "sign", build, "--name", "hello", "--exe", exeName(),
		"--ext-version", "2.1.0", "--key", "release", "--root", signer, "--publish", tree)
	if got.code != 0 {
		t.Fatalf("sign: %+v", got)
	}
	root := regexp.MustCompile(`(?m)^root +([0-9a-f]{96})$`).FindStringSubmatch(got.stdout)
	if root == nil {
		t.Fatalf("sign printed no root:\n%s", got.stdout)
	}

	// The release key cut short in the copy: still base64, not a key.
	mangled := release[:len(release)-8] + "AAAA"
	sync := func(trusted ...string) result {
		hub := t.TempDir()
		config := filepath.Join(hub, "hub.yaml")
		body := fmt.Sprintf("pki_dir: %s\nstate_dir: %s\ncache_dir: %s\nfile_roots:\n  base: [%s]\n"+
			"extension_require_signature: true\nextension_pins:\n  hello:\n    version: 2.1.0\n    root: %s\n"+
			"extension_trust_keys:\n",
			filepath.Join(hub, "pki"), filepath.Join(hub, "state"), filepath.Join(hub, "cache"),
			tree, root[1])
		for _, line := range trusted {
			body += "  - '" + line + "'\n"
		}
		if err := os.WriteFile(config, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return run(t, "extensions", "sync", "--root", hub, "--config", config)
	}

	out := sync("typo", "typo not-base64!!", mangled, release)
	if !strings.Contains(out.stdout, "fetched   hello 2.1.0") {
		t.Errorf("a hub with malformed trust lines beside the signing key did not fetch the bundle: %+v", out)
	}
	if n := strings.Count(out.stderr, "an extension trust key was skipped"); n != 3 {
		t.Errorf("%d skipped-key warnings, want 3:\n%s", n, out.stderr)
	}

	out = sync(mangled)
	if !strings.Contains(out.stdout, "refused   hello 2.1.0") {
		t.Errorf("a hub whose only line for the signing key is mangled did not refuse the bundle: %+v", out)
	}
}

// halostat_hub_trust_keys_skipped is exported at 0 from the start, and set
// to the number of extension_trust_keys lines skipped when they are read.
func TestSkippedTrustKeysAreOnTheHubsGauge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.yaml")
	if err := os.WriteFile(path, []byte("extension_trust_keys:\n  - 'typo'\n  - 'typo not-base64!!'\n"), 0o644); err != nil {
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
	registry := metrics.NewRegistry()
	h.declareTrustKeysSkipped(registry)
	exposition := func() string {
		var b strings.Builder
		if err := registry.Write(&b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	if body := exposition(); !strings.Contains(body, `halostat_hub_trust_keys_skipped{setting="extension_trust_keys"} 0`) {
		t.Errorf("the gauge is not exported at 0 before the keys are read:\n%s", body)
	}
	h.extensionLoadOptions()
	if body := exposition(); !strings.Contains(body, `halostat_hub_trust_keys_skipped{setting="extension_trust_keys"} 2`) {
		t.Errorf("the gauge does not count the two skipped lines:\n%s", body)
	}
}
