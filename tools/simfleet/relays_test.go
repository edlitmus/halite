package main

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edlitmus/halite/internal/pki"
)

// chainsTo says whether the certificate at path was issued by ca.
func chainsTo(t *testing.T, path string, ca *x509.Certificate) bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := pki.DecodeCert(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cert.CheckSignatureFrom(ca) == nil
}

func readText(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// setup-relays lays out the topology a relay run needs, and every piece
// of it is what the hub reads: the upstream accepts the relays, lets each
// claim its own nodes and proxy for them, and each relay holds the
// upstream's CA and its own upstream identity under the names a relay
// reads (pki.CACertFile, NodeCertFile, NodeKeyFile) and its own nodes
// under its own CA. The first run through a relay was set up by hand and
// got one of these wrong (DIVERGENCE 5.773).
func TestSetupRelaysLaysOutTheTopology(t *testing.T) {
	root := t.TempDir()
	if err := setupRelaysCmd([]string{"-root", root, "-relays", "2", "-n", "3", "-upstream", "10.0.0.1:4510", "-upstream-server-name", "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	up := filepath.Join(root, "upstream")
	upCA, err := pki.Files{Dir: filepath.Join(up, "pki")}.ReadCert(pki.CACertFile)
	if err != nil {
		t.Fatal(err)
	}
	hub := readText(t, filepath.Join(up, "hub.yaml"))
	for _, want := range []string{
		"accept_relays: true\n",
		`proxy-00001.simfleet: ["r1-*"]`,
		`proxy-00002.simfleet: ["r2-*"]`,
	} {
		if !strings.Contains(hub, want) {
			t.Errorf("the upstream's hub.yaml lacks %q:\n%s", want, hub)
		}
	}
	policy := readText(t, filepath.Join(up, "policy.yaml"))
	for _, want := range []string{"principal: 'node:proxy-00001.simfleet'", "principal: 'node:proxy-00002.simfleet'"} {
		if !strings.Contains(policy, want) {
			t.Errorf("the upstream's policy lacks %q", want)
		}
	}

	for k, prefix := range map[string]string{"relay1": "r1", "relay2": "r2"} {
		dir := filepath.Join(root, k)
		hub := readText(t, filepath.Join(dir, "hub.yaml"))
		for _, want := range []string{"relay: true\n", "relay_pki_dir: " + filepath.Join(dir, "upstream-pki") + "\n",
			"relay_upstream: 10.0.0.1:4510\n", "relay_server_name: 10.0.0.1\n"} {
			if !strings.Contains(hub, want) {
				t.Errorf("%s's hub.yaml lacks %q", k, want)
			}
		}
		upPKI := filepath.Join(dir, "upstream-pki")
		gotCA := readText(t, filepath.Join(upPKI, pki.CACertFile))
		if gotCA != readText(t, filepath.Join(up, "pki", pki.CACertFile)) {
			t.Errorf("%s's upstream CA is not the upstream's", k)
		}
		if !chainsTo(t, filepath.Join(upPKI, pki.NodeCertFile), upCA) {
			t.Errorf("%s's upstream certificate was not issued by the upstream", k)
		}
		if _, err := os.Stat(filepath.Join(upPKI, pki.NodeKeyFile)); err != nil {
			t.Errorf("%s has no upstream key: %v", k, err)
		}
		ownCA, err := pki.Files{Dir: filepath.Join(dir, "pki")}.ReadCert(pki.CACertFile)
		if err != nil {
			t.Fatal(err)
		}
		node := filepath.Join(dir, "fleet", nodeID(prefix, 3)+".crt")
		if !chainsTo(t, node, ownCA) {
			t.Errorf("%s's node %s was not issued by the relay's own CA", k, nodeID(prefix, 3))
		}
		if chainsTo(t, node, upCA) {
			t.Errorf("%s's node was issued by the upstream, which would let it connect there directly", k)
		}
	}
}

// Run again, it rewrites the configuration and keeps every identity: a
// relay's nodes and its upstream certificate are the same files, so
// drivers already holding the lab need nothing new, and the relay settings
// are there once, not twice.
func TestSetupRelaysAgainKeepsTheIdentities(t *testing.T) {
	root := t.TempDir()
	args := []string{"-root", root, "-relays", "1", "-n", "2"}
	if err := setupRelaysCmd(args); err != nil {
		t.Fatal(err)
	}
	node := filepath.Join(root, "relay1", "fleet", nodeID("r1", 1)+".crt")
	upCert := filepath.Join(root, "relay1", "upstream-pki", pki.NodeCertFile)
	before, beforeUp := readText(t, node), readText(t, upCert)
	if err := setupRelaysCmd(args); err != nil {
		t.Fatal(err)
	}
	if readText(t, node) != before || readText(t, upCert) != beforeUp {
		t.Error("a second setup-relays issued new identities")
	}
	for _, f := range []string{filepath.Join(root, "relay1", "hub.yaml"), filepath.Join(root, "upstream", "hub.yaml")} {
		raw := []byte(readText(t, f))
		for _, key := range []string{"relay: true", "accept_relays: true"} {
			if n := bytes.Count(raw, []byte(key)); n > 1 {
				t.Errorf("%s holds %q %d times after a second run", f, key, n)
			}
		}
	}
}
