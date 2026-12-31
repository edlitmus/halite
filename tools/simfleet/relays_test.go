package main

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/target"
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
	upCA, err := pki.RoleFiles(filepath.Join(up, "pki"), pki.RoleHub).ReadCert(pki.CACertFile)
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
		if gotCA != readText(t, filepath.Join(up, "pki", "hub", pki.CACertFile)) {
			t.Errorf("%s's upstream CA is not the upstream's", k)
		}
		if !chainsTo(t, filepath.Join(upPKI, pki.NodeCertFile), upCA) {
			t.Errorf("%s's upstream certificate was not issued by the upstream", k)
		}
		if _, err := os.Stat(filepath.Join(upPKI, pki.NodeKeyFile)); err != nil {
			t.Errorf("%s has no upstream key: %v", k, err)
		}
		ownCA, err := pki.RoleFiles(filepath.Join(dir, "pki"), pki.RoleHub).ReadCert(pki.CACertFile)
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

// -tiers 2 lays out the row's two relay tiers, and every piece is what a
// hub reads at the level it sits: the upstream lets middle relay k claim
// its leaves' nodes and the leaf relays themselves (which are connected to
// it, so in what it reports); the middle relay is a relay and takes relays,
// with each leaf bound to its own names; each leaf holds the middle
// relay's CA and the identity the middle relay issued it, and points at
// that middle relay; and the leaf's nodes are issued by the leaf alone.
func TestSetupRelaysLaysOutTwoTiers(t *testing.T) {
	root := t.TempDir()
	if err := setupRelaysCmd([]string{"-root", root, "-tiers", "2", "-relays", "2", "-fanout", "2", "-n", "3",
		"-upstream", "10.0.0.1:4510", "-upstream-server-name", "10.0.0.1",
		"-mid-upstreams", "10.0.0.11:4510,10.0.0.12:4510", "-mid-server-names", "10.0.0.11,10.0.0.12"}); err != nil {
		t.Fatal(err)
	}
	up := filepath.Join(root, "upstream")
	upHub := readText(t, filepath.Join(up, "hub.yaml"))
	for _, want := range []string{
		"accept_relays: true\n",
		`proxy-00001.simfleet: ["r1x*", "p1x-*"]`,
		`proxy-00002.simfleet: ["r2x*", "p2x-*"]`,
	} {
		if !strings.Contains(upHub, want) {
			t.Errorf("the upstream's hub.yaml lacks %q:\n%s", want, upHub)
		}
	}
	upCA, err := pki.RoleFiles(filepath.Join(up, "pki"), pki.RoleHub).ReadCert(pki.CACertFile)
	if err != nil {
		t.Fatal(err)
	}

	for k := 1; k <= 2; k++ {
		mid := filepath.Join(root, "relay"+strconv.Itoa(k))
		midHub := readText(t, filepath.Join(mid, "hub.yaml"))
		for _, want := range []string{
			"relay: true\n", "accept_relays: true\n",
			"relay_upstream: 10.0.0.1:4510\n", "relay_server_name: 10.0.0.1\n",
			nodeID(leafIDPrefix(k), 1) + `: ["` + leafPrefix(k, 1) + `-*"]`,
			nodeID(leafIDPrefix(k), 2) + `: ["` + leafPrefix(k, 2) + `-*"]`,
		} {
			if !strings.Contains(midHub, want) {
				t.Errorf("middle relay %d's hub.yaml lacks %q:\n%s", k, want, midHub)
			}
		}
		policy := readText(t, filepath.Join(mid, "policy.yaml"))
		if want := "principal: 'node:" + nodeID(leafIDPrefix(k), 2) + "'"; !strings.Contains(policy, want) {
			t.Errorf("middle relay %d's policy lacks %q", k, want)
		}
		if !chainsTo(t, filepath.Join(mid, "upstream-pki", pki.NodeCertFile), upCA) {
			t.Errorf("middle relay %d's upstream certificate was not issued by the upstream", k)
		}
		if _, err := os.Stat(filepath.Join(mid, "fleet", nodeID(relayPrefix(k), 1)+".crt")); err == nil {
			t.Errorf("middle relay %d has simulated nodes of its own", k)
		}
		midCA, err := pki.RoleFiles(filepath.Join(mid, "pki"), pki.RoleHub).ReadCert(pki.CACertFile)
		if err != nil {
			t.Fatal(err)
		}

		for j := 1; j <= 2; j++ {
			leaf := filepath.Join(root, "relay"+leafPrefix(k, j)[1:])
			hub := readText(t, filepath.Join(leaf, "hub.yaml"))
			addr := "10.0.0.1" + strconv.Itoa(k)
			for _, want := range []string{"relay: true\n", "relay_upstream: " + addr + ":4510\n", "relay_server_name: " + addr + "\n"} {
				if !strings.Contains(hub, want) {
					t.Errorf("leaf %s's hub.yaml lacks %q:\n%s", leafPrefix(k, j), want, hub)
				}
			}
			if strings.Contains(hub, "accept_relays") {
				t.Errorf("leaf %s accepts relays", leafPrefix(k, j))
			}
			upPKI := filepath.Join(leaf, "upstream-pki")
			if readText(t, filepath.Join(upPKI, pki.CACertFile)) != readText(t, filepath.Join(mid, "pki", "hub", pki.CACertFile)) {
				t.Errorf("leaf %s's upstream CA is not middle relay %d's", leafPrefix(k, j), k)
			}
			if !chainsTo(t, filepath.Join(upPKI, pki.NodeCertFile), midCA) {
				t.Errorf("leaf %s's upstream certificate was not issued by middle relay %d", leafPrefix(k, j), k)
			}
			ownCA, err := pki.RoleFiles(filepath.Join(leaf, "pki"), pki.RoleHub).ReadCert(pki.CACertFile)
			if err != nil {
				t.Fatal(err)
			}
			node := filepath.Join(leaf, "fleet", nodeID(leafPrefix(k, j), 3)+".crt")
			if !chainsTo(t, node, ownCA) {
				t.Errorf("leaf %s's node was not issued by the leaf's own CA", leafPrefix(k, j))
			}
			if chainsTo(t, node, midCA) || chainsTo(t, node, upCA) {
				t.Errorf("leaf %s's node was issued above it, and could connect there directly", leafPrefix(k, j))
			}
		}
	}
}

// The names the two tiers use keep the levels apart: a middle relay's glob
// takes its own leaves' nodes and no other middle relay's, the leaf relays'
// identities are not simulated nodes, and `r*` is every simulated node.
func TestTwoTierNamesDoNotOverlap(t *testing.T) {
	if !target.MatchGlob(middlePrefix(1)+"*", nodeID(leafPrefix(1, 12), 1)) {
		t.Error("middle relay 1's glob misses its own leaf's node")
	}
	if target.MatchGlob(middlePrefix(1)+"*", nodeID(leafPrefix(10, 1), 1)) {
		t.Error("middle relay 1's glob takes middle relay 10's nodes")
	}
	if target.MatchGlob(leafPrefix(1, 1)+"-*", nodeID(leafPrefix(1, 12), 1)) {
		t.Error("leaf 1x1's glob takes leaf 1x12's nodes")
	}
	if target.MatchGlob("r*", nodeID(leafIDPrefix(1), 1)) {
		t.Error("`r*` names a leaf relay, which would be sent a job it answers nothing to")
	}
	if !target.MatchGlob("r*", nodeID(leafPrefix(2, 3), 1)) {
		t.Error("`r*` misses a leaf's node")
	}
}

// A list of middle-relay addresses that does not match -relays is refused,
// rather than leaving some leaves pointing at nothing or at the wrong one.
func TestSetupRelaysRefusesAMiscountedMiddleList(t *testing.T) {
	err := setupRelaysCmd([]string{"-root", t.TempDir(), "-tiers", "2", "-relays", "2", "-n", "1", "-mid-upstreams", "10.0.0.11:4510"})
	if err == nil || !strings.Contains(err.Error(), "names 1 values for 2 relays") {
		t.Errorf("a list of one address for two middle relays: %v", err)
	}
	if err := setupRelaysCmd([]string{"-root", t.TempDir(), "-tiers", "3", "-n", "1"}); err == nil {
		t.Error("-tiers 3 was accepted, past SPEC 5.3's depth of two")
	}
}
