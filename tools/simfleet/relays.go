package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/edlitmus/halite/internal/fileperm"
	"github.com/edlitmus/halite/internal/pki"
)

// ---- setup-relays ----

// setupRelaysCmd lays out SPEC 5.3's topology for the relay row of SPEC
// 30, "Nodes per estate with relays": an upstream hub and R relays, each
// relay a hub of its own with N simulated nodes.
//
//	DIR/upstream   the hub jobs are submitted to: R relay identities
//	               (proxy-00001.simfleet ...), accept_relays, a
//	               relay_subordinates entry giving relay k the names
//	               rk-*, and a policy binding that lets each relay proxy
//	DIR/relayk     relay k's own hub: its CA, its N nodes rk-00001 ...,
//	               relay: true, and relay_pki_dir naming upstream-pki/,
//	               which holds the upstream's CA and relay k's upstream
//	               certificate under the names a relay reads
//
// Driven as any other lab: `run -root DIR/relayk -prefix rk -hub RELAY`
// on the drivers, `submit -root DIR/upstream -hub UPSTREAM -target 'r*'`
// on the observer, and `merge` across every driver's record.
//
// The relays are named proxy-k, not relay-k, so that `r*` names every
// relayed node and nothing else: the relays are connected nodes of the
// upstream too, and a relay sent a job that names no node of its own
// passes nothing down and answers nothing, so the job would wait out its
// timeout on them.
//
// Each lab is `setup`'s, and the relay settings are added after it has
// written hub.yaml. setup writes that file whole every time it runs, so
// settings added by hand before a second setup are lost; that happened
// on the first run through a relay, which then refused to start without
// relay_pki_dir (DIVERGENCE 5.773). Running this again rewrites every
// lab's configuration, and keeps every identity already on disk.
func setupRelaysCmd(args []string) error {
	fs := flag.NewFlagSet("setup-relays", flag.ExitOnError)
	root := fs.String("root", "", "the directory to lay the topology out in")
	relays := fs.Int("relays", 2, "how many relays")
	n := fs.Int("n", 1000, "how many simulated nodes behind each relay")
	workers := fs.Int("workers", 8, "identities issued in parallel, in each lab")
	upstream := fs.String("upstream", "", "the upstream hub's address, written as each relay's relay_upstream (or pass --upstream to serve)")
	serverName := fs.String("upstream-server-name", "", "the name each relay verifies in the upstream's certificate (relay_server_name)")
	_ = fs.Parse(args)
	if *root == "" {
		return errors.New("-root is required")
	}
	if *relays < 1 {
		return errors.New("-relays must be at least 1")
	}
	abs, err := filepath.Abs(*root)
	if err != nil {
		return err
	}

	up := filepath.Join(abs, "upstream")
	if err := setupCmd([]string{"-root", up, "-n", strconv.Itoa(*relays), "-prefix", relayIDPrefix, "-workers", strconv.Itoa(*workers)}); err != nil {
		return fmt.Errorf("the upstream: %w", err)
	}
	upYAML := "accept_relays: true\nrelay_subordinates:\n"
	upPolicy := ""
	for k := 1; k <= *relays; k++ {
		id := nodeID(relayIDPrefix, k)
		upYAML += fmt.Sprintf("  %s: [\"%s\"]\n", id, relayPrefix(k)+"-*")
		upPolicy += fmt.Sprintf("  - principal: 'node:%s'\n    roles: ['harness']\n", id)
	}
	if err := appendFile(filepath.Join(up, "hub.yaml"), upYAML); err != nil {
		return err
	}
	if err := appendFile(filepath.Join(up, "policy.yaml"), upPolicy); err != nil {
		return err
	}

	upCA, err := os.ReadFile(filepath.Join(up, "pki", pki.CACertFile))
	if err != nil {
		return err
	}
	for k := 1; k <= *relays; k++ {
		dir := filepath.Join(abs, fmt.Sprintf("relay%d", k))
		if err := setupCmd([]string{"-root", dir, "-n", strconv.Itoa(*n), "-prefix", relayPrefix(k), "-workers", strconv.Itoa(*workers)}); err != nil {
			return fmt.Errorf("relay %d: %w", k, err)
		}
		upPKI := filepath.Join(dir, "upstream-pki")
		if err := fileperm.MkdirAll(upPKI, 0o700); err != nil {
			return err
		}
		id := nodeID(relayIDPrefix, k)
		cert, err := os.ReadFile(filepath.Join(up, "fleet", id+".crt"))
		if err != nil {
			return err
		}
		key, err := os.ReadFile(filepath.Join(up, "fleet", id+".key"))
		if err != nil {
			return err
		}
		for name, data := range map[string][]byte{pki.CACertFile: upCA, pki.NodeCertFile: cert, pki.NodeKeyFile: key} {
			if err := fileperm.WriteFile(filepath.Join(upPKI, name), data, 0o600); err != nil {
				return err
			}
		}
		yaml := fmt.Sprintf("relay: true\nrelay_pki_dir: %s\n", upPKI)
		if *upstream != "" {
			yaml += fmt.Sprintf("relay_upstream: %s\n", *upstream)
		}
		if *serverName != "" {
			yaml += fmt.Sprintf("relay_server_name: %s\n", *serverName)
		}
		if err := appendFile(filepath.Join(dir, "hub.yaml"), yaml); err != nil {
			return err
		}
	}
	fmt.Printf("%s: an upstream and %d relays of %d nodes; drive relay k with `run -root %s/relayk -prefix rk`, and submit with `-target 'r*'`\n",
		abs, *relays, *n, abs)
	return nil
}

// relayIDPrefix is the prefix of the relays' own identities, which the
// upstream holds: proxy-00001.simfleet ...
const relayIDPrefix = "proxy"

// relayPrefix is the node-id prefix of relay k's nodes: r1, r2, ...
func relayPrefix(k int) string { return fmt.Sprintf("r%d", k) }

func appendFile(path, text string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
