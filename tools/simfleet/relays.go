package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/pki"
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
// With -tiers 2, the row's "two relay tiers": relayk is a middle relay,
// which accepts relays as well as being one, and has no simulated nodes;
// behind it are -fanout leaf relays, relaykxj, each with N nodes rkxj-*.
//
//	DIR/relayk     middle relay k: upstream-pki/ from the upstream as
//	               above, and in its own fleet the identities of its
//	               leaf relays (pkx-00001.simfleet ...), with
//	               accept_relays, relay_subordinates giving leaf j the
//	               names rkxj-*, and their policy bindings
//	DIR/relaykxj   leaf relay j behind k: a relay lab as above, whose
//	               upstream-pki/ is middle relay k's, and whose
//	               relay_upstream is the k-th of -mid-upstreams
//
// The upstream lets middle relay k claim rkx* and pkx-*: the leaves' nodes,
// and the leaf relays themselves, which are connected to it and so are in
// what it reports.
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
	relays := fs.Int("relays", 2, "how many relays the upstream has (with -tiers 2, the middle relays)")
	n := fs.Int("n", 1000, "how many simulated nodes behind each relay (with -tiers 2, behind each leaf relay)")
	tiers := fs.Int("tiers", 1, "1: relays with nodes; 2: middle relays, each with -fanout leaf relays that have the nodes")
	fanout := fs.Int("fanout", 2, "with -tiers 2, how many leaf relays behind each middle relay")
	workers := fs.Int("workers", 8, "identities issued in parallel, in each lab")
	upstream := fs.String("upstream", "", "the upstream hub's address, written as each relay's relay_upstream (or pass --upstream to serve)")
	serverName := fs.String("upstream-server-name", "", "the name each relay verifies in the upstream's certificate (relay_server_name)")
	midUpstreams := fs.String("mid-upstreams", "", "with -tiers 2, the middle relays' addresses, comma-separated in order: leaf relay kxj's relay_upstream is the k-th")
	midNames := fs.String("mid-server-names", "", "with -tiers 2, the names to verify in the middle relays' certificates, comma-separated in order")
	_ = fs.Parse(args)
	if *root == "" {
		return errors.New("-root is required")
	}
	if *relays < 1 {
		return errors.New("-relays must be at least 1")
	}
	if *tiers != 1 && *tiers != 2 {
		// Two is SPEC 5.3's relay_max_depth, and the row of SPEC 30 that
		// this lays out ("two relay tiers").
		return errors.New("-tiers must be 1 or 2")
	}
	if *tiers == 2 && *fanout < 1 {
		return errors.New("-fanout must be at least 1")
	}
	mids, err := perMiddle("-mid-upstreams", *midUpstreams, *relays)
	if err != nil {
		return err
	}
	midSNs, err := perMiddle("-mid-server-names", *midNames, *relays)
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(*root)
	if err != nil {
		return err
	}

	up := filepath.Join(abs, "upstream")
	if err := setupCmd([]string{"-root", up, "-n", strconv.Itoa(*relays), "-prefix", relayIDPrefix, "-workers", strconv.Itoa(*workers)}); err != nil {
		return fmt.Errorf("the upstream: %w", err)
	}
	claims := map[string][]string{}
	for k := 1; k <= *relays; k++ {
		if *tiers == 1 {
			claims[nodeID(relayIDPrefix, k)] = []string{relayPrefix(k) + "-*"}
			continue
		}
		// A middle relay reports every node connected to it, and its leaf
		// relays are connected to it as nodes: without their names here
		// the upstream refuses them, out loud, on every update. And the
		// leaves' nodes, rkx1-*, rkx2-* ..., which rkx* names without
		// naming another middle relay's (r1x* is not r10x...).
		claims[nodeID(relayIDPrefix, k)] = []string{middlePrefix(k) + "*", leafIDPrefix(k) + "-*"}
	}
	if err := acceptRelays(up, *relays, relayIDPrefix, claims); err != nil {
		return err
	}

	for k := 1; k <= *relays; k++ {
		dir := filepath.Join(abs, fmt.Sprintf("relay%d", k))
		lab := relayLab{
			dir: dir, upstreamLab: up, id: nodeID(relayIDPrefix, k),
			upstream: *upstream, serverName: *serverName, workers: *workers,
		}
		if *tiers == 1 {
			lab.n, lab.prefix = *n, relayPrefix(k)
			if err := lab.write(); err != nil {
				return fmt.Errorf("relay %d: %w", k, err)
			}
			continue
		}
		// A middle relay has no simulated nodes of its own: its "nodes" are
		// the identities of its leaf relays, issued by its own CA, as the
		// upstream's are the middle relays'.
		lab.n, lab.prefix = *fanout, leafIDPrefix(k)
		if err := lab.write(); err != nil {
			return fmt.Errorf("middle relay %d: %w", k, err)
		}
		leafClaims := map[string][]string{}
		for j := 1; j <= *fanout; j++ {
			leafClaims[nodeID(leafIDPrefix(k), j)] = []string{leafPrefix(k, j) + "-*"}
		}
		if err := acceptRelays(dir, *fanout, leafIDPrefix(k), leafClaims); err != nil {
			return err
		}
		for j := 1; j <= *fanout; j++ {
			leaf := relayLab{
				dir: filepath.Join(abs, "relay"+leafPrefix(k, j)[1:]), upstreamLab: dir,
				id: nodeID(leafIDPrefix(k), j), n: *n, prefix: leafPrefix(k, j),
				upstream: mids[k-1], serverName: midSNs[k-1], workers: *workers,
			}
			if err := leaf.write(); err != nil {
				return fmt.Errorf("leaf relay %s: %w", leafPrefix(k, j), err)
			}
		}
	}
	if *tiers == 1 {
		fmt.Printf("%s: an upstream and %d relays of %d nodes; drive relay k with `run -root %s/relayk -prefix rk`, and submit with `-target 'r*'`\n",
			abs, *relays, *n, abs)
		return nil
	}
	fmt.Printf("%s: an upstream, %d middle relays (relayk) and %d leaf relays of %d nodes each (relaykxj, behind middle relay k); "+
		"drive leaf kxj with `run -root %s/relaykxj -prefix rkxj`, and submit with `-target 'r*'`\n",
		abs, *relays, *relays**fanout, *n, abs)
	return nil
}

// perMiddle splits a comma-separated flag into one value per middle
// relay, or none at all when the flag is empty.
func perMiddle(flagName, list string, relays int) ([]string, error) {
	if list == "" {
		return make([]string, relays), nil
	}
	out := strings.Split(list, ",")
	if len(out) != relays {
		return nil, fmt.Errorf("%s names %d values for %d relays", flagName, len(out), relays)
	}
	return out, nil
}

// acceptRelays makes the hub in lab take relays: accept_relays, each
// relay's names in relay_subordinates, and a policy binding that lets it
// proxy. Its relays are the identities prefix-00001 ... prefix-count that
// setup issued in lab's fleet.
func acceptRelays(lab string, count int, prefix string, claims map[string][]string) error {
	yaml := "accept_relays: true\nrelay_subordinates:\n"
	policy := ""
	for k := 1; k <= count; k++ {
		id := nodeID(prefix, k)
		quoted := make([]string, len(claims[id]))
		for i, g := range claims[id] {
			quoted[i] = strconv.Quote(g)
		}
		yaml += fmt.Sprintf("  %s: [%s]\n", id, strings.Join(quoted, ", "))
		policy += fmt.Sprintf("  - principal: 'node:%s'\n    roles: ['harness']\n", id)
	}
	if err := appendFile(filepath.Join(lab, "hub.yaml"), yaml); err != nil {
		return err
	}
	return appendFile(filepath.Join(lab, "policy.yaml"), policy)
}

// relayLab is one relay's own lab: a hub with n identities under prefix,
// relay: true, and in upstream-pki/ the CA of upstreamLab and the
// identity id that upstreamLab issued it.
type relayLab struct {
	dir, upstreamLab, id, prefix string
	n, workers                   int
	upstream, serverName         string
}

func (l relayLab) write() error {
	if err := setupCmd([]string{"-root", l.dir, "-n", strconv.Itoa(l.n), "-prefix", l.prefix, "-workers", strconv.Itoa(l.workers)}); err != nil {
		return err
	}
	upCA, err := os.ReadFile(filepath.Join(l.upstreamLab, "pki", string(pki.RoleHub), pki.CACertFile))
	if err != nil {
		return err
	}
	upPKI := filepath.Join(l.dir, "upstream-pki")
	if err := fileperm.MkdirAll(upPKI, 0o700); err != nil {
		return err
	}
	cert, err := os.ReadFile(filepath.Join(l.upstreamLab, "fleet", l.id+".crt"))
	if err != nil {
		return err
	}
	key, err := os.ReadFile(filepath.Join(l.upstreamLab, "fleet", l.id+".key"))
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{pki.CACertFile: upCA, pki.NodeCertFile: cert, pki.NodeKeyFile: key} {
		if err := fileperm.WriteFile(filepath.Join(upPKI, name), data, 0o600); err != nil {
			return err
		}
	}
	yaml := fmt.Sprintf("relay: true\nrelay_pki_dir: %s\n", upPKI)
	if l.upstream != "" {
		yaml += fmt.Sprintf("relay_upstream: %s\n", l.upstream)
	}
	if l.serverName != "" {
		yaml += fmt.Sprintf("relay_server_name: %s\n", l.serverName)
	}
	return appendFile(filepath.Join(l.dir, "hub.yaml"), yaml)
}

// relayIDPrefix is the prefix of the relays' own identities, which the
// upstream holds: proxy-00001.simfleet ...
const relayIDPrefix = "proxy"

// relayPrefix is the node-id prefix of relay k's nodes: r1, r2, ...
func relayPrefix(k int) string { return fmt.Sprintf("r%d", k) }

// With two tiers: middlePrefix(k) begins the names of every node behind
// middle relay k, r1x ...; leafPrefix(k, j) is leaf relay j's nodes,
// r1x1, r1x2 ...; and leafIDPrefix(k) is the leaf relays' own identities,
// which middle relay k issues, p1x-00001 ... They are not proxy-*, so
// that two middle relays' leaves do not share names at the upstream, and
// not r*, so that `-target 'r*'` names only simulated nodes.
func middlePrefix(k int) string  { return fmt.Sprintf("r%dx", k) }
func leafPrefix(k, j int) string { return fmt.Sprintf("%s%d", middlePrefix(k), j) }
func leafIDPrefix(k int) string  { return fmt.Sprintf("p%dx", k) }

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
