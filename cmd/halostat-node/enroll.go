package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/grains"
	"github.com/halostat/halostat/internal/job"
	hlog "github.com/halostat/halostat/internal/log"
	"github.com/halostat/halostat/internal/nodelink"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/renewal"
	"github.com/halostat/halostat/internal/transport"
	"github.com/halostat/halostat/internal/value"
	"github.com/halostat/halostat/internal/version"
)

// hubClient assembles the node's side of the transport from its
// configuration and whatever key material it already has.
func (n *node) hubClient(args *cli.Args) (*transport.Client, pki.Files) {
	files := n.pkiFiles(args)
	n.pkiDir = files.Dir

	address := args.Flag("hub", n.cfg.String("hub", ""))
	if address == "" {
		cli.Fatalf("this node has no hub; set `hub` in %s or pass --hub", n.cfg.String("config_file", "the configuration"))
	}
	port := n.cfg.Int("hub_port", int64(transport.DefaultPort))
	url := address
	if !strings.Contains(address, "://") {
		if !strings.Contains(address, ":") {
			url = fmt.Sprintf("https://%s:%d", address, port)
		} else {
			url = "https://" + address
		}
	}

	client := &transport.Client{
		HubURL:     url,
		ServerName: args.Flag("server-name", ""),
		// Every request this node makes to the hub is timed here, on
		// the client rather than at each call site: pillar, the file
		// server, returns, and the mine all go through the same two
		// functions, and instrumenting those is what makes "is the hub
		// slow or is this node slow" answerable from the node's side.
		Observe: n.metrics.observeHubRequest,
	}

	// The CA is pinned at enrollment and read from disk afterwards. A
	// node with no CA on disk is enrolling for the first time, and
	// either the operator delivers one or this node fetches it and
	// checks it against the pinned fingerprint.
	caFile := args.Flag("ca-file", n.cfg.String("hub_ca_file", ""))
	want := args.Flag("hub-fingerprint", n.cfg.String("hub_fingerprint", ""))
	pinned := files.Exists(pki.CACertFile)

	// A CA this node has not already pinned is a CA it is being asked
	// to start trusting, and that decision needs the out-of-band
	// fingerprint whatever route the certificate arrived by. Only a CA
	// already on disk is exempt: it was checked when it was written.
	if !pinned && want == "" {
		cli.Fatalf("this node needs `hub_fingerprint` to enrol. Take it from "+
			"`halostat-hub keys fingerprint` on the hub and set it in %s, or pass "+
			"--hub-fingerprint. It is what proves the CA is the right one, so there "+
			"is no enrolling without it",
			n.cfg.String("config_file", "the configuration"))
	}

	// A node that has pinned a CA reads ca.crt, and nothing else: the
	// documentation of `hub_ca_file` has always said it is not read once
	// enrollment has succeeded, and it was -- it was read first, ahead
	// of ca.crt, on every connection. That never mattered while the two
	// held the same certificate, and stops being true the first time a
	// CA rotation moves ca.crt on (SPEC 7.5): a node configured with a
	// file would have gone on trusting only the old CA. DIVERGENCE 5.787.
	switch {
	case pinned:
		certs, err := files.ReadCAs(pki.CACertFile)
		if err != nil {
			cli.Fatalf("%v", err)
		}
		client.CAs = certs
	case caFile != "":
		raw, err := os.ReadFile(caFile)
		if err != nil {
			cli.Fatalf("%v", err)
		}
		certs, err := pki.DecodeCerts(raw)
		if err == nil {
			err = pki.CheckCAs(certs)
		}
		if err != nil {
			cli.Fatalf("%s: %v", caFile, err)
		}
		client.CAs = certs
	default:
		// No CA anywhere, and a fingerprint to check one against. The
		// hub presents its CA in the chain it serves; the fingerprint
		// decides whether to believe it, inside the handshake.
		cert, err := transport.FetchCA(context.Background(), client.HubURL, want,
			n.cfg.Duration("hub_timeout", 30*time.Second))
		if err != nil {
			cli.Fatalf("%v", err)
		}
		n.log.Info("fetched the hub CA and matched the pinned fingerprint",
			"hub", client.HubURL)
		client.CAs = transport.Roots{cert}
	}

	// SPEC 7.3: the node checks the CA it was handed against a
	// fingerprint delivered by another route, so that a CA file
	// substituted in transit is caught here rather than never. The
	// fetched case has already been checked inside the handshake;
	// checking it again costs nothing and keeps the guarantee in one
	// readable place.
	//
	// The pin names the CA this node trusted at first contact. After a
	// CA rotation that CA is no longer in ca.crt: the node moved to the
	// new one by the continuity rule (pki.AdoptCABundle) and kept the old
	// in pki.CARetiredFile, so the pin is held to every CA the node has
	// trusted rather than to the current one. Held to ca.crt alone, a
	// node that kept `hub_fingerprint` in its configuration -- which is
	// what a configuration-managed node does -- would have refused to
	// start the moment its hub finished a rotation. DIVERGENCE 5.787.
	//
	// That holds only for a node that has pinned. One that has not is
	// deciding what to trust, and trusts the pinned CA alone: a file that
	// carries the real CA with another beside it passed when one match
	// was enough, and the other was trusted and then kept in ca.crt by
	// the continuity rule. Nor is a retired CA a match for it -- it has
	// trusted nothing yet, and a stale ca-retired.crt in its pki_dir is
	// not its history (finding 24 of the 2026-12-10 audit).
	if want != "" {
		var ok bool
		if pinned {
			retired, err := files.ReadRetiredCAs()
			if err != nil {
				cli.Fatalf("%v", err)
			}
			if ok, err = pki.PinMatches(want, client.CAs, retired); err != nil {
				cli.Fatalf("%v", err)
			}
		} else {
			offered := client.CAs
			trusted, err := pinnedOnly(want, offered)
			if err != nil {
				cli.Fatalf("%v", err)
			}
			ok = len(trusted) > 0
			if ok && len(trusted) < len(offered) {
				n.log.Warn("the CA file holds certificates other than the pinned CA; trusting the pinned CA alone",
					"offered", pki.Names(offered), "trusted", pki.Names(trusted))
			}
			if ok {
				client.CAs = trusted
			}
		}
		if !ok {
			cli.Fatalf("no CA this node trusts (%s) has the fingerprint this node expects, %s; refusing to connect",
				pki.Names(client.CAs), want)
		}
		n.log.Info("the hub CA matches the pinned fingerprint", "fingerprint", want)
	}

	defer n.lockIdentity()()
	// An install interrupted between its key and its certificate is
	// finished here, before the pair is read. See renewal.InstallIdentity.
	if installed, err := renewal.Recover(files); err != nil {
		n.log.Warn("an interrupted certificate install could not be finished", "error", err.Error())
	} else if installed {
		n.log.Info("finished installing a certificate an earlier run was interrupted after issuing")
	}
	if files.Exists(pki.NodeCertFile) && files.Exists(pki.NodeKeyFile) {
		pair, err := files.KeyPair(pki.NodeCertFile, pki.NodeKeyFile)
		if err != nil {
			cli.Fatalf("%v", err)
		}
		client.Cert = &pair
		client.PQCert = n.pqPair(files)
	}
	return client, files
}

// pqPair is the node's ML-DSA-87 pair, or nil when it has none or the one
// it has cannot be used. Never fatal: the pair is optional, and a node
// without it presents its P-384 certificate everywhere (DIVERGENCE
// 5.804.5). A key with no certificate is what an interrupted renewal
// leaves (renewal.writePQIdentity), and says nothing.
func (n *node) pqPair(files pki.Files) *tls.Certificate {
	if !files.Exists(pki.NodePQCertFile) || !files.Exists(pki.NodePQKeyFile) {
		return nil
	}
	pair, err := files.KeyPair(pki.NodePQCertFile, pki.NodePQKeyFile)
	if err != nil {
		n.log.Warn("this node's ML-DSA-87 certificate cannot be used; it presents P-384 instead",
			"component", "pki", "error", err.Error())
		return nil
	}
	return &pair
}

// enrollToken is the bootstrap token from --token or --token-file.
//
// --token puts the secret on the command line, where `ps` shows it to
// every account on the node for as long as the process runs, which with
// --wait is until an operator accepts the request. --token-file is the
// way that does not; --token stays, because a tree and a handbook written
// for it exist, and says so on stderr rather than being removed.
func enrollToken(args *cli.Args) string {
	inline, path := args.Flag("token", ""), args.Flag("token-file", "")
	if inline != "" && path != "" {
		cli.Usagef("--token and --token-file both give the token; give one")
	}
	if path == "" {
		if inline != "" {
			fmt.Fprintln(os.Stderr, "note: --token is visible to every account on this node in the process table while this runs; --token-file keeps it out of it")
		}
		return inline
	}
	token, warning, err := readTokenFile(path)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if warning != "" {
		fmt.Fprintln(os.Stderr, "warning: "+warning)
	}
	return token
}

// readTokenFile reads a bootstrap token from a file, trimmed of the
// newline an editor adds. The warning is a file others can read: that
// is the exposure --token-file exists to avoid, moved to the disk. It is
// a warning and not a refusal because a token is short-lived and
// single-use (SPEC 7.3) and a provisioning tool often makes 0644 files.
func readTokenFile(path string) (token, warning string, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", "", fmt.Errorf("reading the token file: %w", err)
	}
	token = strings.TrimSpace(string(raw))
	if token == "" {
		return "", "", fmt.Errorf("the token file %s is empty", path)
	}
	if info, serr := os.Stat(path); serr == nil && runtime.GOOS != "windows" && info.Mode().Perm()&0o044 != 0 {
		warning = fmt.Sprintf("%s is readable by other accounts (%v); the token in it is a credential until it is used", path, info.Mode().Perm())
	}
	return token, warning, nil
}

// runEnroll is SPEC 7.3 from the node's side.
func runEnroll(args *cli.Args) int {
	n := setup(args)
	client, files := n.hubClient(args)
	ctx := context.Background()

	force := args.Bool("force", false)
	resuming := files.Exists(pendingKeyFile)
	if client.Cert != nil && !force && !resuming {
		cert, err := files.ReadCert(pki.NodeCertFile)
		if err != nil {
			cli.Fatalf("%v", err)
		}
		fmt.Printf("this node already holds a certificate for %s, expiring %s\n",
			n.nodeID, cert.NotAfter.UTC().Format(time.RFC3339))
		fmt.Println("`halostat-node renew` replaces it; --force starts again from a new key")
		return 0
	}

	key, pending, err := nodeKey(files, args, force)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if pending && resuming && !force {
		fmt.Fprintf(os.Stderr, "continuing the request for the key at %s\n", files.Path(pendingKeyFile))
	}
	fingerprint, err := pki.FingerprintKey(key.Public())
	if err != nil {
		cli.Fatalf("%v", err)
	}
	fmt.Printf("node        %s\n", n.nodeID)
	fmt.Printf("fingerprint %s\n", fingerprint)
	fmt.Printf("hub         %s\n\n", client.HubURL)

	token := enrollToken(args)
	wait := args.Bool("wait", false)
	interval := 5 * time.Second
	// Set once the hub has answered a --wait. Only then is silence a
	// restart to wait out: on the first request it is as likely a wrong
	// address, which should fail where somebody sees it.
	answered := false

	for {
		got, err := client.Enroll(ctx, key, n.nodeID, token)
		switch {
		case errors.Is(err, transport.ErrPending):
			if !wait {
				fmt.Println("the request is waiting for an operator to accept it.")
				fmt.Printf("on the hub: halostat-hub keys accept %s\n", n.nodeID)
				fmt.Println("run this again, or pass --wait, once it has been accepted.")
				// Exit 2 rather than 0: nothing is wrong, and nothing
				// has finished either, and a script that treats those
				// the same will start a node that cannot talk.
				return 2
			}
			answered = true
			fmt.Printf("waiting for an operator to accept %s...\n", fingerprint)
			select {
			case <-time.After(interval):
			case <-ctx.Done():
				return 1
			}
			continue
		case err != nil && isRateLimited(err):
			// The hub is limiting enrollment from this address (issue
			// 321, M-06), and has decided nothing about this request: a
			// wait is the answer, not a refusal. Under --wait it waits
			// as long as the hub asked, and at least its own interval;
			// without, it says so and stops, as a pending answer does.
			after, _ := transport.RateLimited(err)
			if !wait {
				fmt.Printf("the hub is limiting enrollment requests from this address: %v\n", err)
				fmt.Println("run this again later, or pass --wait to retry until it is admitted.")
				return 2
			}
			answered = true
			after = max(after, interval)
			fmt.Printf("the hub is limiting enrollment from this address; trying again in %s\n", after)
			select {
			case <-time.After(after):
			case <-ctx.Done():
				return 1
			}
			continue
		case err != nil && answered && transport.Unreachable(err):
			fmt.Printf("the hub is not answering (%v); still waiting\n", err)
			select {
			case <-time.After(interval):
			case <-ctx.Done():
				return 1
			}
			continue
		case err != nil:
			// A refusal is final for this key, so it is dropped and the
			// node keeps the identity it had; anything else -- the hub
			// unreachable, a 5xx -- keeps it for the next attempt.
			var refused *transport.RefusedError
			if pending && errors.As(err, &refused) {
				_ = os.Remove(files.Path(pendingKeyFile))
				cli.Fatalf("%v\nthe new key was discarded; this node keeps the certificate and key it had", err)
			}
			cli.Fatalf("%v", err)
		}

		// The hub ended any ML-DSA-87 certificate this node held when it
		// issued this one (5.804.3), and enrollment asks for none, so the
		// old pair goes before anything is installed. Kept, it would be
		// presented, revoked, on every connection that shows the node the
		// ML-DSA-87 chain; the next renewal asks for a new one (5.804.5).
		if err := renewal.RemovePQIdentity(files); err != nil {
			cli.Fatalf("this node's old ML-DSA-87 certificate, which the hub has just ended, could not be removed: %v\n"+
				"remove %s and %s, then run this again", err, files.Path(pki.NodePQCertFile), files.Path(pki.NodePQKeyFile))
		}
		if pending {
			// The certificate first and the key second, so that an
			// interruption leaves something Recover can finish.
			if err := renewal.InstallIdentity(files, got, client.CAs, func() error { return installPendingKey(files) }); err != nil {
				cli.Fatalf("%v", err)
			}
		} else if err := renewal.WriteIdentity(files, got, client.CAs); err != nil {
			cli.Fatalf("%v", err)
		}
		fmt.Printf("enrolled: %s\n", files.Path(pki.NodeCertFile))
		// SPEC 7.2: the identity is pinned at first enrollment, so a
		// DNS or DHCP change afterwards does not produce a second node.
		if n.cfg.Bool("node_id_caching", true) {
			if err := pinNodeID(args, n.nodeID); err != nil {
				n.log.Warn("could not pin the node identity", "error", err.Error())
			}
		}
		return 0
	}
}

// pendingKeyFile holds a key `enroll --force` generated and the hub has
// not yet issued a certificate for.
const pendingKeyFile = pki.NodeKeyFile + ".pending"

// nodeKey loads the node's private key, or generates one, and says
// whether it is a pending one. The key never leaves the node, which is
// the property the whole section rests on.
//
// **A forced key waits beside the identity, not in it** (issue 321,
// M-25). --force moved node.key aside and wrote the new one before the
// hub had answered, while node.crt stayed: if the hub said pending, was
// unreachable, or the run was interrupted, the pair no longer matched,
// and every later `enroll` -- with --force or without, which is what the
// message tells the operator to run -- and the next `connect` died on
// "do not go together". The new key now goes to node.key.pending and is
// installed only when a certificate arrives for it, so the node keeps a
// working identity throughout; a later `enroll` continues the request
// with the same key, which is the fingerprint the hub is holding.
func nodeKey(files pki.Files, args *cli.Args, force bool) (crypto.Signer, bool, error) {
	if !force && files.Exists(pendingKeyFile) {
		key, err := files.ReadKey(pendingKeyFile)
		return key, true, err
	}
	if files.Exists(pki.NodeKeyFile) && !force {
		key, err := files.ReadKey(pki.NodeKeyFile)
		return key, false, err
	}
	alg, err := pki.ParseKeyAlgorithm(args.Flag("key-algorithm", string(pki.ECDSAP384)))
	if err != nil {
		return nil, false, err
	}
	key, err := pki.GenerateKey(alg)
	if err != nil {
		return nil, false, err
	}
	if !files.Exists(pki.NodeKeyFile) && !files.Exists(pki.NodeCertFile) {
		// A first enrollment: there is no identity to keep working, so
		// the key goes where it will live.
		if err := files.WriteKey(pki.NodeKeyFile, key); err != nil {
			return nil, false, err
		}
		return key, false, nil
	}
	// --force again starts again: an older pending key was never issued
	// against, so it is replaced rather than kept.
	_ = os.Remove(files.Path(pendingKeyFile))
	if err := files.WriteKey(pendingKeyFile, key); err != nil {
		return nil, false, err
	}
	return key, true, nil
}

// installPendingKey makes the pending key the node's, once the hub has
// issued against it, moving the previous key aside as --force always has.
// The caller writes the certificate straight after, as renewal does.
func installPendingKey(files pki.Files) error {
	if files.Exists(pki.NodeKeyFile) {
		// WriteKey refuses to overwrite, deliberately. --force is the
		// operator saying to start again, so the old key is moved aside
		// rather than destroyed.
		aside := files.Path(pki.NodeKeyFile) + "." + time.Now().UTC().Format("20060102T150405")
		if err := atomicfile.Rename(files.Path(pki.NodeKeyFile), aside); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "the previous key is at %s\n", aside)
	}
	return atomicfile.Rename(files.Path(pendingKeyFile), files.Path(pki.NodeKeyFile))
}

func pinNodeID(args *cli.Args, nodeID string) error {
	path := filepath.Join(args.Flag("root", config.DefaultRoot), "node_id")
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	return os.WriteFile(path, []byte(nodeID+"\n"), 0o644)
}

// runRenew is SPEC 7.4's renewal: no operator, no token, on the
// authenticated connection the node already has.
func runRenew(args *cli.Args) int {
	n := setup(args)
	client, files := n.hubClient(args)
	if client.Cert == nil {
		cli.Fatalf("this node holds no certificate to renew; `halostat-node enroll` is the first step")
	}
	cert, err := files.ReadCert(pki.NodeCertFile)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if !args.Bool("force", false) && !needsRenewal(cert) {
		fmt.Printf("the certificate is good until %s; renewal is due at half its life\n",
			cert.NotAfter.UTC().Format(time.RFC3339))
		return 0
	}

	// --key-algorithm chooses; without it the new key is the kind the
	// node already holds. See renewIdentity.
	var alg pki.KeyAlgorithm
	if v := args.Flag("key-algorithm", ""); v != "" {
		if alg, err = pki.ParseKeyAlgorithm(v); err != nil {
			cli.Fatalf("%v", err)
		}
	}
	fresh, aside, err := n.renewIdentity(args, alg)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	fmt.Printf("renewed: %s expires %s\n", n.nodeID, fresh.NotAfter.UTC().Format(time.RFC3339))
	fmt.Fprintf(os.Stderr, "the previous key is at %s\n", aside)
	return 0
}

// needsRenewal is the halfway point of SPEC 7.4, the rule the hub
// renews its own certificate by too.
func needsRenewal(cert *x509.Certificate) bool {
	return pki.DueForRenewal(cert, time.Now())
}

// runConnect opens the subscribe stream and stays on it.
//
// Jobs that arrive are queued for the executor and run, and their returns are
// posted back; the loop at the end holds the stream and reconnects when it
// ends. (This comment said the build carried the transport and not yet the
// work, and a job arriving was refused. That stopped being true long ago.)
func runConnect(args *cli.Args) int {
	// Before setup, which opens the log file and the configuration.
	inherited := cli.CloseInheritedDescriptors()
	n := setup(args)
	n.log.Info("closed descriptors inherited from the process that started the node",
		"closed", inherited)
	// Before the hub is attached, so that the first pillar read is
	// compared with what the last one said.
	n.startPillarQuiesce()
	client, _ := n.hubClient(args)
	if client.Cert == nil {
		cli.Fatalf("this node is not enrolled; `halostat-node enroll` is the first step")
	}

	// The hub's tree replaces the node's own, unless --local says
	// otherwise. A node with a hub should be applying the tree the hub
	// serves; SPEC section 13. A root flag does not say otherwise here,
	// as it does for a one-shot command: see warnRootsWithoutLocal.
	n.warnRootsWithoutLocal(args)
	n.attachToHub(args, client)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The opt-in profiling socket (SPEC 26.5), up before the first job can
	// arrive and removed on every way out of this function.
	defer n.startDebugSocket(ctx)()

	// The exporter's goroutine, for as long as the agent runs. `main`
	// exits through `exitWith`, which drains it: an agent stopped by a
	// service manager must not lose the last batch, which is usually the
	// one holding whatever went wrong just before it stopped.
	n.startTracing()

	// Said at startup rather than only when a job is refused: an estate
	// that has configured this needs to be able to see that a node
	// agrees, without dispatching something to find out.
	n.log.Info(n.signatureSummary(), "component", "jobsign",
		"require_job_signature", n.signatureRequired.String(),
		"signer_keys", len(n.signerKeyList))
	n.log.Info(n.treeSignatureSummary(), "component", "treesign")

	// SPEC 25.7's record, opened before anything can be accepted and
	// closed on the way out. A failure to open is loud and is not fatal:
	// see startEvidence.
	n.startEvidence()
	defer n.stopEvidence("the agent stopped")
	// The anchor reporter, which reads the client afresh for each
	// report: see startAnchoring.
	n.startAnchoring(ctx, func() *transport.Client {
		c, _ := n.hubClient(args)
		return c
	})

	// The render sandbox child, ended deliberately rather than left to
	// notice its stdin has gone. `closeRenderSandbox` was written and
	// nothing called it; the child does exit on EOF when this process
	// does, so this is about the graceful stop being graceful -- the
	// child is reaped here, in this process's own time, instead of
	// depending on the order in which a dying process's pipes are torn
	// down. It is a no-op when no render ever started one.
	// DIVERGENCE 5.144.
	defer n.closeRenderSandbox()
	n.reportRenderIsolation()

	// The executor runs jobs; the loop below reads the stream. They are
	// separate goroutines with a bounded queue between them, per SPEC
	// 9.6, so a state run that takes ten minutes does not stop the node
	// hearing a revocation.
	returns := make(chan *job.Return, 64)
	n.openReturnSpool()
	n.reconnected = make(chan struct{}, 1)
	exec := newExecutor(n, int(n.cfg.Int("job_queue_depth", 16)), func(ret *job.Return) {
		select {
		case returns <- ret:
		default:
			if n.keepReturn(n.fitReturn(ret)) {
				return
			}
			n.log.Error("dropping a return because the return queue is full",
				"jid", string(ret.JID))
			n.metrics.countDroppedReturn()
		}
	})
	n.executor = exec
	n.metrics.gauge("halostat_node_job_queue_depth",
		"Jobs waiting for the executor.",
		func() float64 { return float64(exec.Depth()) })
	n.metrics.gauge("halostat_node_return_queue_depth",
		"Returns waiting to be posted to the hub.",
		func() float64 { return float64(len(returns)) })
	n.registerEvidenceMetrics()
	metricsFailed := func(err error) {
		// Warned rather than fatal, and named: a node that refused to
		// start over its metrics certificate or a port already in use
		// would be one no highstate could reach to fix either. The
		// absence shows up at the scraper as a target that is down,
		// which is the signal that belongs there.
		n.log.Warn("the metrics endpoint is not serving",
			"listen", n.metrics.listen, "error", err.Error())
	}
	n.metrics.info = func(msg string, kv ...any) { n.log.Info(msg, kv...) }
	n.metrics.warn = func(msg string, kv ...any) { n.log.Warn(msg, kv...) }
	go n.metrics.serve(ctx, metricsFailed, func(addr string) {
		n.log.Info("metrics listening", "address", addr,
			"client_certificate_required", n.metrics.requiresClientCert())
	})
	go exec.Run(ctx.Done())
	n.streams = &streamReturns{}
	posted := make(chan struct{})
	go func() {
		defer close(posted)
		n.postReturns(ctx, args, returns)
	}()
	go n.refreshGrains(ctx, args)
	go n.keepRenewed(ctx, args)
	n.startBeacons(ctx)
	n.startSchedule(ctx)
	n.startMine(ctx)

	pace := nodelink.NewReconnect(n.cfg.Int("hub_tries", 0))

	for ctx.Err() == nil {
		pace.Attempting()
		// Rebuilt on every reconnect so that a renewal that happened while
		// this process was running takes effect: the certificate is
		// read from disk here, not once at startup.
		client, _ = n.hubClient(args)
		// Attached again on every attempt, not once at startup. See
		// attachToHub.
		n.attachToHub(args, client)
		n.log.Info("connecting", "hub", client.HubURL)
		n.metrics.countConnect()
		// The head is reported once the hub has accepted the stream,
		// which is the first moment this node is known to be talking to
		// a hub that will take it -- and, after an outage, the moment
		// to anchor whatever was recorded while it was away.
		err := client.SubscribeOpened(ctx, transport.SubscribeRequest{
			NodeID:  n.nodeID,
			Grains:  grainsJSON(n),
			Version: version.String(),
		}, func() {
			// The hub has accepted the stream: the failures before it are
			// over, for `hub_tries` and for the backoff.
			pace.Opened()
			// Returns go on this stream's connection from now until it
			// ends (streamReturns).
			n.streams.opened(n, client)
			n.requestAnchor()
			select {
			case n.reconnected <- struct{}{}:
			default:
			}
		}, func(msg transport.Message) error {
			return n.handle(msg)
		})
		n.streams.ended()
		n.metrics.countDisconnect()
		if ctx.Err() != nil {
			break
		}
		if errors.Is(err, errRevoked) {
			// Reconnecting after a revocation is not a retry, it is a
			// node that will not take no for an answer. It stops, and
			// takes the secrets it was given with it.
			n.clearPillarStore()
			return 1
		}
		if transport.CertificateRefused(err) {
			// The same answer as the revoke message, given to a node that
			// was not connected to hear that: started again by its
			// supervisor or a reboot, it is refused at the handshake.
			// This retried it as an outage, for ever under the default
			// hub_tries, so RestartPreventExitStatus=1 and OpenRC's
			// respawn cap -- both waiting for an exit 1 -- never saw one
			// (issue 839). Only the alerts no retry can change exit here;
			// transport.CertificateRefused says which, and why an expired
			// certificate or a hub that lacks this node's CA still retry.
			// Go's HTTP/2 client sometimes loses the alert and says only
			// that the connection could not be established; that attempt
			// is retried like an outage, and the next one reads the alert
			// (DIVERGENCE 5.730).
			//
			// The fix names the hub's `keys delete` before `enroll --force`:
			// the hub refuses a request for a name it holds under another
			// key, deliberately, so `enroll --force` on its own is refused
			// until the record is gone (issue 880).
			n.log.Error("the hub refused this node's certificate, so this node will not retry: "+
				"its enrollment was revoked, or the hub will not accept this certificate",
				"hub", client.HubURL, "error", err.Error(),
				"fix", "if this node should be in the fleet, delete its record on the hub: "+
					"halostat-hub keys delete "+n.nodeID+", then enrol it again here: halostat-node enroll --force")
			n.clearPillarStore()
			return 1
		}
		if err != nil {
			n.log.Warn("the stream ended", "error", err.Error())
		} else {
			// A clean end is the hub asking for a reconnection, so the
			// next attempt is not backed off.
			n.log.Info("the hub closed the stream")
		}
		wait, giveUp := pace.Ended(err == nil)
		if giveUp {
			n.log.Error("giving up", "attempts", pace.Attempts())
			return 1
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}
	}
	// A stop waits for postReturns to write down what it had not sent.
	<-posted
	n.log.Info("stopped")
	return 0
}

// refreshGrains re-collects this node's facts on the configured
// interval and pushes them.
//
// Without it the hub's idea of a node is as old as its last
// connection, and a node that has been up for a month is targeted on
// month-old facts. SPEC 8.3's `grain_stale_after` annotates that
// hazard; this is what stops it arising.
func (n *node) refreshGrains(ctx context.Context, args *cli.Args) {
	interval := n.cfg.Duration("grains_refresh_interval", 30*time.Minute)
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		root := args.Flag("root", config.DefaultRoot)
		fresh, warnings := grains.Collect(grainOptions(n.cfg, n.nodeID, root))
		for _, w := range warnings {
			n.log.Warn(w.String(), "component", "grains")
		}
		n.setGrains(fresh)
		encoded := encodeGrains(fresh, n.log.Warn)
		if encoded == nil {
			continue
		}
		client, _ := n.hubClient(args)
		if err := client.PushGrains(ctx, transport.GrainsRequest{
			Grains: encoded, Version: version.String(),
		}); err != nil && ctx.Err() == nil {
			n.log.Warn("could not push refreshed grains", "error", err.Error())
			continue
		}
		n.log.Debug("pushed refreshed grains", "keys", fresh.Len())
	}
}

// grainsJSON encodes the node's facts through the ordered model's own
// codec, so a 64-bit grain arrives at the hub as the integer it is.
func grainsJSON(n *node) json.RawMessage {
	return encodeGrains(n.grainsNow(), n.log.Warn)
}

// encodeGrains encodes a node's grains, leaving out the ones that cannot be
// encoded and saying which.
//
// A grain that has no JSON form -- a NaN or an infinity from a probe that
// divided by zero, a type the codec does not know -- failed the encode of the
// whole mapping, and the caller then sent no grains at all: a warning that
// named nothing, and a hub that kept the node's old grains (DIVERGENCE 5.523)
// or, for the refresh, was never told the new ones. Every other grain was
// lost for the sake of one. Now the mapping is tried whole, and only if that
// fails is it encoded a key at a time, each failing key named in the warning
// and left out. Left out and not sent as null: a null grain would match a
// target that asks for the grain to be unset, which is a statement the node
// did not make (DIVERGENCE 5.534).
func encodeGrains(m *value.Map, warn func(msg string, args ...any)) json.RawMessage {
	raw, err := value.EncodeJSON(m, 0)
	if err == nil {
		return raw
	}
	kept := value.NewMap(m.Len())
	var dropped []string
	for _, e := range m.Entries() {
		if _, err := value.EncodeJSON(e.Val, 0); err != nil {
			dropped = append(dropped, value.KeyString(e.Key))
			continue
		}
		kept.Set(e.Key, e.Val)
	}
	raw, err2 := value.EncodeJSON(kept, 0)
	if err2 != nil {
		warn("could not encode grains for the hub", "error", err2.Error())
		return nil
	}
	warn("some grains cannot be encoded and are left out of what the hub is told, so it has no value for them",
		"grains", strings.Join(dropped, ","), "error", err.Error())
	return raw
}

// attachToHub points this node at the hub's tree, pillar, bus, and
// mine.
//
// Called on every connection attempt rather than once at startup, which
// is what it used to be. A node that starts before its hub is listening
// falls back to its own roots, and then stayed there for the life of
// the process -- managing itself from whatever local tree it happened
// to have, long after the hub came up and it reconnected successfully.
// In an estate where a hub and its nodes reboot together, that is the
// node most likely to win the race, and the only sign of it is one
// warning at startup.
//
// The bus and the mine are simply re-pointed at the current client,
// because the client is rebuilt on every reconnect and the old one
// holds a certificate that may since have been renewed. The tree and
// the pillar each cost a probe, so they are attempted only while they
// are not attached.
func (n *node) attachToHub(args *cli.Args, client *transport.Client) {
	if args.Bool("local", false) {
		return
	}
	n.link().set(client)
	n.useHubEvents(client)
	n.useHubMine(client)
	if !n.hubTree {
		n.useHubTree(client)
	} else {
		n.refreshTreeListing()
	}
	if n.hubPillar == nil {
		n.useHubPillar(client)
	}
}

// nodeHashType is the `hash_type` a node asks "do I already have this?"
// with, or sha256 when the configured one is not a hash it can compute.
//
// The hub refuses an unknown value at start (serve.go). A node did not
// look: a typo such as `sha-384` left every entity tag empty, so the hub
// sent every file in full on every run, and nothing said why (issue
// 1264, DIVERGENCE 5.987). It warns and falls back rather than stopping,
// because a node that cannot start cannot be fixed by the hub that would
// deliver the corrected setting, and the setting decides only whether a
// transfer can be skipped: every body is checked against the hub's own
// algorithm whatever this says.
func nodeHashType(configured string, warn func(string, ...any)) string {
	if err := fileserver.CheckHashType(configured); err != nil {
		warn("hash_type is not usable, so this node asks the hub about its cached files with sha256",
			"hash_type", configured, "error", err.Error())
		return "sha256"
	}
	return configured
}

// useHubTree points the node at the file server rather than at its own
// directories.
//
// The environments come from the hub's manifest at first use. A hub
// that cannot be asked leaves the node on its local tree with a warning
// rather than failing: a node that stops managing itself because the
// file server is briefly unreachable is worse than one that applies the
// tree it already has.
func (n *node) useHubTree(client *transport.Client) {
	// Set here as well as in attachToHub: a one-shot command reaches this
	// directly, with no connection loop to set it.
	n.link().set(client)
	cacheDir := nodeCacheDir(n.cfg)
	remote := fileserver.NewRemote(n.link(), cacheDir, nil)
	remote.HashType = nodeHashType(n.cfg.String("hash_type", "sha256"), n.log.Warn)
	remote.Unreachable = transport.Unreachable
	remote.Warn = n.log.Warn

	m, err := remote.ManifestFor(n.env, "")
	if err != nil {
		n.log.Warn("the hub is not serving files; this node will apply its own tree",
			"error", err.Error())
		return
	}
	remote.Environments = []string{n.env}
	// After the probe above, which asks the hub whether it serves files
	// at all and must not pin a signed revision to the agent.
	remote.Guard = n.treeGuard
	n.files = remote
	n.hubRemote = remote
	n.hubTree = true
	n.log.Info("compiling against the hub's tree",
		"env", n.env, "files", len(m.Files), "cache", cacheDir)
}

// refreshTreeListing keeps the saved listing of the hub's tree current.
//
// The listing is what a recursive state lays out from during an outage, and a
// node that listed the tree once, at connect, would use the month-old one. So
// it is asked for before a state run and on a reconnect. Failure costs nothing:
// the saved one is what is wanted then.
func (n *node) refreshTreeListing() {
	if n.hubRemote != nil {
		n.hubRemote.RefreshListing(n.env)
	}
}

// useHubIfConfigured points a one-shot command at the hub, the way
// `salt-call` uses its master unless told `--local`. // lexicon:allow
//
// A node with no hub, one told `--local` or given a root flag (see
// localRequested), or one that has not enrolled works from its own
// roots exactly as before. A hub that cannot be reached is a warning
// and a local compilation rather than a failure: `pillar items` during
// an outage should still answer.
func (n *node) useHubIfConfigured(args *cli.Args) {
	if localRequested(args) {
		return
	}
	if args.Flag("hub", n.cfg.String("hub", "")) == "" {
		return
	}
	files := n.pkiFiles(args)
	if !files.Exists(pki.NodeCertFile) || !files.Exists(pki.CACertFile) {
		return
	}
	client, _ := n.hubClient(args)
	n.useHubTree(client)
	n.useHubPillar(client)
	n.useHubEvents(client)
	n.useHubMine(client)
}

// localRequested is whether a one-shot command was told to work from
// this node's own roots: `--local`, or a `--file-root` or
// `--pillar-root`, which `--help` has always said imply it.
//
// They did not. Only `--local` was consulted, so on a node with a hub
// configured and a certificate, `pillar items --pillar-root <dir>`
// printed the hub's pillar and `state show_sls x --file-root <dir>` said
// `x` was not found: the flag was read and built into a set of roots,
// and then the hub's tree and pillar were put in front of them. A node
// with no hub never showed it, because that node is local whatever the
// flags say -- and that is the only kind of node the CLI tests ran.
//
// Either flag makes the whole invocation local, tree and pillar both,
// rather than only the half it names. Half-local is a combination
// nothing would tell the operator they had: a local tree rendered
// against the hub's pillar is exactly the result that looks plausible
// and is not what either place would produce. It is also what the help
// text says, and `--local` is the existing word for it.
//
// The flags are read through repeatedFlag, as rootsFrom reads them, so
// that the two cannot disagree about whether a flag was given: a value
// that builds no roots does not imply local roots either.
//
// `connect` does not use this; see warnRootsWithoutLocal.
func localRequested(args *cli.Args) bool {
	return args.Bool("local", false) ||
		len(repeatedFlag(args, "file-root")) > 0 ||
		len(repeatedFlag(args, "pillar-root")) > 0
}

// warnRootsWithoutLocal is `connect` given a root flag and not
// `--local`.
//
// The one-shot commands treat a root flag as `--local`. The agent does
// not, and says so rather than doing either thing silently. On `connect`
// a root flag has always meant what it still means: the tree and the
// pillar this node falls back on while the hub serves none (useHubTree,
// useHubPillar). A unit file that carries `--file-root` for that reason
// is running an agent that applies the hub's tree today, and making the
// flag imply `--local` here would turn that agent local on its next
// restart -- a node that quietly stops applying what the hub serves,
// with nothing failing anywhere. Refusing the combination would be
// louder and worse: an agent that will not start is a node nobody is
// managing. A warning at startup changes nothing about what runs and
// tells the operator what the flag is doing, and `--local` is there for
// the one who meant it.
func (n *node) warnRootsWithoutLocal(args *cli.Args) {
	if args.Bool("local", false) {
		return
	}
	var given []string
	for _, flag := range []string{"file-root", "pillar-root"} {
		if len(repeatedFlag(args, flag)) > 0 {
			given = append(given, "--"+flag)
		}
	}
	if len(given) == 0 {
		return
	}
	n.log.Warn("--file-root and --pillar-root do not make a connected agent local; "+
		"they are the roots it falls back on while the hub serves none. "+
		"Pass --local to work from them",
		"given", strings.Join(given, ","))
}

// useHubEvents lets a module on this node put a record on the hub's
// bus, which is what `event.send` is.
func (n *node) useHubEvents(client *transport.Client) {
	n.events = hubEvents{client: client, log: n.log}
}

// hubEvents forwards an event to the hub.
type hubEvents struct {
	client *transport.Client
	log    *hlog.Logger
}

func (h hubEvents) Send(tag string, data map[string]any) error {
	var encoded json.RawMessage
	if len(data) > 0 {
		raw, err := value.EncodeJSON(data, 0)
		if err != nil {
			return fmt.Errorf("the event payload will not encode: %w", err)
		}
		encoded = raw
	}
	res, err := h.client.SendEvent(context.Background(), transport.EventRequest{
		Tag:  tag,
		Data: encoded,
	})
	if err != nil {
		return err
	}
	h.log.Debug("event sent", "tag", res.Tag, "offset", res.Offset)
	return nil
}

// useHubPillar points pillar compilation at the hub.
//
// pillarRequest is what this node asks the hub for. all is `pillarenv`
// unset: every environment's pillar, merged, with env only the one the
// node runs in. One function for the probe and every later fetch, so the
// two cannot ask for different pillars. DIVERGENCE 5.288.
func (n *node) pillarRequest(env string, all bool, grains json.RawMessage) transport.PillarRequest {
	return transport.PillarRequest{NodeID: n.nodeID, Env: env, AllEnvs: all, Grains: grains}
}

// A hub that compiles no pillar leaves the node on its own roots: an
// estate migrating one piece at a time should not lose its pillar the
// moment it enrols.
func (n *node) useHubPillar(client *transport.Client) {
	n.link().set(client) // See useHubTree.
	n.removePillarStoreIfDisabled()
	grains, err := value.EncodeJSON(n.grainsNow(), 0)
	if err != nil {
		n.log.Warn("could not encode grains for the hub", "error", err.Error())
		return
	}
	probe, err := client.Pillar(context.Background(), n.pillarRequest(n.pillarEnv, n.pillarAll, grains))
	if err != nil {
		if transport.CodeOf(err) == transport.CodeNoPillar {
			// The hub does not do pillar. Falling back to this node's
			// own roots is the point: an estate migrating one piece at
			// a time should not lose its pillar the moment it enrols.
			n.log.Warn("the hub compiles no pillar; this node will compile its own",
				"error", err.Error())
			return
		}
		// The hub does do pillar, and this probe did not get any.
		// Falling back to this node's own roots would substitute an
		// empty local pillar for the real one and let every state that
		// reads pillar render against nothing — a file written with no
		// users in it, an authorized_keys with no keys, reported as a
		// successful convergence. So the node is still pointed at the
		// hub, and anything reading pillar fails saying why while
		// `test.ping` keeps answering.
		//
		// It is pointed at the *fetcher* rather than at this error.
		//
		// It used to be the error: `failure := err` and a closure
		// returning it for ever. That turned a moment into a permanent
		// state. The probe happens on reconnect, the likeliest reason
		// for a reconnect is that the hub restarted, and the likeliest
		// moment to probe is while it is still coming up — so a node
		// would attach a "connection refused" from 14:59 and report it
		// on every pillar read until somebody restarted the agent, with
		// the hub healthy the whole time. Reproduced by restarting a
		// hub under a connected node.
		//
		// The fetcher answers from the last known good pillar when no hub
		// answers at all. That is not the fallback refused above: it is
		// the pillar this hub compiled for this node, not an empty one.
		//
		// `attachToHub` does not help, because its guard asks whether
		// `hubPillar` is set and a permanent-failure closure is set.
		// Making the closure do the work means the next job recovers on
		// its own and the error an operator reads is the one happening
		// now.
		n.log.Error("this node's pillar could not be fetched from the hub; "+
			"states that read pillar use the last known good one if this node "+
			"holds it, and fail otherwise",
			"error", err.Error())
	} else {
		n.log.Info("pillar comes from the hub", "env", probe.Env, "sls", len(probe.SLS))
	}

	// Said once rather than on every read, for the case below: a node
	// that has fallen back to its own roots should say so, and should
	// not say so once a minute for ever.
	var saidNoPillar sync.Once
	n.hubPillar = func(env string, all bool) (*value.Map, error) {
		// Asked again for every run rather than cached: pillar is
		// where an operator changes a value expecting the next
		// highstate to use it, and a cache would mean it does not.
		res, err := n.link().client().Pillar(context.Background(), n.pillarRequest(env, all, grains))
		if err != nil {
			if transport.CodeOf(err) == transport.CodeNoPillar {
				// The answer the probe would have acted on, arriving
				// later because the probe could not be made. Without
				// this, a node that reconnected while its hub was
				// restarting would report an error on every pillar read
				// against a hub that simply does not do pillar — the
				// fallback above having been decided, once, on a
				// question nobody could answer at the time.
				saidNoPillar.Do(func() {
					n.log.Warn("the hub compiles no pillar; this node will compile its own",
						"error", err.Error())
				})
				// The environment asked for, not the one this closure's
				// node was started in: n is the agent, and a job asking
				// for another pillarenv runs on a copy of it that the
				// closure never sees. It compiled the agent's own
				// environment, so a job's pillarenv (and its saltenv,
				// which moves the pillar environment too) was ignored on
				// a hub that compiles no pillar. DIVERGENCE 5.716.
				return n.compileLocalPillarIn(env, all)
			}
			if transport.Unreachable(err) {
				if m, ok := n.lastKnownGoodPillar(env, all); ok {
					return m, nil
				}
			} else {
				n.forgetPillarIfRefused(err)
			}
			return nil, err
		}
		decoded, err := value.DecodeJSON(res.Pillar)
		if err != nil {
			return nil, fmt.Errorf("the pillar the hub sent is not readable: %w", err)
		}
		m, ok := decoded.(*value.Map)
		if !ok {
			return nil, fmt.Errorf("the pillar the hub sent is not a mapping")
		}
		n.seedPillarSecrets(m, res.Secrets)
		n.keepPillar(env, all, res)
		return m, nil
	}
}

// acceptJob turns a stream message into a job and queues it, or
// returns the refusal.
//
// SPEC 6.3: a node refuses a replayed, expired, or malformed job with a
// structured refusal rather than dropping it, because an operator
// watching a job that vanished learns nothing.
func (n *node) acceptJob(msg transport.Message) {
	j := &job.Job{
		JID:   job.ID(msg.JID),
		Fun:   msg.Fun,
		Arg:   msg.Arg,
		Kwarg: msg.Kwarg,
		Env:   msg.Env,
		Nonce: msg.Nonce,
		// The hub's trace, so that this node's spans continue it rather
		// than starting a second one beside it. Empty from a hub that is
		// not tracing, or one older than this field, and an empty parent
		// starts a root -- which is what an untraced hub should produce.
		TraceParent: msg.TraceParent,
		// What the hub says about who asked, for the evidence record.
		// Claimed, never authenticated: a node authenticates the hub and
		// nothing behind it.
		Submitter:  msg.Submitter,
		OnBehalfOf: msg.OnBehalfOf,
		// What the operator asked for and the signature covers. A hub
		// older than signed targeting sends neither, and a node that
		// requires a signature refuses by name rather than silently
		// verifying against an empty target.
		Target:     msg.Target,
		TargetKind: msg.TargetKind,
		Signature:  msg.Signature,
		Parallel:   msg.Parallel,
	}
	if msg.Expires != "" {
		expires, err := time.Parse(time.RFC3339Nano, msg.Expires)
		if err != nil {
			n.refuse(j, fmt.Errorf("the job's expiry %q is not a timestamp: %w", msg.Expires, err))
			return
		}
		j.Expires = expires
	}
	if n.executor == nil {
		n.refuse(j, errors.New("this node is not running jobs"))
		return
	}
	if err := n.executor.Offer(j); err != nil {
		n.refuse(j, err)
		return
	}
}

// refuse files a refusal as a return, and records it.
//
// Every path that will not run a job arrives here, which is why the
// evidence record is written here rather than at each of them: a job with
// an unparseable expiry, a node that is not running jobs, a replay, and a
// full queue are four different refusals and all four are things a hub
// asked this node to do.
//
// Recorded before the two early returns below. A malformed job carrying no
// identifier cannot be answered and is exactly the kind of thing worth
// having a record of.
func (n *node) refuse(j *job.Job, err error) {
	n.log.Warn("refusing a job", "jid", string(j.JID), "fun", j.Fun, "reason", err.Error())
	n.recordJobRefused(j, err)
	if n.executor == nil || j.JID == "" {
		return
	}
	select {
	case n.refusals <- refusalReturn(n, j, err):
	default:
	}
}

// postReturns sends finished returns to the hub, retrying a transient
// failure: a return that is lost because the connection blinked is a
// job that looks unresponsive for ever.
func (n *node) postReturns(ctx context.Context, args *cli.Args, returns <-chan *job.Return) {
	var via returnClient
	defer via.close()
	client := func() returnPoster {
		fresh, _ := n.hubClient(args)
		kept := via.use(fresh)
		return n.streams.poster(fresh, kept)
	}
	again := time.NewTicker(respoolEvery)
	defer again.Stop()
	for {
		select {
		case <-ctx.Done():
			for len(returns) > 0 {
				n.keepReturn(n.fitReturn(<-returns))
			}
			return
		case <-n.reconnected:
			n.sendSpooled(ctx, client())
		case <-again.C:
			if n.returnSpool != nil && n.returnSpool.Count() > 0 {
				n.sendSpooled(ctx, client())
			}
		case ret := <-returns:
			n.sendReturn(ctx, client(), ret)
		case ret := <-n.refusals:
			n.sendReturn(ctx, client(), ret)
		}
	}
}

// returnClient is the one hub client a node posts its returns with, kept
// from one return to the next while nothing it was built from changes.
//
// postReturns used to post each return with the client hubClient had
// just built, and each of those is a new http.Transport: a new TCP
// connection, a new TLS handshake, and -- since nothing closed it -- a
// connection left open and idle on the hub for IdleStreamTimeout (90 s)
// after the return was filed. A job to 5,000 nodes left 5,000 of them,
// on top of the 5,000 subscribe streams; two jobs inside 90 s, 10,000.
// simfleet copies the node, and on its first run on a dedicated hub
// (DIVERGENCE 5.279, step 1) the hub held 15,002 established
// connections and its resident memory went from about 900 MB holding
// the streams to 1.5 GB, which is what SPEC 30's 4 GiB row at 20,000
// would have been extrapolated from.
//
// hubClient is still called for every return, and what it read is
// compared with what the kept client was built from, so the node goes
// on doing what it did on a renewal or a CA rotation: the first return
// after either is posted with the new certificate, on a new connection,
// and the old client's idle connections are closed rather than left to
// time out. That is why this compares rather than using
// transport.Client.CertFiles, which would follow the certificate and
// not the CA or the hub's address, and why reading the disk again is
// kept: it is two small files a return, and it is what a renewal's
// interrupted install is finished by (renewal.Recover, in hubClient).
//
// It is the fallback, not the first choice: while the subscribe stream is
// open its own client is tried first (streamReturns), and this one is used
// when that has failed or does not match what hubClient read.
//
// Each is used by one goroutine only -- postReturns's, and the anchor
// reporter's (startAnchoring) -- so it has no lock.
type returnClient struct {
	cur *transport.Client
}

// use is the client to post with: the kept one if fresh describes the
// same hub, CA and certificate, and fresh otherwise.
func (r *returnClient) use(fresh *transport.Client) *transport.Client {
	if r.cur != nil && sameHubClient(r.cur, fresh) {
		return r.cur
	}
	r.close()
	r.cur = fresh
	return fresh
}

func (r *returnClient) close() {
	if r.cur != nil {
		r.cur.CloseIdleConnections()
	}
}

// streamReturns lets postReturns file returns on the subscribe stream's
// own connection, and fall back to returnClient's.
//
// 5.641 gave returns a connection of their own, kept between returns, and
// chose not to use the stream's: a stream that has stopped answering
// without closing would hold the returns until it reconnected. At 20,000
// nodes that second connection was most of what a job cost the hub -- a
// TLS handshake per node on the first job, about 1.9 s of the job and half
// its CPU, and about 1.9 GB of memory kept afterwards (DIVERGENCE 5.279,
// 2026-11-30). nodelink.StreamFirst keeps 5.641's safety: a post on the
// stream that fails without the hub answering moves that return, and the
// rest of the stream's, to the separate client, so a stream that dies
// silently costs one request's timeout, not every return until a reconnect.
//
// The stream's client is used only while it matches what hubClient reads
// for each return -- the same hub, CA and certificate -- so after a renewal
// returns go out with the new certificate on returnClient's new
// connection, as they did, until the stream reconnects with it.
//
// A pointer on the node, because a job runs on a shallow copy of it.
type streamReturns struct {
	live atomic.Pointer[liveStream]
	// kept is the returnClient's current client, which the live stream's
	// fallback posts with.
	kept atomic.Pointer[transport.Client]
}

// liveStream is one open stream's client and its StreamFirst, which
// remembers for the stream's life whether its client has been given up.
type liveStream struct {
	client *transport.Client
	first  *nodelink.StreamFirst
}

// opened records the stream that has just been accepted.
func (s *streamReturns) opened(n *node, client *transport.Client) {
	if s == nil {
		return
	}
	s.live.Store(&liveStream{client: client, first: &nodelink.StreamFirst{
		Stream: client,
		Fallback: nodelink.PosterFunc(func(ctx context.Context, ret any) error {
			kept := s.kept.Load()
			if kept == nil {
				return errors.New("there is no separate client to post the return with")
			}
			return kept.Return(ctx, ret)
		}),
		Failed: func(err error) {
			n.log.Warn("returns are posted on a separate connection until the stream reconnects: "+
				"a post on the stream's own connection failed without the hub answering", "error", err.Error())
		},
	}})
}

// ended forgets the stream, which has closed.
func (s *streamReturns) ended() {
	if s != nil {
		s.live.Store(nil)
	}
}

// poster is what to post the next return with: the live stream's
// StreamFirst when the stream is open and its client is the one fresh
// describes, and kept otherwise.
//
// A node with no streamReturns -- a test that drives postReturns alone --
// posts on kept, as before.
func (s *streamReturns) poster(fresh, kept *transport.Client) returnPoster {
	if s == nil {
		return kept
	}
	s.kept.Store(kept)
	if ls := s.live.Load(); ls != nil && fresh != nil && sameHubClient(ls.client, fresh) {
		return ls.first
	}
	return kept
}

// sameHubClient is whether a and b would open the same connection: the
// same address, the same name checked in the hub's certificate, the same
// CA, and the same certificate presented. The certificate stands for its
// key, which it binds.
func sameHubClient(a, b *transport.Client) bool {
	if a.HubURL != b.HubURL || a.ServerName != b.ServerName {
		return false
	}
	if !pki.SameCAs(a.CAs, b.CAs) {
		return false
	}
	if (a.Cert == nil) != (b.Cert == nil) {
		return false
	}
	if a.Cert == nil {
		return true
	}
	if len(a.Cert.Certificate) != len(b.Cert.Certificate) {
		return false
	}
	for i := range a.Cert.Certificate {
		if !bytes.Equal(a.Cert.Certificate[i], b.Cert.Certificate[i]) {
			return false
		}
	}
	return true
}

// returnPoster is the one method of transport.Client that sendReturn
// uses, so that a test can put the hub's own check behind it.
type returnPoster = nodelink.Poster

// sendReturn posts one return, retrying what may succeed on a retry. The
// retry is nodelink's, shared with simfleet so that the load a simulated
// fleet puts on a hub near saturation is a real fleet's.
func (n *node) sendReturn(ctx context.Context, client returnPoster, ret *job.Return) {
	ret = n.fitReturn(ret)
	err := nodelink.PostReturn(ctx, client, ret, func(err error) {
		n.log.Warn("could not post a return", "jid", string(ret.JID), "error", err.Error())
	})
	switch {
	case err == nil:
	case ctx.Err() != nil:
		n.keepReturn(ret)
	case errors.Is(err, nodelink.ErrGaveUp):
		if !n.keepReturn(ret) {
			n.log.Error("giving up on a return", "jid", string(ret.JID))
		}
	default:
		// The hub understood and said no. Retrying a refusal is how a
		// node spends its evening arguing with a hub that has already
		// answered.
		n.log.Warn("the hub refused a return",
			"jid", string(ret.JID), "error", err.Error())
	}
}

// fitReturn is ret, or the stand-in job.Return.Oversized for it when
// the hub would refuse it for its size.
//
// Measured here, before the post, because after it there is nothing to
// do: the hub's refusal is a 400 that names no job (it stops reading
// at the limit, before it knows whose return it was), it is permanent,
// and the node used to log one line and drop the return. The job had
// run, and the operator's `halostat-hub run` waited on an answer that
// never came. Seen in FreeBSD jails on 2026-11-08: a 60 MB state
// return from a node that had just replaced its own binary.
//
// The measure is transport.EncodeBody, which is the body post sends,
// and the limit is the one the hub's handler reads with; the test holds
// the boundary against transport.ReadJSON itself, so that the node and
// the hub cannot disagree about a return within a byte of it.
func (n *node) fitReturn(ret *job.Return) *job.Return {
	body, err := transport.EncodeBody(ret)
	size := len(body)
	if err != nil || size <= transport.MaxReturnBody {
		// An encoding error is post's to report, with its own words;
		// the stand-in would hide what is wrong with the return.
		return ret
	}
	n.log.Warn("a return is too large for the hub; sending a failure that says so instead",
		"jid", string(ret.JID), "fun", ret.Fun, "bytes", size, "limit", transport.MaxReturnBody,
		"job_success", ret.Success)
	return ret.Oversized(size, transport.MaxReturnBody)
}

// errRevoked ends the connect loop rather than restarting it.
var errRevoked = errors.New("this node's enrollment has been revoked")

// handle is what a node does with one message from the hub.
func (n *node) handle(msg transport.Message) error {
	switch msg.T {
	case transport.MsgPing:
		n.log.Debug("ping", "seq", msg.Seq)
	case transport.MsgEvent:
		n.log.Info("event", "tag", msg.Tag)
	case transport.MsgRevoke:
		// SPEC 7.4: the node stops. Deleting the key material is the
		// specified behaviour and is not done here, because a node that
		// erases its identity on an unauthenticated instruction is a
		// denial of service waiting to happen -- the message arrives on
		// a mutually authenticated stream, but the operator's intent
		// and a hub compromise look identical from here.
		n.log.Error("this node's enrollment has been revoked", "reason", msg.Reason)
		return errRevoked
	case transport.MsgReload:
		n.log.Info("the hub asked this node to reconnect", "reason", msg.Reason)
	case transport.MsgRenew:
		n.askRenewal(msg)
	case transport.MsgKill:
		// A job the executor has not started yet is dropped. One
		// already running finishes: a state run interrupted halfway
		// leaves a machine in neither state, which is worse than
		// finishing something an operator changed their mind about.
		if n.executor != nil {
			dropped := n.executor.Cancel(job.ID(msg.JID))
			n.log.Warn("a job was cancelled by the hub",
				"jid", msg.JID, "reason", msg.Reason, "dropped", dropped)
		}
	case transport.MsgJob:
		n.acceptJob(msg)
	case transport.MsgQuiesce, transport.MsgDrain:
		// Neither is part of the protocol (SPEC 6.2, DIVERGENCE
		// 5.699.1): no hub in this tree sends them, and a hub
		// quiesces a node through its pillar (DIVERGENCE 5.703). Earlier drafts
		// of SPEC named both, so a peer of another version may, and the
		// relay passes them down. Said at warn and by name, because an
		// operator who asked for a quiesce and saw nothing change has
		// to be able to find out why here; under the default case it
		// was one info line naming a type (5.699). A node is quiesced
		// by its own `quiesce` setting (DIVERGENCE 5.694) or by its
		// pillar's.
		n.log.Warn("the hub sent a message this node does not act on, so nothing changed",
			"type", msg.T, "reason", msg.Reason,
			"instead", "set quiesce in this node's pillar, or in its configuration and restart it")
	default:
		n.log.Info("message", "type", msg.T)
	}
	return nil
}

// isRateLimited is transport.RateLimited's yes or no.
func isRateLimited(err error) bool {
	_, ok := transport.RateLimited(err)
	return ok
}

// pinnedOnly is the certificates of certs whose fingerprint is want: what a
// node that has not pinned a CA yet may start trusting from a file it was
// handed. Everything else in the file is dropped, because the pin vouches
// for one CA and not for its neighbours (finding 24 of the 2026-12-10
// audit). Empty when none matches.
func pinnedOnly(want string, certs []*x509.Certificate) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, c := range certs {
		got, err := pki.FingerprintCert(c)
		if err != nil {
			return nil, err
		}
		if pki.FingerprintEqual(want, got) {
			out = append(out, c)
		}
	}
	return out, nil
}
