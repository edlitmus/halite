package main

import (
	"context"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/halostat/halostat/ext"
	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/bridge"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/extsigner"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/jobsign"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/runner"
	"github.com/halostat/halostat/internal/target"
	"github.com/halostat/halostat/internal/tlsauth"
	"github.com/halostat/halostat/internal/transport"
	"github.com/halostat/halostat/internal/value"
)

// operatorClient builds the connection `run` and `jobs` use.
//
// The operator authenticates with a certificate, not with the fact of
// being logged in on the hub: `halostat-hub run` reaching a hub over the
// network and one reaching it over loopback are the same request, and
// treating them differently is how an unauthenticated local path
// appears.
func operatorClient(args *cli.Args) *transport.Client {
	cfg, err := config.Load(config.Hub, config.LoadOptions{
		Path:         args.Flag("config", ""),
		Root:         args.Flag("root", config.DefaultRoot),
		AllowMissing: true,
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}
	// The hub's address is read first, so that one that cannot be used
	// is a usage error before any key material is looked for.
	listen := cfg.String("listen", fmt.Sprintf(":%d", transport.DefaultPort))
	address := args.Flag("hub", cfg.String("hub", ""))
	if address == "" {
		// The operator command line most often runs on the hub itself.
		address = defaultHubAddress(listen)
	}
	url, err := hubURL(address, listen)
	if err != nil {
		cli.Usagef("%v", err)
	}

	files := openHubFiles(args, cfg, nil)

	name := args.Flag("as", "")
	certPath := args.Flag("cert", "")
	keyPath := args.Flag("key", "")
	if certPath == "" || keyPath == "" {
		if name == "" {
			name = defaultOperator(files)
		}
		if name == "" {
			cli.Fatalf("no operator certificate was found in %s; `halostat-hub keys operator create <name>` makes one", files.Dir)
		}
		certPath = files.Path("operator-" + name + ".crt")
		keyPath = files.Path("operator-" + name + ".key")
	}

	pair, err := loadPair(certPath, keyPath)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	cas, err := files.ReadCAs(pki.CACertFile)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	// Said here, not left to the handshake's `bad certificate` (5.804.10).
	if err := tlsauth.RefusedP256("the hub's CA bundle, "+files.Path(pki.CACertFile)+",", cas...); err != nil {
		cli.Fatalf("%v", err)
	}
	if err := tlsauth.RefusedP256("the operator certificate "+certPath, pair.Leaf); err != nil {
		cli.Fatalf("%v", err)
	}
	pq := operatorPQPair(certPath, keyPath)
	if pq != nil && files.Exists(pki.PQCACertFile) {
		pqCA, err := files.ReadCert(pki.PQCACertFile)
		if err != nil {
			cli.Fatalf("%v", err)
		}
		cas = append(cas, pqCA)
	}

	return &transport.Client{
		HubURL:     url,
		CAs:        cas,
		Cert:       &pair,
		PQCert:     pq,
		ServerName: args.Flag("server-name", ""),
		Timeout:    operatorTimeout,
	}
}

// operatorPQPair is the ML-DSA-87 pair beside the P-384 one at certPath and
// keyPath (`keys operator create` writes both), or nil when there is none
// or it cannot be used. It is optional, as a node's is: the operator
// presents P-384 without it, and says why when one is there and unusable
// (DIVERGENCE 5.804.6).
//
// The ML-DSA-87 CA is trusted only beside a pair. A client that trusts it
// asks the hub for its ML-DSA-87 chain (transport.ALPNMLDSA87), and an
// operator holding only P-384 gains nothing from that chain.
func operatorPQPair(certPath, keyPath string) *tls.Certificate {
	if !strings.HasSuffix(certPath, ".crt") || !strings.HasSuffix(keyPath, ".key") {
		return nil
	}
	certPQ := pki.OperatorPQBase(strings.TrimSuffix(certPath, ".crt")) + ".crt"
	keyPQ := pki.OperatorPQBase(strings.TrimSuffix(keyPath, ".key")) + ".key"
	if _, err := os.Stat(certPQ); err != nil {
		return nil
	}
	if _, err := os.Stat(keyPQ); err != nil {
		return nil
	}
	pair, err := loadPair(certPQ, keyPQ)
	if err != nil {
		fmt.Fprintf(os.Stderr, "note: the ML-DSA-87 pair is not used, so P-384 is presented: %v\n", err)
		return nil
	}
	return &pair
}

// operatorTimeout bounds each request an operator command makes. It is a
// bound on one request, not on the work a request asks for: a command
// that waits for something longer -- `run` for its nodes, `orch run` for
// its run -- polls in requests this long (issue 815). A variable so that
// a test can shorten it.
var operatorTimeout = 30 * time.Second

// defaultOperator finds the one operator certificate in the key
// directory, and refuses to guess between several.
func defaultOperator(files pki.Files) string {
	// The same lister `doctor` checks the expiry of, so the credential
	// this presents is one that is being watched. pki.OperatorNames.
	names := files.OperatorNames()
	if len(names) == 1 {
		return names[0]
	}
	if len(names) > 1 {
		cli.Fatalf("there are %d operator certificates in %s (%s); say which with --as",
			len(names), files.Dir, strings.Join(names, ", "))
	}
	return ""
}

// hubURL is the address an operator command reaches the hub at: --hub
// (or the `hub` setting) as given when it names a scheme or a port, and
// otherwise that host on the port the hub's own `listen` names.
//
// It used to decide "has a port" by whether the address held a colon, and
// took the port as everything from the last colon of `listen`. Both are
// wrong for IPv6, where the colons are the address. A bare `--hub ::1`
// went out as https://::1, which is not a URL; `--hub [::1]` as
// https://[::1], on port 443 rather than the hub's; and a `listen: [::1]`
// with no port gave the port ":1]". net.SplitHostPort is what knows
// which colon is the port's, and net.JoinHostPort what puts the brackets
// back.
//
// A bare IPv6 address is taken as an address with no port, so
// `--hub fe80::1:8443` is the address fe80::1:8443 on the hub's port: an
// IPv6 address with a port is written [fe80::1]:8443, as it is in a URL.
// An address that is neither a host, nor a host and port, nor an IPv6
// address is refused rather than sent. DIVERGENCE 5.605.
func hubURL(address, listen string) (string, error) {
	if strings.Contains(address, "://") {
		return address, nil
	}
	if host, port, err := net.SplitHostPort(address); err == nil {
		if host == "" || port == "" {
			return "", fmt.Errorf("--hub %q names no host or no port; write host:port, or the host alone", address)
		}
		return "https://" + address, nil
	}
	host := address
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if strings.Contains(host, ":") {
		if _, err := netip.ParseAddr(host); err != nil {
			return "", fmt.Errorf("--hub %q is not a host, a host:port, or an IPv6 address", address)
		}
	}
	if host == "" || strings.ContainsAny(host, "[]") {
		return "", fmt.Errorf("--hub %q is not a host, a host:port, or an IPv6 address", address)
	}
	// A zone (fe80::1%en0) is written %25 in a URL, RFC 6874; left as
	// `%e`, url.Parse refuses the address as a bad escape.
	return "https://" + strings.Replace(net.JoinHostPort(host, listenPort(listen)), "%", "%25", 1), nil
}

// defaultHubAddress is where an operator command on the hub reaches it
// when neither --hub nor `hub` says: the host of `listen` when that names
// one, and localhost when it is a wildcard or names no host.
//
// It was always localhost. A hub with `listen: 10.0.0.5:4510` listens on
// that address alone, so every `halostat-hub run` without --hub on the hub
// itself failed with `dial tcp 127.0.0.1:4510: connect: connection
// refused` (DIVERGENCE 5.282, issue 840). The host is the one serverNames
// puts in the hub's certificate when --names does not replace the list,
// by the same wildcard test, so the name dialled is a name the
// certificate carries.
func defaultHubAddress(listen string) string {
	host := listen
	if h, _, err := net.SplitHostPort(listen); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	switch host {
	case "", "0.0.0.0", "::":
		return "localhost"
	}
	return host
}

// listenPort is the port of a `listen` address, or the hub's default
// when it names none.
func listenPort(listen string) string {
	if _, port, err := net.SplitHostPort(listen); err == nil && port != "" {
		return port
	}
	return strconv.Itoa(transport.DefaultPort)
}

// runRun is `halostat-hub run '<target>' <function> [args...]`, the old
// `salt` command.
//
// Everything on the command line is read before the hub is reached, and
// anything malformed is a usage error, cli.ExitUsage. `run` itself exits 1
// for a node that failed, so a typo that exited 1 read as a failed
// deploy; and the two numbers read with fmt.Sscanf, whose error nothing
// checked, turned `--subset abc` or `--subset=-1` into no subset at all --
// the job went to every node the target matched. DIVERGENCE 5.219.
func runRun(args *cli.Args) int {
	kind, target, fun, rest, err := resolveTarget(args)
	if err != nil {
		cli.Usagef("%v", err)
	}

	kwargs := map[string]any{}
	for _, e := range args.Kwargs.Entries() {
		if k, ok := e.Key.(string); ok {
			kwargs[k] = e.Val
		}
	}

	ttl := seconds(args.Flag("ttl", ""), "ttl", false)
	subset := cli.IntFlag(args, "subset", 0, 1)
	safeLimit := cli.IntFlag(args, "batch-safe-limit", 0, 1)
	batchWait := seconds(args.Flag("batch-wait", ""), "batch-wait", true)
	batchTimeout := seconds(args.Flag("batch-timeout", ""), "batch-timeout", false)
	timeout, err := time.ParseDuration(args.Flag("timeout", "5m"))
	if err != nil {
		cli.Usagef("--timeout %q: %v", args.Flag("timeout", ""), err)
	}
	// --out is read after the job has run, and anything but nested or
	// summary went to cli.Write unchecked, which renders a format it does
	// not know as nested: `--out table` -- one of SPEC's, never built --
	// printed nested with no word, and `--out highstate` skipped the
	// highstate renderer the default uses. Checked here, before anything
	// is sent. DIVERGENCE 5.225; SPEC's unbuilt formats are 6.4.
	if out := args.Flag("out", "nested"); out != "summary" {
		if _, err := cli.ParseFormat(out); err != nil {
			cli.Usagef("%v", err)
		}
	}
	if args.Flag("sign-key", "") != "" && args.Flag("sign-extension", "") != "" {
		cli.Usagef("--sign-key and --sign-extension name two different signers; use one")
	}

	client := operatorClient(args)
	ctx := context.Background()
	req := transport.SubmitRequest{
		Target:           target,
		TargetKind:       kind,
		Fun:              fun,
		Arg:              rest,
		Kwarg:            kwargs,
		Env:              args.Flag("env", ""),
		Test:             args.Bool("test", false),
		Parallel:         args.Bool("parallel", false),
		Offline:          args.Flag("offline", ""),
		TTLSeconds:       ttl,
		Batch:            args.Flag("batch", ""),
		BatchWaitSeconds: batchWait,
		BatchSafeLimit:   safeLimit,
		BatchTimeoutSecs: batchTimeout,
		Subset:           subset,
	}
	switch {
	case args.Flag("sign-key", "") != "":
		signJob(&req, args.Flag("sign-key", ""), ttl)
	case args.Flag("sign-extension", "") != "":
		signJobWithExtension(ctx, &req, args.Flag("sign-extension", ""), ttl)
	}
	res, err := client.Submit(ctx, req)
	if err != nil {
		cli.Fatalf("%v", err)
	}

	if len(res.Nodes) == 0 {
		fmt.Fprintf(os.Stderr, "no node matched %q\n", target)
		return 1
	}
	for _, id := range res.Absent {
		fmt.Fprintf(os.Stderr, "%s: not connected\n", id)
	}

	if res.Batch > 0 {
		fmt.Fprintf(os.Stderr, "%d nodes, %d at a time; the hub owns the batch, so this can be interrupted\n",
			len(res.Nodes), res.Batch)
	}

	if args.Bool("async", false) {
		fmt.Println(res.JID)
		return 0
	}

	return gather(client, res, timeout, args)
}

// gather polls the hub until every expected node has answered or the
// window closes.
//
// Polling rather than a streamed response: the job and its returns are
// hub-side records, so a caller that is disconnected, killed, or run
// again later sees exactly the same thing. SPEC 9.3 makes the same
// argument for batching.
// seconds reads a duration as whole seconds, which is what the wire
// carries.
//
// It takes the value rather than the flag name so that the literal sits
// beside `args.Flag` at the call site: the audit in flags_test.go looks
// for exactly that, and a helper that hides the name is how a flag ends
// up documented and unparsed.
//
// It used to return int(d.Seconds()) for anything that parsed. That
// truncates, so `--ttl 500ms` went as 0 -- which the hub reads as "not
// given" and replaces with its default, fifteen minutes, an hour for a
// queued job -- and `1500ms` went as 1. And it took a sign, so `--ttl=-5s`
// went as -5, which the hub also reads as its default. An operator asking
// for a short job got a long one, without a word. The wire cannot carry
// what was asked for in either case, so both are refused: a value must be
// a whole number of seconds, and positive. zeroOK is for the one flag
// whose zero is a real request rather than the default in disguise:
// `--batch-wait 0` is "no settle time", which is also what leaving it out
// means. DIVERGENCE 5.603.
func seconds(v, name string, zeroOK bool) int {
	if v == "" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		cli.Usagef("--%s %q: %v", name, v, err)
	}
	switch {
	case d < 0:
		cli.Usagef("--%s %q is negative", name, v)
	case d == 0 && !zeroOK:
		cli.Usagef("--%s %q is zero; leave the flag out for the hub's default", name, v)
	case d%time.Second != 0:
		cli.Usagef("--%s %q is not a whole number of seconds, which is what the hub is sent", name, v)
	}
	return int(d / time.Second)
}

// How often gather reads the job, and how long the hub may fail to answer
// before it stops waiting: `orch run`'s minute.
var (
	gatherEvery       = 250 * time.Millisecond
	gatherGiveUpAfter = time.Minute
)

func gather(client *transport.Client, sub *transport.SubmitResponse, timeout time.Duration, args *cli.Args) int {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// Only the nodes the job was delivered to. Waiting the full gather
	// window for a node the hub has already reported as not connected
	// means `run '*' test.ping` blocks for five minutes because one
	// machine is off, which is exactly the case an operator runs it in.
	expected := len(sub.Nodes) - len(sub.Absent)

	progress := args.Bool("progress", false)
	seen := 0
	status, err := client.AwaitJob(ctx, sub.JID, gatherEvery, gatherGiveUpAfter,
		func(status *transport.JobStatus) bool {
			if progress && len(status.Returns) != seen {
				seen = len(status.Returns)
				// Dispatched, returned, and still to be reached are three
				// different things, and a batched run is the case where an
				// operator most needs them apart.
				fmt.Fprintf(os.Stderr, "\r%d returned, %d dispatched, %d of %d nodes    ",
					seen, len(status.Delivered), len(status.Delivered), len(status.Nodes))
			}
			if status.State == "aborted" {
				return true
			}
			// A batched job is not finished when the delivered slice has
			// answered; it is finished when every node has. The hub says
			// which by the job's state.
			return len(status.Returns) >= expected && status.State != "batching"
		},
		func(err error) {
			if err != nil {
				fmt.Fprintf(os.Stderr, "\nthe hub is not answering (restarting?); still waiting for job %s\n  %v\n", sub.JID, err)
				return
			}
			fmt.Fprintf(os.Stderr, "the hub is answering again\n")
		})
	if progress {
		fmt.Fprintln(os.Stderr)
	}
	lost := errors.Is(err, transport.ErrHubSilent)
	if err != nil && !lost && !errors.Is(err, transport.ErrStoppedWaiting) {
		cli.Fatalf("job %s: %v", sub.JID, err)
	}
	if lost {
		fmt.Fprintf(os.Stderr, "lost contact with the hub, and job %s may not have finished; see its results with:\n"+
			"  halostat-hub jobs show %s\n", sub.JID, sub.JID)
	}
	if status == nil {
		return 3
	}
	if status.State == "aborted" {
		fmt.Fprintf(os.Stderr, "\nthe batch was stopped by its safe limit with %d node(s) never reached\n",
			len(status.Nodes)-len(status.Delivered))
	}
	if status.State == "batching" && !lost {
		// A hub that restarted does not resume its batches by itself.
		fmt.Fprintf(os.Stderr, "job %s is still batching; if the hub restarted, resume it with:\n"+
			"  halostat-hub jobs resume %s\n", sub.JID, sub.JID)
	}

	returns := make([]*job.Return, 0, len(status.Returns))
	for _, raw := range status.Returns {
		var r job.Return
		if err := json.Unmarshal(raw, &r); err != nil {
			cli.Fatalf("the hub's answer is not readable: %v", err)
		}
		returns = append(returns, &r)
	}

	format := args.Flag("out", "nested")
	if format != "nested" && format != "summary" {
		out := value.NewMap(len(returns))
		for _, r := range returns {
			out.Set(r.NodeID, decodeReturn(r))
		}
		if err := cli.Write(os.Stdout, out, cli.Format(format), 2); err != nil {
			cli.Fatalf("%v", err)
		}
	} else {
		for _, r := range returns {
			printReturn(r, true)
		}
	}

	for _, id := range status.Missing {
		fmt.Fprintf(os.Stderr, "%s: no answer\n", id)
	}

	failed := 0
	for _, r := range returns {
		if !r.Success {
			failed++
		}
	}
	switch {
	case status.State == "aborted":
		return 1
	case failed > 0:
		return 1
	case lost || len(status.Missing) > 0:
		// Distinct from a failure: nothing said no, and something did
		// not say anything, and an operator needs to tell those apart.
		return 3
	}
	return 0
}

// printReturn prints one node's return. header says whether to name the
// node above a return that is not a state run; a state run names its
// host itself, as Salt's highstate output does.
func printReturn(r *job.Return, header bool) {
	decoded := decodeReturn(r)
	// A state run comes back in the return schema of SPEC 9.4, and it
	// is rendered as Salt's highstate outputter renders it, by the code
	// that renders `halostat-node state apply`: an operator reading either
	// is reading the same thing, and what Salt would print. The host
	// line is part of that output. DIVERGENCE 5.245.
	if m, ok := decoded.(*value.Map); ok && r.Out == "highstate" {
		// Through cli.Visible, as the other formats are: the highstate
		// output is a node's strings, and it is printed colourless, so
		// every escape in it came from the node (DIVERGENCE 5.962).
		fmt.Print(cli.Visible(runner.Highstate(r.NodeID, m, nil)))
		return
	}
	if header {
		fmt.Printf("%s:\n", r.NodeID)
	}
	if err := cli.Write(os.Stdout, decoded, cli.Nested, 4); err != nil {
		cli.Fatalf("%v", err)
	}
}

// decodeReturn reads a node's payload back into the ordered model, so
// that a highstate prints in the order the states ran rather than in
// whatever order a map iterated.
func decodeReturn(r *job.Return) any {
	if len(r.Return) == 0 {
		return nil
	}
	decoded, err := value.DecodeJSON(r.Return)
	if err != nil {
		return string(r.Return)
	}
	return decoded
}

// loadPair reads an operator's certificate and key.
//
// A pair that does not load is read again, for up to pairSettle, before it
// is an error. `keys operator create` renews a certificate by writing the
// key and then the certificate, each by rename, so for a moment the new key
// is beside the old certificate. An operator command started in that moment
// failed with "do not go together" on a pair that was sound a few
// milliseconds later: 195 of 5,187 loads through 200 re-issues (DIVERGENCE
// 5.745, 5.866). The writer now renames both files back to back, after both
// are written and synced (atomicfile.WriteAll, 5.866.1), which makes the
// moment as short as it can be and does not remove it: two files cannot be
// replaced in one step, so the reader is still where it has to be absorbed.
//
// Only a pair that reads and does not load is retried. A file that is not
// there is not a renewal in progress -- both are replaced by rename, so
// neither name is ever missing -- and saying so at once is better than a
// second's wait for the same answer. A pair that is wrong for good costs
// pairSettle before it is reported, which is the price of not reporting a
// renewal as a broken credential.
func loadPair(certPath, keyPath string) (tls.Certificate, error) {
	deadline := time.Now().Add(pairSettle)
	for {
		certPEM, err := atomicfile.Read(certPath)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("reading %s: %w", certPath, err)
		}
		keyPEM, err := atomicfile.Read(keyPath)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("reading %s: %w", keyPath, err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err == nil {
			return pair, nil
		}
		if time.Now().After(deadline) {
			return tls.Certificate{}, fmt.Errorf("%s and %s do not go together: %w", certPath, keyPath, err)
		}
		time.Sleep(pairRetry)
	}
}

// pairSettle is how long loadPair waits for a renewal to finish, and
// pairRetry how often it looks.
//
// This said a renewal's two renames were milliseconds apart and a second
// generous. They were a directory fsync and a whole synced write apart, and
// on CI's FreeBSD race leg, in a VM under load, that was more than a second
// once in 26,312 loads (5.866.1). Now nothing but the renames themselves
// sits between them, no fsync and no write; on Windows a rename can also
// wait up to atomicfile's two-second retry window for a reader holding that
// file, which a second does not cover and which has not been seen here.
// A second is short for a person, and the wait is paid only by a pair
// that does not load. Variables so that a test can shorten them.
var (
	pairSettle = time.Second
	pairRetry  = 20 * time.Millisecond
)

// resolveTarget reads the target, its kind, and the function from a
// `run` command line.
//
// A matcher flag carries the target, the way Salt writes it:
// `-G 'os:FreeBSD' test.ping`. The argument parser gives a single-letter
// flag the next token as its value, so the target arrives in the flag
// rather than in the positionals — and reading those flags as booleans,
// which this did, lost both the target and the kind and told the
// operator the command needed a target they had just given.
func resolveTarget(args *cli.Args) (kind, target, fun string, rest []string, err error) {
	for _, flag := range matcherFlags {
		v, given := args.Flags[flag]
		if !given {
			continue
		}
		kind = flag
		// `-G 'os:FreeBSD'` carries the target; a bare `-G` does not --
		// one written last, or before another flag, which is the only way
		// the parser leaves it empty.
		//
		// A value that read as a boolean word -- 1, 0, yes, no, on, off,
		// true, false -- used to be taken for a switch and dropped, so
		// `-L 1 test.ping` lost its target and said it needed one, and a
		// node named `no` or `web1,on` could not be given to a matcher
		// flag at all. The parser never hands a switch a word: a token
		// after `-L` is always its value, so every word here is a target
		// somebody typed. DIVERGENCE 5.604.
		if v != "" {
			target = v
		}
		break
	}

	positional := args.Positional
	if target == "" {
		if len(positional) < 2 {
			return "", "", "", nil, fmt.Errorf(
				"run needs a target and a function: halostat-hub run '*' test.ping, " +
					"or halostat-hub run -G 'os:FreeBSD' test.ping")
		}
		target = positional[0]
		positional = positional[1:]
	}
	if len(positional) < 1 {
		return "", "", "", nil, fmt.Errorf(
			"run needs a function: halostat-hub run -G 'os:FreeBSD' test.ping")
	}
	return kind, target, positional[0], positional[1:], nil
}

// matcherFlags are Salt's target selectors, long and short.
var matcherFlags = []string{"L", "E", "G", "P", "I", "J", "S", "N", "C",
	"list", "pcre", "grain", "grain_pcre", "pillar", "pillar_pcre",
	"ipcidr", "nodegroup", "compound"}

// prepareSigning settles the three things a signer must choose rather
// than the hub, because the signature covers them and a signer cannot
// sign what it has not chosen: the job's identifier, its absolute
// expiry, and the exact arguments. The hub checks the first two and
// relays the third.
//
// The arguments go through jobsign.WireValues first, so that what is
// signed is what the node will decode rather than what this command line
// happens to hold. Without it a structured argument signs in the order it
// was typed and verifies against one sorted by `encoding/json`, and every
// signed job carrying a mapping would be refused.
//
// Shared by both signers this command has: a local key and a bridged
// `signer` extension sign the same job.Job, built the same way, so that
// which one an operator used is invisible to a node verifying it.
func prepareSigning(req *transport.SubmitRequest, ttlSeconds int) *job.Job {
	kind, ok := target.KindFromFlag(req.TargetKind)
	if !ok {
		cli.Fatalf("%q is not a target kind", req.TargetKind)
	}
	wire, err := jobsign.WireValues(req.Kwarg)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	req.Kwarg = wire

	ttl := time.Duration(ttlSeconds) * time.Second
	if ttl <= 0 {
		ttl = job.DefaultTTL
	}
	expires := time.Now().UTC().Add(ttl)
	req.JID = string(job.NewID(time.Now()))
	req.ExpiresAt = expires.Format(time.RFC3339Nano)

	// Built from a job record rather than from these fields directly,
	// because job.SigningPayload is what the node will use to rebuild it
	// -- including the rule that `--test` becomes a keyword argument on
	// the wire. Two encoders would be two things to keep in step.
	return &job.Job{
		JID:        job.ID(req.JID),
		Fun:        req.Fun,
		Arg:        req.Arg,
		Kwarg:      req.Kwarg,
		Env:        req.Env,
		Expires:    expires,
		Target:     req.Target,
		TargetKind: kind.String(),
		Test:       req.Test,
	}
}

// signJob attaches SPEC 25.6's detached signature to a submission,
// signed with a local key.
func signJob(req *transport.SubmitRequest, path string, ttlSeconds int) {
	pem, err := os.ReadFile(path)
	if err != nil {
		cli.Fatalf("--sign-key %s: %v", path, err)
	}
	key, err := jobsign.DecodeSigningKey(pem)
	if err != nil {
		cli.Fatalf("--sign-key %s: %v", path, err)
	}
	signed := prepareSigning(req, ttlSeconds)
	signature, err := jobsign.Sign(key, job.SigningPayload(signed))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	req.Signature = signature
}

// signJobWithExtension attaches SPEC 25.6's detached signature, signed
// by a bridged `signer` extension (SPEC 24.2) instead of a key this
// command line holds itself -- the case the section names explicitly:
// "the signer may be a bridged `signer` extension backed by a KMS".
//
// Started and stopped once per submission rather than pooled: `run` is
// a single command invocation, not a long-lived host, and the extension
// model's process-per-call-batch pooling (internal/bridge) exists for a
// hub or a node answering many calls, which this is not.
func signJobWithExtension(ctx context.Context, req *transport.SubmitRequest, path string, ttlSeconds int) {
	signed := prepareSigning(req, ttlSeconds)
	payload := job.SigningPayload(signed)
	sigs, err := signWithExtension(ctx, path, []signItem{{
		digest:  func(curve elliptic.Curve) ([]byte, error) { return jobsign.Digest(curve, payload) },
		message: jobsign.Canonical(payload),
	}})
	if err != nil {
		cli.Fatalf("--sign-extension %s: %v", path, err)
	}
	req.Signature = sigs[0].join(" ")
}

// encodeSignature is how both signatures travel: base64 of the DER.
func encodeSignature(der []byte) string { return base64.StdEncoding.EncodeToString(der) }

// signItem is one thing a bridged signer signs: the digest of its
// P-384 half, as a function of the curve because what a key signs depends
// on the key (pki.SignatureHash: SHA-384 for P-384) and only the
// extension knows which key it holds (it was 32 bytes of SHA-256 whatever
// the key, DIVERGENCE 5.786); and the message its ML-DSA-87 half signs,
// which is the message itself and not a digest (5.801): a job's
// Canonical(p), a manifest's domain and bytes.
type signItem struct {
	digest  func(elliptic.Curve) ([]byte, error)
	message []byte
}

// signed is a signItem's two halves: ec, ASN.1 DER, always; pq, the raw
// ML-DSA-87 signature, when the extension holds that key.
type signed struct {
	ec, pq []byte
}

// join renders the halves as their file or field holds them: base64 each,
// separated by sep -- a space in a job's signature, a newline in a tree's
// signature file, as jobsign.Sign and treesign.SignatureLines write them.
func (s signed) join(sep string) string {
	out := encodeSignature(s.ec)
	if s.pq != nil {
		out += sep + base64.StdEncoding.EncodeToString(s.pq)
	}
	return out
}

// signWithExtension has a bridged signer sign several items with one
// process, as `orch plan` signs every step of a plan: the job signature,
// a plan's steps and `halostat-hub tree sign` all come through here, so a
// KMS signer that signs one signs the others, and they differ only in
// what they hand it.
//
// It asks the extension for its keys first. The P-384 half is a "sign"
// call over the digest for that key's curve. When the extension holds an
// ML-DSA-87 key too (DIVERGENCE 5.806), the ML-DSA half is a "sign_mu"
// call over μ, which this computes from the message and the extension's
// ML-DSA public key (pki.MLDSAMu), and **this verifies it over the
// message before using it**: the extension was handed μ and cannot
// verify it itself, so this is the one place the half is checked before a
// node sees it. An extension without an ML-DSA key signs the P-384 half
// alone, as every one did before 5.806, and a note says what a node that
// trusts an ML-DSA-87 key will do with that.
func signWithExtension(ctx context.Context, path string, items []signItem) ([]signed, error) {
	dir, err := os.MkdirTemp("", "halostat-sign-ext-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	proc, err := bridge.Start(ctx, bridge.Options{
		Path:    path,
		Kind:    ext.KindSigner,
		WorkDir: dir,
		// Inherited rather than emptied: this is the operator's own
		// trusted binary, invoked directly by its path on this command
		// line, not a fleet-distributed extension the sandbox of SPEC
		// 24.3 exists to distrust. It needs its own environment to find
		// its key material -- HALOSTAT_EXT_SIGNER_KEY_FILE for the
		// reference implementation, whatever a KMS-backed one reads
		// for its own.
		Env: os.Environ(),
	})
	if err != nil {
		return nil, err
	}
	defer proc.Close()

	signer := &extsigner.Bridged{Name: path, Ext: proc}
	keys, err := signer.PublicKeys(ctx)
	if err != nil {
		return nil, err
	}
	if keys.PQ == nil {
		fmt.Fprintf(os.Stderr, "note: the %s signer extension holds no ML-DSA-87 key, so this signature has a P-384 half only; "+
			"a node that trusts any ML-DSA-87 signer key refuses it (DIVERGENCE 5.801)\n", path)
	}
	out := make([]signed, 0, len(items))
	for _, item := range items {
		digest, err := item.digest(keys.EC.Curve)
		if err != nil {
			return nil, fmt.Errorf("the %q signer extension's key: %w", path, err)
		}
		der, err := signer.Sign(ctx, digest)
		if err != nil {
			return nil, err
		}
		s := signed{ec: der}
		if keys.PQ != nil {
			mu, err := pki.MLDSAMu(keys.PQ, item.message)
			if err != nil {
				return nil, fmt.Errorf("the %q signer extension's ML-DSA key: %w", path, err)
			}
			sig, err := signer.SignMu(ctx, mu)
			if err != nil {
				return nil, err
			}
			if err := mldsa.Verify(keys.PQ, item.message, sig, nil); err != nil {
				return nil, fmt.Errorf("the %q signer extension's ML-DSA-87 signature does not verify over what it was asked to sign, "+
					"against the key it reported; nothing was submitted", path)
			}
			s.pq = sig
		}
		out = append(out, s)
	}
	return out, nil
}
