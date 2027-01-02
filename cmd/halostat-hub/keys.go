package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"sort"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/jobsign"
	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/pki"
)

var keysUsage = `halostat-hub keys — enrollment and the key lifecycle (SPEC section 7.4)

  keys list [--state <state>]      every node the hub has heard from
  keys show <node>                 one node's record in full
  keys fingerprint <node>          the digest to compare out of band
  keys accept <node>... | --all    issue to a pending request
  keys reject <node>... --reason   refuse a request, and keep it
  keys revoke <node>... --reason   withdraw an issued certificate
  keys delete <node>...            forget a node entirely
  keys reset-renewals <node>       give a node at the renewal limit its
                                   renewals back, without enrolling it again
  keys resets [<node>]             who reset which node's renewals, and when
  keys export-crl [--out <path>]   sign a revocation list
  keys token create --ttl <dur>    mint a bootstrap token
  keys token list                  every token, and what it admitted
  keys token revoke <id>           withdraw a token
  keys token delete <id>...        forget a token, and what it admitted
  keys operator create <name>      issue a certificate for an operator
  keys operator renew <name>       renew it, both halves, when due
  keys signer create <name>        make a job signing key (SPEC 25.6)
  keys rotate-ca <phase>           replace the enrollment CA (SPEC 7.5);
                                   keys rotate-ca help for the phases

signer create flags:
  --out <path>         where to write the key, default
                       <pki_dir>/hub/signer-<name>.key and .pub
  --key-algorithm <a>  ecdsa-p384+ml-dsa-87 (the default: a P-384 key
                       and an ML-DSA-87 key, one signer), or ecdsa-p384
                       alone; P-256 is no longer issued

operator create flags:
  --out <path>         where to write the certificate and key, default
                       <pki_dir>/hub/operator-<name>.crt and .key
  --lifetime <dur>     default 720h
  --admin              also write a bootstrap policy granting this
                       operator everything, if there is no policy yet

operator renew flags:
  --out <path>         the pair to renew, default as for create
  --within <dur>       renew when either half has less than this left,
                       default 720h; otherwise do nothing
  --lifetime <dur>     the renewed certificates' lifetime, default 2160h

keys flags:
  --state <state>      list only pending, accepted, rejected, revoked, or expired
  --all                accept every pending request
  --reason <text>      why a request was rejected or a certificate revoked,
                       or a node's renewals were reset
  --dry-run            reset-renewals: say what would move, change nothing
  --out <format>       summary (default), nested, json, yaml, txt, or quiet
  --help               describe these commands without running one

token create flags:
  --ttl <duration>     mandatory, at most 24h
  --nodes <glob>       node IDs the token may admit, default any
  --cidr <prefix>      source addresses the token may be presented from
  --uses <n>           default 1, which is single-use
  --comment <text>     what it is for, for the audit
`

func runKeys(args *cli.Args) int {
	if len(args.Positional) == 0 {
		fmt.Fprint(os.Stderr, keysUsage)
		return cli.ExitUsage
	}
	switch args.Positional[0] {
	case "help", "--help", "-h":
		fmt.Print(keysUsage)
		return 0
	case "token":
		return runKeysToken(args)
	case "operator":
		return runKeysOperator(args)
	case "signer":
		return runKeysSigner(args)
	case "rotate-ca":
		// SPEC 7.5. It answered "unknown subcommand", then "not built"
		// (DIVERGENCE 5.739.1); it is built now, with phases of its own.
		return runRotateCA(args)
	}

	// Opened on first use, so that a subcommand that is none of these
	// is refused before openHub loads the configuration, opens the log
	// file and creates the key store's directory. See runJobs.
	var opened *hubContext
	h := func() *hubContext {
		if opened == nil {
			opened = openHub(args, false)
		}
		return opened
	}
	rest := args.Positional[1:]

	// An operand a subcommand needs is checked here rather than inside
	// it, because the hub is opened in the call's own argument list:
	// `keys show` with no node used to open it before noticing.
	needsNode := func() {
		if len(rest) == 0 {
			cli.Usagef("%s needs a node", args.Positional[0])
		}
	}

	switch args.Positional[0] {
	case "list":
		return keysList(h(), args)
	case "show":
		needsNode()
		return keysShow(h(), args, rest)
	case "fingerprint":
		return keysFingerprint(h(), rest)
	case "accept":
		if len(rest) == 0 && !args.Bool("all", false) {
			cli.Usagef("accept needs a node, or --all")
		}
		return keysAccept(h(), args, rest)
	case "reject":
		needsNode()
		return keysDecide(h(), rest, args.Flag("reason", ""), h().auth.Reject, "rejected")
	case "revoke":
		needsNode()
		return keysDecide(h(), rest, args.Flag("reason", ""), h().auth.Revoke, "revoked")
	case "delete":
		needsNode()
		return keysDelete(h(), rest)
	case "reset-renewals":
		if len(rest) != 1 {
			cli.Usagef("reset-renewals needs exactly one node")
		}
		return keysResetRenewals(h(), args, rest[0])
	case "resets":
		return keysResets(h(), args, rest)
	case "export-crl":
		return keysExportCRL(h(), args)
	default:
		fmt.Fprintf(os.Stderr, "halostat-hub keys: unknown subcommand %q\n\n%s", args.Positional[0], keysUsage)
		return cli.ExitUsage
	}
}

// keyRow is one line of `keys list`, and the JSON shape of it. The
// certificate itself is not here: `show` prints that.
type keyRow struct {
	NodeID      string `json:"node_id"`
	State       string `json:"state"`
	Source      string `json:"source,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Serial      string `json:"serial,omitempty"`
	NotAfter    string `json:"not_after,omitempty"`
	Reason      string `json:"reason,omitempty"`
	FirstSeen   string `json:"first_seen"`
}

func rowOf(rec *keystore.Record, now time.Time) keyRow {
	row := keyRow{
		NodeID:      rec.NodeID,
		State:       string(rec.Status(now)),
		Source:      string(rec.Source),
		Fingerprint: rec.Fingerprint,
		Serial:      rec.Serial,
		Reason:      rec.Reason,
		FirstSeen:   rec.FirstSeen.UTC().Format(time.RFC3339),
	}
	if !rec.NotAfter.IsZero() {
		row.NotAfter = rec.NotAfter.UTC().Format(time.RFC3339)
	}
	return row
}

func keysList(h *hubContext, args *cli.Args) int {
	records, err := h.store.List()
	if err != nil {
		cli.Fatalf("%v", err)
	}
	now := time.Now()
	want := args.Flag("state", "")

	var rows []keyRow
	for _, rec := range records {
		row := rowOf(rec, now)
		if want != "" && row.State != want {
			continue
		}
		rows = append(rows, row)
	}

	if args.Flag("out", "summary") != "summary" {
		return writeOut(args, rows)
	}
	if len(rows) == 0 {
		fmt.Println("no nodes have asked to enrol")
		return 0
	}
	// Grouped by state, because the question is always "what is
	// waiting for me".
	byState := map[string][]keyRow{}
	for _, row := range rows {
		byState[row.State] = append(byState[row.State], row)
	}
	for _, state := range keystore.States {
		group := byState[string(state)]
		if len(group) == 0 {
			continue
		}
		fmt.Printf("%s (%d)\n", state, len(group))
		sort.Slice(group, func(i, j int) bool { return group[i].NodeID < group[j].NodeID })
		for _, row := range group {
			fmt.Printf("  %-40s %s\n", row.NodeID, row.Fingerprint)
			if row.Reason != "" {
				fmt.Printf("  %-40s   %s\n", "", row.Reason)
			}
		}
	}
	return 0
}

func keysShow(h *hubContext, args *cli.Args, names []string) int {
	rec, err := h.store.Get(names[0])
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if args.Flag("out", "summary") != "summary" {
		return writeOut(args, rowOf(rec, time.Now()))
	}
	fmt.Printf("node        %s\n", rec.NodeID)
	fmt.Printf("state       %s\n", rec.Status(time.Now()))
	fmt.Printf("source      %s\n", rec.Source)
	fmt.Printf("fingerprint %s\n", rec.Fingerprint)
	if rec.TokenID != "" {
		fmt.Printf("token       %s\n", rec.TokenID)
	}
	if rec.Serial != "" {
		fmt.Printf("serial      %s\n", rec.Serial)
		fmt.Printf("expires     %s\n", rec.NotAfter.UTC().Format(time.RFC3339))
	}
	if rec.Reason != "" {
		fmt.Printf("reason      %s\n", rec.Reason)
	}
	fmt.Printf("first seen  %s\n", rec.FirstSeen.UTC().Format(time.RFC3339))
	if rec.Cert != "" {
		fmt.Printf("\n%s", rec.Cert)
	}
	return 0
}

// keysFingerprint prints one digest and nothing else, so that it can be
// compared by a script or pasted into a ticket.
func keysFingerprint(h *hubContext, names []string) int {
	if len(names) == 0 {
		// With no node, the CA's own fingerprint: this is what a node
		// pins with hub_fingerprint.
		// Through a rotation, the CA it issues from: before `switch`
		// the old one, whose fingerprint a new node pins and then is
		// sent the bundle; after it the new one.
		fingerprint, err := pki.FingerprintCert(h.issuingCA().Cert)
		if err != nil {
			cli.Fatalf("%v", err)
		}
		fmt.Println(fingerprint)
		return 0
	}
	rec, err := h.store.Get(names[0])
	if err != nil {
		cli.Fatalf("%v", err)
	}
	fmt.Println(rec.Fingerprint)
	return 0
}

func keysAccept(h *hubContext, args *cli.Args, names []string) int {
	if args.Bool("all", false) {
		records, err := h.store.List()
		if err != nil {
			cli.Fatalf("%v", err)
		}
		now := time.Now()
		for _, rec := range records {
			if rec.Status(now) == keystore.Pending {
				names = append(names, rec.NodeID)
			}
		}
		if len(names) == 0 {
			fmt.Println("nothing is pending")
			return 0
		}
	}
	failed := 0
	for _, name := range names {
		rec, err := h.auth.Accept(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			failed++
			continue
		}
		fmt.Printf("accepted %s (%s), expires %s\n",
			rec.NodeID, rec.Fingerprint, rec.NotAfter.UTC().Format(time.RFC3339))
	}
	if failed > 0 {
		return 1
	}
	return 0
}

func keysDecide(h *hubContext, names []string, reason string, decide func(string, string) (*keystore.Record, error), verb string) int {
	failed := 0
	for _, name := range names {
		if _, err := decide(name, reason); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			failed++
			continue
		}
		fmt.Printf("%s %s\n", verb, name)
	}
	if verb == "revoked" && failed < len(names) {
		// The denylist that matters lives in the serving process, and
		// this is not it. Saying so is better than an operator
		// believing the connection is already gone.
		fmt.Printf("a running hub applies this within a few seconds; the record on disk is the decision\n")
	}
	if failed > 0 {
		return 1
	}
	return 0
}

func keysDelete(h *hubContext, names []string) int {
	failed := 0
	now := time.Now()
	if h.auth.Now != nil {
		now = h.auth.Now()
	}
	for _, name := range names {
		// The certificates the record named stay denied until they
		// expire, which Authority.Delete keeps on disk: the old
		// revoke-then-delete here lasted only as long as this command.
		kept, err := h.auth.Delete(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			failed++
			continue
		}
		fmt.Printf("deleted %s\n", name)
		for _, d := range kept {
			if d.Live(now) {
				fmt.Printf("  serial %s stays denied until it expires at %s\n",
					d.Serial, d.NotAfter.UTC().Format(time.RFC3339))
			}
		}
	}
	if failed > 0 {
		return 1
	}
	return 0
}

// keysResetRenewals lifts a node's renewal limit (issue 1036, DIVERGENCE
// 5.843). A local command has no operator identity the hub could check,
// so the record names the OS account that ran it, and SUDO_USER when it
// ran through sudo, which the environment states and nothing here can
// verify.
func keysResetRenewals(h *hubContext, args *cli.Args, name string) int {
	account, via := "unknown", os.Getenv("SUDO_USER")
	if u, err := user.Current(); err == nil {
		account = u.Username
	}
	reason := args.Flag("reason", "")
	dryRun := args.Bool("dry-run", false)
	reset, err := h.auth.ResetRenewals(name, account, via, reason, dryRun)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		return 1
	}
	if !dryRun {
		h.log.Warn("a node's renewal limit was reset", "component", "keys", "node_id", name,
			"account", account, "sudo_user", via, "reason", reason, "serials", len(reset.Serials))
	}
	if args.Flag("out", "summary") != "summary" {
		return writeOut(args, reset)
	}
	verb := "reset the renewals of"
	if dryRun {
		verb = "would reset the renewals of"
	}
	fmt.Printf("%s %s: %d replaced serials\n", verb, name, len(reset.Serials))
	for _, s := range reset.Serials {
		fmt.Printf("  serial %s stays denied until it expires at %s\n", s.Serial, s.NotAfter.UTC().Format(time.RFC3339))
	}
	if !dryRun {
		fmt.Printf("%s may renew %d more times; `halostat-hub keys resets %s` lists this\n", name, keystore.MaxSuperseded, name)
	}
	return 0
}

// keysResets lists the renewal resets: the audit trail of
// keysResetRenewals.
func keysResets(h *hubContext, args *cli.Args, names []string) int {
	node := ""
	if len(names) > 0 {
		node = names[0]
	}
	resets, err := h.store.ListResets(node)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if args.Flag("out", "summary") != "summary" {
		return writeOut(args, resets)
	}
	if len(resets) == 0 {
		fmt.Println("no node's renewals have been reset")
		return 0
	}
	for _, r := range resets {
		who := r.Account
		if r.Via != "" {
			who += " (via sudo as " + r.Via + ")"
		}
		fmt.Printf("%s  %s  by %s  %d serials", r.At.UTC().Format(time.RFC3339), r.NodeID, who, len(r.Serials))
		if r.Reason != "" {
			fmt.Printf("  reason: %s", r.Reason)
		}
		fmt.Println()
		for _, s := range r.Serials {
			fmt.Printf("    %s expires %s\n", s.Serial, s.NotAfter.UTC().Format(time.RFC3339))
		}
	}
	return 0
}

func keysExportCRL(h *hubContext, args *cli.Args) int {
	// Everything the hub denies, not only revoked records, under a number
	// that never falls. Authority.CRL says why each half changed.
	crl, n, number, err := h.auth.CRL(7 * 24 * time.Hour)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	out := args.Flag("out", "")
	if out == "" || out == "summary" || out == "-" {
		os.Stdout.Write(crl)
		return 0
	}
	if err := os.WriteFile(out, crl, 0o644); err != nil {
		cli.Fatalf("%v", err)
	}
	fmt.Printf("wrote %d revocation(s) to %s, CRL number %d\n", n, out, number)
	return 0
}

func runKeysToken(args *cli.Args) int {
	if len(args.Positional) < 2 {
		fmt.Fprint(os.Stderr, keysUsage)
		return cli.ExitUsage
	}
	// Opened on first use, so that a subcommand that is none of these
	// is refused before openHub loads the configuration, opens the log
	// file and creates the key store's directory. See runJobs.
	var opened *hubContext
	h := func() *hubContext {
		if opened == nil {
			opened = openHub(args, false)
		}
		return opened
	}
	rest := args.Positional[2:]

	switch args.Positional[1] {
	case "create":
		ttl := args.Flag("ttl", "")
		if ttl == "" {
			cli.Usagef("a bootstrap token needs --ttl; the maximum is %s (SPEC 7.3)", keystore.MaxTokenTTL)
		}
		d, err := time.ParseDuration(ttl)
		if err != nil {
			cli.Fatalf("--ttl %q: %v", ttl, err)
		}
		uses := cli.IntFlag(args, "uses", 1, 1)
		tok, secret, err := h().store.MintToken(keystore.TokenOptions{
			TTL:      d,
			NodeGlob: args.Flag("nodes", ""),
			CIDR:     args.Flag("cidr", ""),
			MaxUses:  uses,
			Comment:  args.Flag("comment", ""),
		}, time.Now())
		if err != nil {
			cli.Fatalf("%v", err)
		}
		// Printed once. The hub keeps a digest, so there is no second
		// chance and saying so is part of the output.
		fmt.Printf("token   %s\n", secret)
		fmt.Printf("id      %s\n", tok.ID)
		fmt.Printf("expires %s\n", tok.Expires.UTC().Format(time.RFC3339))
		fmt.Printf("uses    %d\n", tok.MaxUses)
		if tok.NodeGlob != "" {
			fmt.Printf("nodes   %s\n", tok.NodeGlob)
		}
		if tok.CIDR != "" {
			fmt.Printf("from    %s\n", tok.CIDR)
		}
		fmt.Fprintln(os.Stderr, "\nThe hub stores only a digest: this is the only time the token is shown.")
		return 0

	case "list":
		tokens, err := h().store.ListTokens()
		if err != nil {
			cli.Fatalf("%v", err)
		}
		if len(tokens) == 0 {
			fmt.Println("no bootstrap tokens")
			return 0
		}
		now := time.Now()
		for _, tok := range tokens {
			status := fmt.Sprintf("live, %d of %d uses", tok.Uses, tok.MaxUses)
			if why := tok.Why(now); why != "" {
				status = why
			}
			fmt.Printf("%s  %-24s expires %s\n",
				tok.ID, status, tok.Expires.UTC().Format(time.RFC3339))
			if tok.NodeGlob != "" || tok.CIDR != "" {
				fmt.Printf("            scope %s %s\n", orAny(tok.NodeGlob), orAny(tok.CIDR))
			}
			if len(tok.SpentBy) > 0 {
				fmt.Printf("            admitted %s\n", strings.Join(tok.SpentBy, ", "))
			}
			if tok.Comment != "" {
				fmt.Printf("            %s\n", tok.Comment)
			}
		}
		return 0

	case "revoke":
		if len(rest) == 0 {
			cli.Usagef("token revoke needs a token id, which `keys token list` prints")
		}
		for _, id := range rest {
			if err := h().store.RevokeToken(id); err != nil {
				cli.Fatalf("%v", err)
			}
			fmt.Printf("revoked token %s\n", id)
		}
		return 0

	// `revoke` is what stops a token admitting anything and is almost
	// always what an operator wants, because the record is the answer to
	// "what did this token let in": a revoked token keeps its `SpentBy`
	// list, and a leaked one can then be answered with a list rather than
	// with a guess.
	//
	// `delete` is for the other case -- an autoscaling fleet that mints a
	// token per instance, where `keys token list` grows without bound and
	// stops being readable. It says what it is destroying, because that is
	// the part nobody gets back. Without this, `keystore.DeleteToken`
	// existed and nothing called it, so every token ever minted stayed on
	// disk. DIVERGENCE 5.144.
	case "delete":
		if len(rest) == 0 {
			cli.Usagef("token delete needs a token id, which `keys token list` prints; " +
				"`keys token revoke <id>` stops a token without forgetting what it admitted")
		}
		for _, id := range rest {
			tok, err := h().store.GetToken(id)
			if err != nil {
				cli.Fatalf("%v", err)
			}
			if err := h().store.DeleteToken(id); err != nil {
				cli.Fatalf("%v", err)
			}
			if len(tok.SpentBy) > 0 {
				fmt.Printf("deleted token %s, which had admitted %s\n",
					id, strings.Join(tok.SpentBy, ", "))
			} else {
				fmt.Printf("deleted token %s, which had admitted nothing\n", id)
			}
		}
		return 0

	default:
		fmt.Fprintf(os.Stderr, "halostat-hub keys token: unknown subcommand %q\n\n%s", args.Positional[1], keysUsage)
		return cli.ExitUsage
	}
}

// runKeysOperator issues the certificate that `halostat-hub run` presents.
//
// An operator is a peer like any other: SPEC 23.5 binds a role to
// `cert:CN=<name>`, so the certificate is the credential and there is
// no password, no shared secret, and no "trusted because it is running
// on the hub".
func runKeysOperator(args *cli.Args) int {
	if len(args.Positional) >= 2 && args.Positional[1] == "renew" {
		return runKeysOperatorRenew(args)
	}
	if len(args.Positional) < 2 || args.Positional[1] != "create" {
		fmt.Fprint(os.Stderr, keysUsage)
		return cli.ExitUsage
	}
	if len(args.Positional) < 3 {
		cli.Usagef("operator create needs a name; it becomes the RBAC principal cert:CN=<name>")
	}
	name := args.Positional[2]
	// Read before the hub is opened, and refused unless positive. It was
	// read after, with only the parse checked, and a parse failure exited
	// 1 like a failure to issue. A negative lifetime issued a certificate
	// already expired, zero one that expired as it was written; both
	// printed as a success, and the operator found out at the first
	// `run`. DIVERGENCE 5.606.
	lifetime, err := time.ParseDuration(args.Flag("lifetime", "720h"))
	if err != nil {
		cli.Usagef("--lifetime %q: %v", args.Flag("lifetime", ""), err)
	}
	if lifetime <= 0 {
		cli.Usagef("--lifetime %q is not a positive duration", args.Flag("lifetime", ""))
	}
	h := openHub(args, false)
	// And no longer than the CA that signs it. `--lifetime 876000h` issued
	// a certificate for a century under a CA of ten years: the dates on it
	// were never going to be what decided when it stopped working, and a
	// certificate that says it is good until 2126 is a claim about an
	// operator's access nobody meant to make. A lifetime the CA cannot
	// back is refused, with the date it would have to end by.
	issuer := h.issuingCA()
	if caEnd := issuer.Cert.NotAfter; time.Now().Add(lifetime).After(caEnd) {
		cli.Usagef("--lifetime %s runs past the enrollment CA, which expires %s; "+
			"an operator certificate cannot outlive what signed it",
			args.Flag("lifetime", ""), caEnd.UTC().Format(time.RFC3339))
	}
	alg, err := pki.ParseKeyAlgorithm(h.cfg.String("key_algorithm", string(pki.ECDSAP384)))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if err := pki.ValidateNodeID(name); err != nil {
		cli.Fatalf("%v", err)
	}
	if strings.HasSuffix(name, pki.PQSuffix) {
		cli.Usagef("an operator name may not end in %q: that names an operator's ML-DSA-87 pair (DIVERGENCE 5.804.6)", pki.PQSuffix)
	}
	pq := h.pqCA()
	if pq != nil {
		if caEnd := pq.Cert.NotAfter; time.Now().Add(lifetime).After(caEnd) {
			cli.Usagef("--lifetime %s runs past the ML-DSA-87 enrollment CA, which expires %s; "+
				"an operator certificate cannot outlive what signed it",
				args.Flag("lifetime", ""), caEnd.UTC().Format(time.RFC3339))
		}
	}
	base := args.Flag("out", "")
	if base == "" {
		base = h.files.Path("operator-" + name)
	}
	if err := mayReplaceOperatorPair(base, name, base == h.files.Path("operator-"+name)); err != nil {
		cli.Fatalf("%v", err)
	}
	if pq != nil {
		if err := mayReplaceOperatorPair(pki.OperatorPQBase(base), name, base == h.files.Path("operator-"+name)); err != nil {
			cli.Fatalf("%v", err)
		}
	}
	key, err := pki.GenerateKey(alg)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	der, err := issuer.IssueOperator(key, name, lifetime)
	if err != nil {
		cli.Fatalf("%v", err)
	}

	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	cert, err := pki.DecodeCert(pki.EncodeCert(der))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	// Every file by rename, because a re-issue is a renewal and the pair
	// it replaces may be in use: written in place, a reader could find
	// either file empty or half written (DIVERGENCE 5.866). A destination
	// that is a symbolic link is replaced by a file rather than written
	// through.
	//
	// And all of them in one WriteAll, both pairs, so that every file is
	// written and synced before any is renamed, and the renames come back
	// to back. Two Writes put a directory fsync and a whole synced write
	// between the key's rename and the certificate's, and on a loaded VM
	// that outlasted the second loadPair waits for a pair to settle
	// (5.866.1). The ML-DSA-87 certificate is issued before anything is
	// written, so a failure to issue it leaves the old pairs as they were
	// rather than a new P-384 pair beside an old ML-DSA-87 one.
	//
	// The key before its certificate, deliberately. A rename that fails
	// between the two leaves the new key, 0600, beside the old
	// certificate, which mayReplaceOperatorPair lets the re-run replace;
	// the other order would leave a new certificate, readable by
	// everybody, for a key nobody holds. A failure to *write* the key no
	// longer decides it, as it did when each file was written and renamed
	// in turn: now nothing is renamed until every file is written. And
	// either order shows loadPair a mismatch between the two renames, so
	// the order does not change what a reader has to wait out.
	files := []atomicfile.File{
		{Path: base + ".key", Data: keyPEM, Mode: 0o600},
		{Path: base + ".crt", Data: pki.EncodeCert(der), Mode: 0o644},
	}
	pqBase := ""
	if pq != nil {
		pqBase = pki.OperatorPQBase(base)
		pqFiles, err := operatorPQFiles(pq, name, lifetime, pqBase)
		if err != nil {
			cli.Fatalf("issuing the ML-DSA-87 certificate: %v; nothing was written", err)
		}
		files = append(files, pqFiles...)
	}
	if err := replaceOperatorFiles(files...); err != nil {
		cli.Fatalf("%v", err)
	}
	if args.Bool("admin", false) {
		path, err := bootstrapAdmin(h.cfg, name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
		} else {
			fmt.Printf("policy    %s (administrator)\n", path)
		}
	}
	fmt.Printf("operator  %s\n", name)
	fmt.Printf("principal %s\n", pki.Principal(name))
	fmt.Printf("cert      %s\n", base+".crt")
	fmt.Printf("key       %s\n", base+".key")
	if pqBase != "" {
		fmt.Printf("cert      %s (ML-DSA-87)\n", pqBase+".crt")
		fmt.Printf("key       %s (ML-DSA-87)\n", pqBase+".key")
	}
	fmt.Printf("expires   %s\n", cert.NotAfter.UTC().Format(time.RFC3339))
	return 0
}

// pqCA is the hub's ML-DSA-87 CA, or nil when it has none yet: `serve`
// makes it at its first start.
func (h *hubContext) pqCA() *pki.CA {
	if set, err := h.auth.CAs(); err == nil {
		return set.PQ
	}
	return nil
}

// operatorPQFiles issues name an ML-DSA-87 certificate from pq under a new
// key, and returns that pair at pqBase, key first, for the caller to write
// in the same WriteAll as whatever else it replaces. An operator holding
// both pairs presents the ML-DSA-87 one where the hub shows its ML-DSA-87
// chain (transport.Client.PQCert), which is what lets it reach a hub run
// under GODEBUG=tlsauth=pq (DIVERGENCE 5.804.6).
func operatorPQFiles(pq *pki.CA, name string, lifetime time.Duration, pqBase string) ([]atomicfile.File, error) {
	key, err := pki.GeneratePQKey()
	if err != nil {
		return nil, err
	}
	der, err := pq.IssueOperatorPQ(key, name, lifetime)
	if err != nil {
		return nil, err
	}
	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		return nil, err
	}
	return []atomicfile.File{
		{Path: pqBase + ".key", Data: keyPEM, Mode: 0o600},
		{Path: pqBase + ".crt", Data: pki.EncodeCert(der), Mode: 0o644},
	}, nil
}

// replaceOperatorFiles writes every file of an operator create or renewal,
// in one call. A variable so that a test can see they arrive together: put
// back to a Write per file, the reissue race is only sampled, and a test
// that relied on sampling it would pass on the broken code most runs.
var replaceOperatorFiles = atomicfile.WriteAll

// mayReplaceOperatorPair reports whether `keys operator create` may write
// base.key and base.crt, which it does by replacing whatever is there.
//
// Replacing is the point when the pair is this operator's: re-running the
// command is how an operator certificate is renewed (handbook chapter 37).
// It was also all the command ever checked, and `--out` takes any path.
// `--out <pki_dir>/ca` replaced the enrollment CA's private key with an
// operator's, exited 0, and left a hub that would not start ("ca.crt is
// not a CA certificate") under a CA nobody could recover, so every node
// would have to enroll again. `--out <pki_dir>/hub` did the same to the
// hub's own pair. The key store refuses to overwrite a key, and this wrote
// around it. DIVERGENCE 5.745.
//
// So a pair is replaced only when the certificate there is an operator
// certificate for this same name. Anything else at either name is refused,
// and says what it found:
//
//   - a certificate that is not an operator's (the CA's, the hub's, a
//     node's, one from another PKI) or that does not parse;
//   - an operator certificate for somebody else, which would end that
//     operator's access as a side effect;
//   - a key with no certificate beside it, which is what a signer's
//     `.key` and `.pub` look like, and the CA's key after a crash. The one
//     exception is the default location, `<pki_dir>/hub/operator-<name>`,
//     where a key alone is what this command leaves when it is killed
//     between its two writes; refusing it there would strand the re-run
//     that fixes it, as 5.739 found for the hub.
//
// Nothing is checked about the key itself when the certificate is an
// operator's: a key that does not match it is a half-finished earlier run.
func mayReplaceOperatorPair(base, name string, defaultPlace bool) error {
	certPath, keyPath := base+".crt", base+".key"
	_, keyErr := os.Lstat(keyPath)
	raw, certErr := atomicfile.Read(certPath)
	switch {
	case certErr == nil:
		cert, err := pki.DecodeCert(raw)
		if err != nil {
			return fmt.Errorf("%s is there and is not a certificate this command made, so it is not replaced: %v", certPath, err)
		}
		owner, err := pki.OperatorFromCert(cert)
		if err != nil {
			return fmt.Errorf("%s is there and is not an operator certificate (its subject is %q), so neither it nor %s is replaced; choose another --out",
				certPath, cert.Subject.CommonName, keyPath)
		}
		if owner != name {
			return fmt.Errorf("%s is operator %s's certificate, so it is not replaced with one for %s; choose another --out",
				certPath, owner, name)
		}
		return nil
	case !errors.Is(certErr, fs.ErrNotExist):
		return fmt.Errorf("reading %s: %w", certPath, certErr)
	case keyErr == nil && !defaultPlace:
		return fmt.Errorf("%s is there with no certificate beside it, so it is not an operator's pair and is not replaced; choose another --out",
			keyPath)
	}
	return nil
}

func orAny(s string) string {
	if s == "" {
		return "any"
	}
	return s
}

func writeOut(args *cli.Args, v any) int {
	format, err := cli.ParseFormat(args.Flag("out", "json"))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	indent := cli.IntFlag(args, "indent", 2, 0)
	if err := cli.Write(os.Stdout, v, format, indent); err != nil {
		cli.Fatalf("%v", err)
	}
	return 0
}

// runKeysSigner makes the key SPEC 25.6 signs jobs with.
//
// It is generated here for convenience and it is not the hub's key. The
// whole mechanism rests on the hub not holding it, so the key is written
// where the operator asked and the hub keeps nothing: an estate that
// means it generates this on a workstation, or in a hardware token, and
// never lets the private half near the machine that dispatches jobs. The
// output says so rather than leaving it implied.
func runKeysSigner(args *cli.Args) int {
	if len(args.Positional) < 2 || args.Positional[1] != "create" {
		fmt.Fprint(os.Stderr, keysUsage)
		return cli.ExitUsage
	}
	if len(args.Positional) < 3 {
		cli.Usagef("signer create needs a name; it is what a node records when a signature verifies")
	}
	name := args.Positional[2]
	if strings.ContainsAny(name, " \t") {
		// The configuration line is `<name> <base64 key>`, split on
		// spaces, so a name with one in it would produce a line no node
		// can read -- and the failure would arrive later, on the node,
		// as a key that does not parse.
		cli.Fatalf("a signer name may not contain spaces: %q", name)
	}

	key, err := jobsign.GenerateKey(args.Flag("key-algorithm", jobsign.AlgorithmHybrid))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	keyPEM, err := jobsign.EncodePrivateKey(key)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	lines, err := jobsign.FormatSignerKeys(name, key)
	if err != nil {
		cli.Fatalf("%v", err)
	}

	base := args.Flag("out", "")
	if base == "" {
		h := openHub(args, false)
		base = h.files.Path("signer-" + name)
	}
	// 0600 and the private half first, for the reason `operator create`
	// gives: a public key written beside a private one that failed to
	// write is an invitation to configure a node to trust a key nobody
	// holds.
	if err := fileperm.WriteFile(base+".key", keyPEM, 0o600); err != nil {
		cli.Fatalf("%v", err)
	}
	if err := os.WriteFile(base+".pub", []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		cli.Fatalf("%v", err)
	}

	fmt.Printf("signer    %s\n", name)
	fmt.Printf("key       %s\n", base+".key")
	fmt.Printf("public    %s\n", base+".pub")
	fmt.Println()
	if len(lines) == 1 {
		fmt.Println("Put this line in job_signer_keys on every node that should accept it:")
	} else {
		// Both lines, and the order of the rollout, because a node that
		// is given the second line refuses every signature without an
		// ML-DSA half from then on (DIVERGENCE 5.801).
		fmt.Println("Put these lines in job_signer_keys on every node that should accept it. The")
		fmt.Println("first is the P-384 key and the second the ML-DSA-87 key; a node holding any")
		fmt.Println("ML-DSA-87 key requires both halves from every signer, so add the second line")
		fmt.Println("only once every signer the node trusts signs with a key made like this one:")
	}
	fmt.Println()
	for _, line := range lines {
		fmt.Printf("  %s\n", line)
	}
	fmt.Println()
	fmt.Println("Sign with `halostat-hub run --sign-key " + base + ".key`, and keep the private")
	fmt.Println("half off the hub: a signature the hub can produce protects nobody from a hub.")
	return 0
}
