package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/builtin"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/doctor"
	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/fips"
	"github.com/halostat/halostat/internal/hub"
	"github.com/halostat/halostat/internal/pillar"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/redact"
	"github.com/halostat/halostat/internal/template"
	"github.com/halostat/halostat/internal/value"
)

// runDoctor is SPEC 26.4's diagnostics for a hub.
//
// Fewer checks than a node's, and the difference is the point: a hub
// has no hub to be disconnected from or out of step with, and running
// "connectivity: skipped, this is a hub" on every invocation would be
// noise on every run rather than information on any. `internal/doctor`
// decides which checks belong to which role.
//
// Nothing here changes anything, and nothing here starts a listener: it
// reads the same configuration and the same directories `serve` would,
// which is what makes it safe to run on a hub that is already running.
func runDoctor(args *cli.Args) int {
	root := args.Flag("root", config.DefaultRoot)
	path := args.Flag("config", "")
	cfg, loadErr := config.Load(config.Hub, config.LoadOptions{
		Path: path, Root: root, AllowMissing: true,
	})
	// The redactor this invocation seeds while it compiles pillar. A
	// doctor run holds no other secrets, so it builds its own rather
	// than reaching for a hub context it does not need.
	secrets := redact.New()
	if cfg == nil {
		// Without a configuration there is nothing to check against,
		// and reporting nine skips would hide the one fact that
		// matters.
		fmt.Fprintf(os.Stderr, "halostat-hub doctor: %v\n", loadErr)
		return 1
	}
	shown := path
	if shown == "" {
		shown = root
	}

	report := doctor.Run(context.Background(), doctor.RoleHub, []doctor.Check{
		doctor.ConfigValidity(shown, loadErr, cfg.Warnings, doctor.Running{
			// The running hub records no digest of what it started with, and
			// this command is another process. It used to say "matches what
			// this process is running", which was true of the doctor and of
			// nothing an operator meant (DIVERGENCE 5.589).
			Basis: "the running hub records nothing to compare it with",
		}),
		hubCertificateCheck(args, cfg),
		hubFileServerCheck(cfg),
		hubTreeSignatureCheck(cfg),
		hubPillarCheck(cfg, secrets),
		hubDiskCheck(cfg),
		hubQueueCheck(cfg),
		doctor.ModuleVerification(builtin.New().Trust()),
		hubFIPSCheck(),
	})

	// Scrubbed on the way out. `doctor` prints what a check found, and
	// the pillar check's finding is a compilation error that can name a
	// decrypted value; nothing else here writes to the terminal.
	//
	// `--out json` reaches this now. The renderer -- `doctor.Value` since
	// the API needed it too -- was written for it and called from
	// nowhere, so the flag the usage text advertises was
	// accepted and ignored: a hub asked for JSON printed the table, which
	// is the accepted-and-does-nothing shape `InertKeys` exists to stop
	// happening to settings. DIVERGENCE 5.139.
	summary, format, err := cli.ParseOut("summary", args.Flag("out", "summary"))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if !summary && (format == cli.JSON || format == cli.YAML) {
		if err := cli.Write(os.Stdout, secrets.ScrubValue(doctor.Value(report)), format, 0); err != nil {
			cli.Fatalf("%v", err)
		}
		return report.ExitCode()
	}
	fmt.Printf("halostat-hub doctor — %s\n\n", shown)
	fmt.Print(secrets.Scrub(report.Text()))
	return report.ExitCode()
}

// hubCertificateCheck reads the hub's own certificate and its CA.
//
// The CA is the one that matters most and is the one nobody watches: it
// is issued for years, so it is never the thing anybody is thinking
// about, and when it lapses every node in the estate stops at once.
// boundOperators lists the operator names the host's policy binds, and a
// note when it could not find out.
//
// `loadPolicyFile` is the command-line path and calls `cli.Fatalf` on a
// missing or unparseable policy, which is right for `policy show` and
// wrong here: a diagnostic that exits on the first thing it finds wrong
// reports nothing about everything else. So this reads the file itself
// and returns what it managed to learn.
//
// A missing policy is not a note. A hub with no policy authorizes
// nothing and says so elsewhere, and there are no bindings for this
// check to be missing. A policy that exists and does not parse is a
// note, because then the set of operators this check covers is smaller
// than the set the name promises and nothing else would say so.
//
// Globs are skipped deliberately. SPEC 23.5 allows `cert:CN=relay-*` so
// that a fleet of relays is one line, and a pattern names no file: there
// is nothing to check the expiry of and no way to know how many
// certificates were meant to exist.
func boundOperators(cfg *config.Config) (names []string, note string) {
	path := policyPath(cfg)
	src, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ""
		}
		return nil, "the policy at " + path + " could not be read (" + err.Error() +
			"), so operator certificates it names are not covered here"
	}
	loaded, _, err := policy.Load(src, path)
	if err != nil {
		return nil, "the policy at " + path + " does not parse (" +
			doctorFirstLine(err.Error()) +
			"), so operator certificates it names are not covered here"
	}
	const prefix = "cert:CN="
	seen := map[string]bool{}
	for _, b := range loaded.Bindings {
		if !strings.HasPrefix(b.Principal, prefix) {
			continue
		}
		name := strings.TrimPrefix(b.Principal, prefix)
		if name == "" || strings.ContainsAny(name, "*?[") {
			continue
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, ""
}

// doctorFirstLine keeps a multi-line parse error to one line, because a
// check's detail is one line.
func doctorFirstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// readCABundle adds every CA in ca.crt to certs. Between `keys rotate-ca
// begin` and `finish` the file holds the old CA and the new one, each
// expiring on its own, so each gets its own row: the old CA running out
// must not hide behind the new one (#997 item 2; the node's and the API's
// checks already do this, DIVERGENCE 5.787). The fingerprint is in the
// label because two CAs may share a common name.
func readCABundle(certs map[string]doctor.Expected, files pki.Files, label, file string, notice time.Duration) {
	// DecodeCerts and not ReadCAs: this check reports validity and expiry,
	// and whether the set is a coherent CA bundle is the rotation's to say.
	// atomicfile.Read, not os.ReadFile: a node's renewal replaces ca.crt, and
	// on Windows a plain read refuses (or is refused by) that replace (5.721).
	raw, err := atomicfile.Read(files.Path(file))
	var cas []*x509.Certificate
	if err == nil {
		cas, err = pki.DecodeCerts(raw)
	}
	if err != nil {
		certs[label] = doctor.Expected{Kind: doctor.EnrollmentCA, Unreadable: err, WarnWithin: notice}
		return
	}
	if len(cas) == 1 {
		certs[label] = doctor.Expected{Kind: doctor.EnrollmentCA, Cert: cas[0], WarnWithin: notice}
		return
	}
	for _, ca := range cas {
		fingerprint, _ := pki.FingerprintCert(ca)
		if len(fingerprint) > 11 {
			fingerprint = fingerprint[:11]
		}
		certs[fmt.Sprintf("%s %q %s", label, ca.Subject.CommonName, fingerprint)] =
			doctor.Expected{Kind: doctor.EnrollmentCA, Cert: ca, WarnWithin: notice}
	}
}

func hubCertificateCheck(args *cli.Args, cfg *config.Config) doctor.Check {
	files := openHubFiles(args, cfg, nil)

	// Thirty days rather than the node's fourteen. Reissuing a CA means
	// every node re-enrolling or every certificate being reissued
	// against a new chain, which is a change to schedule rather than an
	// afternoon's work.
	const infraNotice = 30 * 24 * time.Hour
	// Seven for an operator credential, and the shorter window is the
	// point rather than an oversight. `keys operator create` defaults to
	// a 720h lifetime, so a thirty-day window would report every
	// default-lifetime operator certificate as expiring on the day it
	// was issued: permanently yellow, and therefore read by nobody.
	// Reissuing one is a single command that keeps the same
	// cert:CN=<name>, so a week is ample notice.
	const operatorNotice = 7 * 24 * time.Hour

	certs := map[string]doctor.Expected{}
	read := func(label, file string, kind doctor.CertificateKind, notice time.Duration) {
		cert, err := files.ReadCert(file)
		if err != nil {
			// Reported as a failure rather than skipped: nothing will
			// connect with it, and a check that stays quiet about a file
			// it could not parse is one that passes on a broken hub. As
			// unreadable, with the reason, and not as expired: an empty
			// certificate stood in for it, and its zero NotAfter printed
			// as "expired -9223372036854ms ago" (DIVERGENCE 5.594).
			certs[label] = doctor.Expected{Kind: kind, Unreadable: err, WarnWithin: notice}
			return
		}
		certs[label] = doctor.Expected{Kind: kind, Cert: cert, WarnWithin: notice}
	}

	// Every operator credential the configured key directory holds, from
	// the same lister `run` uses to choose one, so the hub cannot
	// authenticate with a certificate nothing is watching. This is what
	// the check was missing: it reported on the hub's own pair, passed,
	// and said nothing while the credential an operator actually
	// presents had expired. DIVERGENCE 5.159.
	onDisk := files.OperatorNames()

	// And every operator the host's own policy binds, whether or not a
	// file exists for it. The policy is the statement of which
	// principals this hub expects, so a `cert:CN=` binding with no
	// certificate is something the operator configured and nobody
	// issued -- reported, because the check's coverage would otherwise
	// be "whatever happens to be on disk", which is silent about exactly
	// the case somebody is waiting on.
	bound, policyNote := boundOperators(cfg)

	operators := append([]string(nil), onDisk...)
	have := map[string]bool{}
	for _, name := range onDisk {
		have[name] = true
	}
	var unissuedNames []string
	for _, name := range bound {
		if !have[name] {
			unissuedNames = append(unissuedNames, name)
		}
	}
	sort.Strings(unissuedNames)

	// A key directory holding none of the three is a hub that has not
	// been set up, which CertificateExpiry reports as a skip. Naming the
	// hub's own pair as absent in that state would turn "not initialised
	// yet" into two failures.
	initialised := files.Exists(pki.HubCertFile) || files.Exists(pki.CACertFile) || len(operators) > 0

	for label, held := range map[string]struct {
		file string
		kind doctor.CertificateKind
	}{
		"this hub's certificate": {pki.HubCertFile, doctor.HubCertificate},
		"the enrollment CA":      {pki.CACertFile, doctor.EnrollmentCA},
	} {
		switch {
		case files.Exists(held.file) && held.kind == doctor.EnrollmentCA:
			readCABundle(certs, files, label, held.file, infraNotice)
		case files.Exists(held.file):
			read(label, held.file, held.kind, infraNotice)
		case initialised:
			// Named here and not on disk. A nil certificate is reported
			// rather than skipped, so a hub holding a CA and no
			// certificate of its own says so instead of passing on the
			// half it still has.
			certs[label] = doctor.Expected{Kind: held.kind, WarnWithin: infraNotice}
		}
	}
	// The ML-DSA-87 CA and the hub's certificate under it (5.804), once
	// `serve` has made the CA. A hub that has none is a hub this build has
	// not started yet, not a fault, so neither is expected until the CA is
	// there; and then the certificate is.
	if files.Exists(pki.PQCACertFile) {
		read("the ML-DSA-87 enrollment CA", pki.PQCACertFile, doctor.EnrollmentCA, infraNotice)
		if files.Exists(pki.HubPQCertFile) {
			read("this hub's ML-DSA-87 certificate", pki.HubPQCertFile, doctor.HubCertificate, infraNotice)
		} else {
			certs["this hub's ML-DSA-87 certificate"] = doctor.Expected{Kind: doctor.HubCertificate, WarnWithin: infraNotice}
		}
	}
	for _, name := range operators {
		read("operator "+name, pki.OperatorCertFile(name), doctor.OperatorCertificate, operatorNotice)
		// Its ML-DSA-87 certificate, when it has one (5.804.6): issued with
		// the same lifetime, but a pair is reissued as two certificates,
		// and the one nothing watches is the one that expires unseen.
		if pqFile := pki.OperatorPQBase(pki.OperatorPrefix+name) + ".crt"; files.Exists(pqFile) {
			read("operator "+name+" (ML-DSA-87)", pqFile, doctor.OperatorCertificate, operatorNotice)
		}
	}
	for _, name := range unissuedNames {
		certs["operator "+name] = doctor.Expected{
			Kind:       doctor.OperatorCertificate,
			WarnWithin: operatorNotice,
			Absence:    doctor.Warn,
			AbsentDetail: "the policy binds " + pki.Principal(name) +
				" and no certificate has been issued for it",
		}
	}
	// A policy that could not be read means this check covers less than
	// its name claims, and saying nothing about that is the defect this
	// entry is about wearing a different hat. Nothing else in `doctor`
	// reads the policy, so there is no other row for it to appear in.
	//
	// Operator, because what it stands in for is the operator
	// certificates the policy would have named. A Warn absence takes the
	// unissued remedy rather than a kind's, so the kind changes nothing
	// printed today; it is set so that a later change to that cannot
	// print the unclassified sentence here.
	if policyNote != "" {
		certs["the hub's policy"] = doctor.Expected{
			Kind:         doctor.OperatorCertificate,
			WarnWithin:   operatorNotice,
			Absence:      doctor.Warn,
			AbsentDetail: policyNote,
		}
	}
	return doctor.CertificateExpiry(certs, time.Now())
}

func hubFileServerCheck(cfg *config.Config) doctor.Check {
	env := cfg.String("env", "base")
	roots := cfg.StringSlice("file_roots:" + env)
	var unreadable error
	for _, root := range roots {
		if _, err := os.Stat(root); err != nil {
			unreadable = err
			break
		}
	}
	// What else serves files. A hub whose tree comes from git or S3 has no
	// `file_roots` and serves perfectly well; the check read the roots
	// alone and told it that nothing could be served and every `source:`
	// would fail. What is configured is counted: a remote or a bucket
	// cannot be reached from here without a network call, which a
	// diagnostic that must not change anything does not make. DIVERGENCE
	// 5.554.
	source := "file_roots for " + env
	served := append([]string(nil), roots...)
	if namesBackend(cfg, "git") || namesBackend(cfg, "gitfs") {
		if n := listLen(cfg, "gitfs_remotes"); n > 0 {
			source += " and the git backend"
			served = append(served, fmt.Sprintf("%d git remote(s)", n))
		}
	}
	if namesBackend(cfg, "s3") || namesBackend(cfg, "s3fs") {
		if n := listLen(cfg, "s3_buckets"); n > 0 {
			source += " and the S3 backend"
			served = append(served, fmt.Sprintf("%d S3 bucket(s)", n))
		}
	}
	return doctor.FileServerReachable(source, served, unreadable)
}

// hubTreeSignatureCheck looks at the `file_roots` trees for the two
// things that make this hub refuse, or every requiring node refuse, a
// signed tree: a `_halite/` holding anything else, and a hide rule over
// the manifest. A gitfs or S3 tree is materialised by the running hub, so
// it is not read here; the hub logs its refusal of one when a node asks.
func hubTreeSignatureCheck(cfg *config.Config) doctor.Check {
	dirs := cfg.Roots("file_roots")
	roots := fileserver.NewRoots(dirs)
	roots.IgnoreGlobs = cfg.StringSlice("file_ignore_glob")
	_ = roots.SetIgnoreRegexes(cfg.StringSlice("file_ignore_regex"))
	var reserved []string
	for _, env := range roots.Envs() {
		if err := roots.ReservedProblem(env); err != nil {
			reserved = append(reserved, err.Error())
		}
	}
	return doctor.ServedTreeSignatures(len(dirs), reserved, roots.HidesManifest())
}

// listLen is how many entries a configured list holds.
func listLen(cfg *config.Config, key string) int {
	raw, ok := cfg.Get(key)
	if !ok {
		return 0
	}
	list, _ := raw.([]any)
	return len(list)
}

// hubPillarCheck compiles the pillar the way a node asking for one
// would, but for no node in particular.
//
// A pillar that does not compile is the failure that takes a whole
// estate out at once, and it takes it out at the moment a node asks
// rather than at the moment somebody edits the tree. Compiling it here
// moves the discovery to where an operator is already looking.
func hubPillarCheck(cfg *config.Config, secrets *redact.Set) doctor.Check {
	env := cfg.String("pillarenv", cfg.String("env", "base"))
	// With no pillarenv a node is sent every environment's pillar,
	// merged, so that is what is compiled here. DIVERGENCE 5.288.
	all := cfg.String("pillarenv", "") == ""
	// Before the roots: a hub with external sources and no roots is
	// one whose sources never run, and `serve` refuses to start on it.
	// DIVERGENCE 5.258.
	if err := extPillarWithoutRoots(cfg); err != nil {
		return doctor.PillarCompiles(err, 0)
	}
	roots := map[string][]string{env: cfg.StringSlice("pillar_roots:" + env)}
	if all {
		roots = cfg.Roots("pillar_roots")
	}
	if len(roots) == 0 || len(roots[env]) == 0 && !all {
		return doctor.PillarCompiles(nil, 0)
	}
	// Compiled for a node with no grains, which reaches the top file and
	// every SLS matching `'*'` — the majority of a pillar tree, and the
	// part that breaks. An SLS behind a grain target is not reached and
	// cannot be: which files a real node gets is a question about that
	// node, and `halostat-node doctor` compiles the whole of its own. The
	// two together are the answer; this half is the one an operator can
	// run without leaving the hub.
	strategy, _ := value.ParseStrategy(cfg.String("pillar_source_merging_strategy", "smart"))
	registry := builtin.HubSafe()
	c := &pillar.Compiler{
		Loader: fileserver.NewRoots(roots),
		Config: pillar.Config{
			// The same dispatcher the hub uses when it compiles pillar
			// for a real node. Without it `salt['grains.get']` is
			// undefined, and a pillar top that branches on a grain --
			// which is what a top file is for -- failed this check on
			// every estate that has one, reporting a broken pillar that
			// compiles perfectly well when a node asks for it.
			NewSalt: func(partial *value.Map) template.Dispatcher {
				return exec.TemplateDispatcher{
					Registry: registry,
					Context: &exec.Context{
						Ctx:    context.Background(),
						Grains: value.NewMap(0),
						Pillar: partial,
						Config: value.NewMap(0),
						NodeID: "halostat-hub-doctor",
						Env:    env,
					},
				}
			},
			Env:     env,
			AllEnvs: all,
			NodeID:  "halostat-hub-doctor",
			Grains:  value.NewMap(0),
			// The allowlist this hub actually serves with. Judging the
			// tree against SPEC 12.4's default instead would report
			// targeting as unsafe on an estate that has deliberately
			// widened it, and miss it on one that has narrowed it.
			TrustedGrains: cfg.StringSlice("pillar_trusted_grains"),
			// The keyring the hub serves with, not the one belonging to
			// whoever ran `doctor`. Without this the check invoked gpg
			// with no GNUPGHOME and reported every encrypted pillar as
			// broken -- on a hub whose nodes were being served that
			// same pillar, decrypted, all along. DIVERGENCE 5.110.
			GPG: gpgOptionsFor(cfg),
			// This check decrypts the same pillar the hub serves, and
			// reports what went wrong when it does not compile. An
			// error naming what was inside a GPG block is exactly the
			// kind of detail this check exists to print. DIVERGENCE
			// 5.110.
			OnSecret: secrets.Add,
			// And scrubs, with what it learned, the rendered lines an
			// error shows: a compile error is what this check prints.
			// DIVERGENCE 5.574.
			Secrets:  secrets,
			Strategy: strategy,
		},
	}
	compiled := c.Compile()
	if compiled == nil {
		return doctor.PillarCompiles(fmt.Errorf("the compiler returned nothing"), 0)
	}
	if err := compiled.Err(); err != nil {
		return doctor.PillarCompiles(err, 0)
	}
	keys := 0
	if compiled.Pillar != nil {
		keys = compiled.Pillar.Len()
	}
	return doctor.PillarCompiles(nil, keys)
}

func hubDiskCheck(cfg *config.Config) doctor.Check {
	usage := map[string]doctor.FreeSpace{}
	for _, dir := range doctor.DirsOf(
		cfg.String("state_dir", config.DefaultStateDir),
		cfg.String("cache_dir", config.DefaultCacheDir),
	) {
		free, err := doctor.Free(dir)
		usage[dir] = doctor.FreeSpace{Free: free, Err: err}
	}
	// A hub that cannot write a job record refuses the job, so the
	// floor is higher than a node's: it is the difference between a
	// slow estate and one that cannot be told to do anything.
	return doctor.DiskFree(usage, 2<<30, 256<<20)
}

// hubQueueCheck reports the reactor's bound rather than its depth.
//
// The depth is a running hub's, and this command deliberately does not
// start one or connect to one — a diagnostic that needed the thing it
// diagnoses to be healthy would be no use on the day it is not. What it
// can say from the configuration is what the bound will be, which is
// the number that turns a backlog into loss, and `halostat-hub metrics`
// reads the live depth from a hub that is running.
func hubQueueCheck(cfg *config.Config) doctor.Check {
	if len(cfg.StringSlice("reactor")) == 0 && cfg.String("reactor", "") == "" {
		return doctor.QueueDepths(nil)
	}
	// The reactor's own default, which it reads when nothing overrides
	// it. Named here rather than repeated as a literal so the two
	// cannot drift; DIVERGENCE has a section on documentation that
	// copies a number instead of reading it.
	depth := hub.DefaultReactorQueueDepth
	return doctor.QueueDepths(map[string]doctor.QueueDepth{
		"reactor (configured bound; run `halostat-hub metrics` for the live depth)": {
			Depth: 0, Limit: depth,
		},
	})
}

// hubFIPSCheck compares this binary's mode with the host kernel's.
//
// The same argument as the node's, and it applies to a hub for the
// stronger reason: the hub is where enrollment happens, so a hub whose
// cryptography is not what an assessment covers is every node's problem
// rather than one node's.
func hubFIPSCheck() doctor.Check {
	state := doctor.FIPSState{
		Artifact: fips.Artifact(),
		Enabled:  fips.Enabled(),
		Enforced: fips.Enforced(),
		Module:   fips.Module(),
		Platform: runtime.GOOS,
	}
	on, ok, why := fips.KernelMode()
	if ok {
		state.Kernel = &on
	} else {
		state.NoKernel = why
	}
	return doctor.FIPSConsistency(state)
}
