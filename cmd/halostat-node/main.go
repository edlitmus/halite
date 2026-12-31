// Command halostat-node is the endpoint agent and the local executor. It
// replaces three of Salt's entry points in one binary: the agent, the
// local caller, and the proxy. SPEC section 2.2.
//
// This build carries everything a node does about its own tree without a
// hub, and everything it does with one: enrollment, renewal, the
// subscribe stream, running the jobs that arrive on it, hub-compiled
// pillar, the file server as a source, beacons, the scheduler, and the
// mine.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/halostat/halostat/internal/builtin"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/extension"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/fnmatch"
	"github.com/halostat/halostat/internal/grains"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/jobsign"
	hlog "github.com/halostat/halostat/internal/log"
	"github.com/halostat/halostat/internal/pillar"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/redact"
	"github.com/halostat/halostat/internal/relay"
	"github.com/halostat/halostat/internal/render"
	"github.com/halostat/halostat/internal/returner"
	"github.com/halostat/halostat/internal/state"
	"github.com/halostat/halostat/internal/template"
	"github.com/halostat/halostat/internal/tracing"
	"github.com/halostat/halostat/internal/value"
	"github.com/halostat/halostat/internal/version"
)

var usage = `halostat-node — the managed endpoint agent and local executor

Usage:
  halostat-node call <module.function> [args...]   run one module function
  halostat-node state <subcommand> [args...]       compile or apply state
  halostat-node grains <items|item|get|ls> [key]   read this node's grains
  halostat-node pillar <items|item|get> [key]      read this node's pillar
  halostat-node lint <path>                        render and parse without executing
  halostat-node version                            print the build identity
  halostat-node enroll                             ask a hub for a certificate
  halostat-node renew                              replace this node's certificate
  halostat-node connect                            hold the stream open to the hub
  halostat-node event send <tag> [json]            put an event on the hub's bus
  halostat-node doctor                             check this node and say what to fix
  halostat-node verify-evidence                    check this node's local job record
  halostat-node undo-pki-layout                    move the key directory back for an older binary

enroll and connect flags:
  --hub <address>      the hub to dial, default from the hub setting
  --ca-file <path>     the hub CA to pin, for a node enrolling for the first time
  --hub-fingerprint <fp>  the CA digest this node expects, checked before enrolling
  --token <secret>     a bootstrap token, for the token mode of SPEC 7.3; it is visible
                       in the process table while this runs
  --token-file <path>  read the bootstrap token from a file; unlike --token it is
                       not in the process table
  --wait               keep asking until an operator accepts the request
  --pki-dir <dir>      root of the key material, default ` + config.DefaultPKIDir + `;
                       this node keeps its files in <dir>/node
  --force              enrol again from a new key, moving the old one aside
  --key-algorithm <a>  ecdsa-p384, the only one (P-256 is no longer issued)
  --server-name <name> the name to verify in the hub's certificate
  --correlation <id>   tie an event to the ones that caused it

verify-evidence flags:
  --anchors <file>     also check the chain against the heads the hub
                       recorded, as ` + "`halostat-hub evidence anchors <node>`" + ` prints them
  --ca-file <path>     the CA certificate receipts are checked against,
                       default hub_ca_file or <pki-dir>/node/ca.crt
  --pki-dir <dir>      root of the key material, default ` + config.DefaultPKIDir + `;
                       ca.crt is read from <dir>/node

Common flags:
  --help               describe the program without running a command
  --local              work from local roots rather than through a hub
  --config <path>      configuration file, default <root>/node.yaml
  --root <dir>         configuration root, default ` + config.DefaultRoot + `
                       state_dir and the other /var paths do not follow it
  --file-root <dir>    a state root, repeatable; implies --local, except
                       on connect, where it is the fallback tree
  --pillar-root <dir>  a pillar root, repeatable; implies --local, except
                       on connect, where it is the fallback pillar
  --env <name>         environment, default base
  --pillarenv <name>   pillar environment, defaulting to --env
  --id <node-id>       override the node identity
  --out <format>       nested (default), json, yaml, txt, quiet
  --indent <n>         indent for json output
  --test               run every state in test mode, changing nothing
  --permissive         allow undefined template names, as Salt does
  --log-level <level>  error, warn, info (default), debug, or trace
  --log-fmt <format>   json (default) or console
  --legacy-arg-parse   read every argument as YAML, as Salt does, and log
                       each coercion; SPEC section 9.2
  --reveal             print pillar values rather than masking them; pillar
                       output masks decrypted and secrets-manager values
  --rendered           with lint, print each file's rendered output,
                       numbered, with the template line each came from

State subcommands:
  apply [sls...]       apply the highstate, or the named SLS files
  highstate            apply the highstate
  sls <name>...        apply the named SLS files
  show_top             print the top file matches for this node
  show_highstate       print the assembled high state
  show_lowstate        print the ordered low state
  show_sls <name>...   print the high state of the named SLS files
  show_states          print the state IDs that would run

undo-pki-layout flags:
  --pki-dir <dir>      root of the key material, default from pki_dir;
                       files in <dir>/hub and <dir>/node move back to <dir>
  --dry-run            say each move that would be made and change nothing

undo-pki-layout moves a key directory back to the flat layout that binaries
older than the per-role pki_dir layout (DIVERGENCE 5.836) read. Use it when
rolling back to such a binary, after the hub and the node have stopped. It
never overwrites: a top-level file with a different content than the one in
hub/ or node/ stops it with nothing moved. On a host that runs both roles it
handles both, and the hub's ca.crt is the one left at the top level.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
	sub := os.Args[1]
	args, err := cli.Parse(os.Args[2:])
	if err != nil {
		// A command line that will not parse is a usage error, as an
		// unknown flag is. DIVERGENCE 5.219.
		cli.Usagef("%v", err)
	}

	// `--help` after any subcommand describes the program rather than
	// running it: `enroll --help` must not enrol.
	if args.Help() {
		fmt.Print(usage)
		os.Exit(0)
	}
	cli.RejectUnknownFlags(args, "halostat-node "+sub, usage)

	switch sub {
	case "version", "--version", "-v":
		fmt.Println(version.Full("halostat-node"))
	case "help", "--help", "-h":
		fmt.Print(usage)
	case "call":
		exitWith(runCall(args))
	case "state":
		exitWith(runState(args))
	case "grains":
		exitWith(runGrains(args))
	case "pillar":
		exitWith(runPillar(args))
	case "lint":
		exitWith(runLint(args))
	case "enroll":
		exitWith(runEnroll(args))
	case "renew":
		exitWith(runRenew(args))
	case "connect", "serve":
		exitWith(runConnect(args))
	case renderSandboxCommand:
		// The child half of SPEC 25.4's render sandbox, started by a
		// node that re-executed itself. Not in the usage text: a person
		// has no reason to run it, and it speaks a framed protocol on
		// stdin.
		exitWith(runRenderSandbox(args))
	case "oneshot":
		// The mode `halostat-hub ssh` invokes on a target after pushing
		// this binary. Not in the usage text: a person has no reason to
		// run it, and it reads a job on stdin.
		exitWith(runOneshot(args))
	case "event":
		exitWith(runEvent(args))
	case "doctor":
		exitWith(runDoctor(args))
	case "undo-pki-layout":
		exitWith(runUndoPKILayout(args))
	case "verify-evidence":
		exitWith(runVerifyEvidence(args))
	default:
		fmt.Fprintf(os.Stderr, "halostat-node: unknown subcommand %q\n\n%s", sub, usage)
		os.Exit(cli.ExitUsage)
	}
}

// node holds everything one local invocation needs.
type node struct {
	// streams is how returns reach the subscribe stream's own connection
	// (streamReturns). Set when the agent starts; nil in a one-shot run.
	streams *streamReturns
	// returnSpool holds returns the hub could not be given, and
	// reconnected says a new stream is up to send them on. Both nil in a
	// one-shot run.
	returnSpool *relay.Spool
	reconnected chan struct{}
	// beaconSpool holds beacon events the hub could not be given. A
	// pointer, like the node's other locks, because forJob copies the
	// node. Nil until beacons start.
	beaconSpool *beaconSpool
	// identityMu is held while the node's key and certificate are read
	// as a pair, and for the whole of a renewal: the hub call, the new
	// key and the new certificate. A renewal writes the key first and
	// the certificate second, and the hub revokes the old serial the
	// moment it issues the new one -- so a reconnect that read between
	// the two writes would hold a key and a certificate that do not go
	// together, and one that read before them would present a serial the
	// hub has just denied. Under the lock a reader gets the old pair or
	// the new one, and a reconnect during a renewal waits for it.
	//
	// A pointer, because a job runs on a shallow copy of the node
	// (forJob) and a copied mutex is a second, unrelated lock.
	identityMu *sync.Mutex
	// renewAsked carries the hub's requests to renew now (askRenewal) to
	// the renewal loop. Made with the node, buffered by one.
	renewAsked chan pki.KeyAlgorithm

	// grainsMu guards `grains`, which the refresh loop and a runtime
	// `grains` change replace while jobs start and read it. A pointer for
	// the reason identityMu is one. Nil in a node built by hand, which
	// is then not shared. DIVERGENCE 5.553.
	grainsMu *sync.RWMutex

	cfg      *config.Config
	registry *builtin.Registries
	grains   *value.Map
	nodeID   string
	env      string
	// pillarEnv is the environment the pillar is compiled from, which
	// defaults to env but need not equal it: SPEC 12.2 lets a tree hold
	// its pillar in one environment while states move between several.
	pillarEnv string
	// pillarAll is `pillarenv` left unset, by flag and by configuration:
	// the pillar is then every environment's, merged, as Salt compiles
	// it, and pillarEnv is only the environment the node runs in.
	// DIVERGENCE 5.288.
	pillarAll bool
	test      bool
	format    cli.Format
	indent    int
	log       *hlog.Logger
	secrets   *redact.Set
	// files is the tree a run compiles against: this node's own roots,
	// or the hub's file server. One interface, because a state that
	// says `source: salt://web/nginx.conf` must not know which it got.
	files   stateTree
	pillars *fileserver.Roots
	undef   template.UndefinedMode
	// sandbox holds SPEC 25.4's render child, built on first use when
	// `render_sandbox` is on. A pointer to a holder rather than the
	// sandbox itself, because a job runs on a shallow copy of the node:
	// with the sandbox as a field, a copy that found it nil built one of
	// its own, and the agent's close never reached it (DIVERGENCE 5.597).
	// The holder is shared, so the agent and every job use one child and
	// the agent closes it.
	sandbox *sandboxHolder
	// hub is the client pillar and file fetches go through; see hubLink.
	hub *hubLink
	// args and root are kept so that a job from a hub naming a
	// different environment can have its roots rebuilt, rather than
	// silently running against the environment this invocation happened
	// to be started in.
	args *cli.Args
	root string
	// executor and refusals exist only in the agent: a one-shot command
	// line has no queue and nothing to post a refusal to.
	executor *executor
	refusals chan *job.Return
	// hubPillar asks the hub to compile this node's pillar. Nil for a
	// node working from its own roots, which is what `--local` and a
	// node with no hub do.
	hubPillar func(env string, all bool) (*value.Map, error)
	// pillarPushed is agentless mode: hubPillar answers with the one
	// pillar the hub compiled and sent with the job, whatever
	// environment it is asked for, so a job naming another pillarenv is
	// refused rather than given that one. DIVERGENCE 5.716.
	pillarPushed bool
	// pillarQuiesce is what the last pillar the agent read said about
	// quiesce, shared by every copy a job runs on. Nil outside the agent,
	// so that `doctor` and a one-shot command, which compile pillars of
	// their own, never change what the agent recorded. DIVERGENCE 5.703.
	pillarQuiesce *pillarQuiesce
	// events forwards an event to the hub's bus. Nil for a node with
	// no hub, and `event.send` says so rather than reporting a success
	// nobody received.
	events exec.EventSender
	// mine publishes to and reads from the mine on the hub. Nil for a
	// node with no hub, where there is nothing to publish to.
	mine exec.MineAccess
	// returns is the configured returner of SPEC 20.3, built once at
	// startup so a misconfiguration stops the node rather than being
	// discovered by the first scheduled job that had somewhere to go.
	returns returner.Returner
	// extensions are the signed bridges of SPEC section 24. Nil on a
	// node with none, which is the normal case.
	extensions *extension.Runtime
	// hubTree records that this node is compiling against the hub's
	// tree, so a reconnect does not probe the file server again for a
	// tree it already has.
	hubTree bool
	// hubRemote is the hub's tree, whatever n.files has been wrapped in
	// for the length of a run.
	hubRemote *fileserver.Remote
	// pkiDir is where this node's key is, as the command line resolved it.
	pkiDir string
	// beacons and schedule are the running engines, which the
	// management functions of SPEC 16.1 and 20.1 act on. Nil on a
	// one-shot command line, where there is nothing running to change.
	beacons  exec.BeaconControl
	schedule exec.ScheduleControl
	// reloadSchedule re-reads the schedule from disk. Set with the
	// engine.
	reloadSchedule func() error
	// metrics is what this node counts about itself, served by the agent
	// on `metrics_listen`. Never nil; a node that records nothing gets
	// one whose families are all nil.
	metrics *nodeMetrics
	// tracer is SPEC 26.3's, or nil where tracing is off -- which is
	// the default and is a nil pointer rather than a disabled object,
	// so an untraced node allocates nothing per job.
	tracer *tracing.Tracer
	// jobCtx carries the running job's span, so that a state and a file
	// transfer become children of it without every seam between here
	// and a module growing a span parameter. Nil outside a job, which
	// yields a nil span, which every method accepts.
	jobCtx context.Context
	// signatureRequired and signerKeyList are SPEC 25.6's detached job
	// signing, read once at startup.
	//
	// Read once because they are the node's own decision: a requirement
	// re-read per job from a file the hub can serve would be a control
	// the hub could turn off. Nothing in this build lets a hub write
	// node configuration, and keeping them here makes that structural
	// rather than incidental.
	signatureRequired signatureRequirement
	signerKeyList     []jobsign.SignerKey
	// signerKeysSkipped is how many `job_signer_keys` lines were not a
	// usable key, so that a refusal can say the list is not empty.
	signerKeysSkipped int
	// treeGuard is issue 764's check of signed state content, nil where
	// `require_state_signature` is false. Read once at startup for the
	// reason signatureRequired is, and shared by every copy of the node
	// and every tree, so the high-water marks are one set.
	treeGuard *fileserver.TreeGuard
	// treeSignatureLocal is `state_signature_local`: whether the guard
	// covers this node's own roots as well as the hub's tree.
	treeSignatureLocal bool
	// evidence is SPEC 25.7's hash-chained local record. A pointer,
	// because a job runs against a shallow copy of the node and both
	// halves must append to the same chain. Never nil; whether anything
	// is recorded depends on the `evidence` setting and on the directory
	// being usable.
	evidence *evidenceState
	// statesRunning counts the state runs in progress, which is what
	// `disable_during_state_run` reads. SPEC 16.3.
	//
	// A pointer, because a job runs against a shallow copy of the node
	// and the two have to agree about whether a state run is in
	// progress -- and because a lock may not be copied at all.
	statesRunning *atomic.Int64
}

// setup loads configuration, resolves the identity, and collects grains.
func setup(args *cli.Args) *node { return setupWith(args, true) }

// setupWith is setup, saying whether this command may move the node's
// state out of the directory it shared with the hub. Every command may
// but doctor, which changes nothing.
func setupWith(args *cli.Args, moveState bool) *node {
	root := args.Flag("root", config.DefaultRoot)
	cfg, err := config.Load(config.Node, config.LoadOptions{
		Path:         args.Flag("config", ""),
		Root:         root,
		AllowMissing: true,
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}
	// The redactor is built before the logger, because the logger holds
	// it: SPEC 26.1 applies redaction at the sink so that a log line
	// added later cannot forget about it.
	secrets := redact.New()
	seedConfiguredSecrets(secrets, cfg)
	logger, err := buildLogger(args, cfg, secrets)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	cli.Redact = secrets.Scrub
	for _, w := range cfg.Warnings {
		logger.Warn(w, "component", "config")
	}

	// SPEC 25.4 asks that a spawned process get an explicit PATH. Applied
	// to this process, because everything a state runs inherits it and
	// exec.CleanEnv reads it back — so one setting covers cmd.run, the
	// package providers, git, gpg, and the parent's own lookups of those
	// binaries, rather than each of them growing its own.
	//
	// Without it the search path is whatever started the program: rc.d,
	// systemd, and an operator's shell all hand over different ones, so
	// a state that finds a binary by hand fails under the service.
	if p := cfg.String("exec_path", ""); p != "" {
		if err := os.Setenv("PATH", p); err != nil {
			cli.Fatalf("could not set the execution path: %v", err)
		}
	}

	format, err := cli.ParseFormat(args.Flag("out", cfg.String("output", "nested")))
	if err != nil {
		cli.Fatalf("%v", err)
	}

	n := &node{
		identityMu:    &sync.Mutex{},
		renewAsked:    make(chan pki.KeyAlgorithm, 1),
		grainsMu:      &sync.RWMutex{},
		statesRunning: new(atomic.Int64),
		evidence:      &evidenceState{},
		sandbox:       &sandboxHolder{},
		hub:           &hubLink{},
		metrics:       newNodeMetrics(cfg),
		cfg:           cfg,
		log:           logger,
		secrets:       secrets,
		registry:      builtin.New(),
		env:           args.Flag("env", cfg.String("env", "base")),
		test:          args.Bool("test", cfg.Bool("test", false)),
		format:        format,
		indent:        cli.IntFlag(args, "indent", 0, 0),
		undef:         template.Strict,
	}
	// Before anything reads state_dir: the move is from the directory
	// this node used to share with the hub, and once only. Every
	// command, as pkiFiles is, so that a host whose first command after
	// the upgrade is `halostat-node call` does not read an empty state
	// directory beside the full one. DIVERGENCE 5.853.
	if moveState {
		n.moveSharedState()
	}
	n.warnStateDirs()
	useTemplateRandomKey(n.pkiFiles(args).Dir, logger)
	if args.Bool("permissive", false) || cfg.String("undefined", "strict") == "permissive" {
		n.undef = template.Permissive
	}
	// Built here rather than where it is first used, so that a
	// misconfigured collector is reported once at startup instead of
	// being discovered by the first job that had somewhere to send a
	// span.
	n.buildTracer()

	// SPEC 25.6's requirement, read before anything can be accepted. A
	// setting this build cannot parse stops the node here: a security
	// control that silently required nothing would be worse than not
	// having one, because an operator would believe they had it.
	required, err := parseSignatureRequirement(cfg.Get("require_job_signature"))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	n.signatureRequired = required
	n.signerKeyList = n.signerKeys()

	// SPEC 28.3's environment controls, the pair to state_allowlist and
	// state_denylist. They were declared, documented, and enforced by
	// nothing, so a node restricted to `base` would happily apply
	// anything a `--env` said. A control that does not control is worse
	// than an absent one, because someone is relying on it.
	if err := checkEnvPermitted(cfg, n.env); err != nil {
		cli.Fatalf("%v", err)
	}
	// SPEC 12.2's `pillarenv`, which was declared and read by nothing:
	// a tree holding its pillar in one environment while its states
	// moved between several got the states' environment for both.
	n.pillarEnv = args.Flag("pillarenv", cfg.String("pillarenv", n.env))
	n.pillarAll = args.Flag("pillarenv", cfg.String("pillarenv", "")) == ""
	if err := checkEnvPermitted(cfg, n.pillarEnv); err != nil {
		cli.Fatalf("%v", err)
	}

	// The signed extensions of SPEC section 24, loaded before anything
	// can call one. A failure here is a warning: an extension that does
	// not verify must not run, and must not stop the node either — a
	// node that refuses to start cannot be sent the highstate that
	// would fix it.
	n.openExtensions()

	n.nodeID = resolveNodeID(args, cfg)
	// SPEC 26.1 puts the identity on every record. It cannot go on at
	// construction because the logger reports the problems found while
	// resolving it.
	n.log = n.log.With("node_id", n.nodeID)

	// A setting that parses and does nothing is indistinguishable from
	// one that works, until the thing it was meant to change does not
	// change. SPEC 4.1 accepts the key; saying so is what stops
	// acceptance reading as agreement.
	for _, w := range cfg.InertWarnings() {
		n.log.Warn("this setting is accepted and does nothing",
			"setting", w.Setting, "effect", w.Effect, "section", w.Section)
	}
	// Said at startup, because a quiesced node and a broken one return the
	// same refusals and only one of them was meant. An unreadable value is
	// said by the loader, among cfg.Warnings, with the rest of them.
	if quiesceSetting(cfg) {
		n.log.Warn("this node is quiesced: it refuses every job and scheduled job but its allowlist",
			"quiesce_allowlist", strings.Join(cfg.StringSlice("quiesce_allowlist"), ", "))
	}

	g, warnings := grains.Collect(grainOptions(cfg, n.nodeID, root))
	for _, w := range warnings {
		n.log.Warn(w.String(), "component", "grains")
	}
	n.setGrains(g)

	// The configuration root is probed first, so that a node whose tree
	// lives beside its configuration — or is symlinked there, which is
	// what an administrator reaches for — needs no file_roots at all.
	// SPEC 27.3's /srv paths follow, with Salt's own so that an existing
	// tree needs no move.
	n.args = args
	n.root = root
	n.refusals = make(chan *job.Return, 16)
	n.buildTreeGuard()
	n.files = n.localTree(n.env)
	n.pillars = fileserver.NewRoots(n.pillarRootsFor(n.pillarEnv))
	return n
}

// resolveNodeID applies the order of SPEC section 7.2, as far as a local
// run needs it.
func resolveNodeID(args *cli.Args, cfg *config.Config) string {
	if id := args.Flag("id", ""); id != "" {
		return id
	}
	if id := cfg.String("node_id", ""); id != "" {
		return id
	}
	if id := os.Getenv("HALOSTAT_NODE_ID"); id != "" {
		return id
	}
	// The same root pinNodeID writes to. Reading the packaged default
	// while writing under --root meant a node on any other root never
	// read back its own pin, so the identity it fixed at enrollment was
	// re-derived from the hostname on every run — which is the drift
	// SPEC 7.2 pins against. It also read another installation's file,
	// which is how a test on a machine that had enrolled for real
	// started resolving that machine's identity.
	root := args.Flag("root", config.DefaultRoot)
	if b, err := os.ReadFile(filepath.Join(root, "node_id")); err == nil {
		if id := strings.TrimSpace(string(b)); id != "" {
			return id
		}
	}
	host, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	// The modifiers apply to a detected identity and not to one the
	// operator wrote down: an explicit `node_id` is the answer, not a
	// draft of it. Salt draws the line in the same place.
	return applyNodeIDModifiers(cfg, nodeFQDN(host))
}

// nodeFQDN is step 5 of SPEC 7.2, the fully qualified domain name, which
// this resolver used to skip: it fell from the pin file straight to
// os.Hostname(), which on Linux is the short name.
//
// That is not what Salt does and not what SPEC says. Salt's
// generate_minion_id asks socket.getfqdn first and takes the bare // lexicon:allow — Salt's own function name
// hostname only when nothing qualifies it, so a fleet enrolled by Salt is
// named by FQDN. A tree written for that fleet says things like
// `{% set host, domain = id.split('.', 1) %}`, which fails on an
// unqualified id -- and it failed here, against an estate whose
// Terraform enforces the qualified form.
//
// A resolver that is slow or unreachable must not hold up a node
// starting, so the lookups get a short deadline and the hostname is the
// answer when it expires. The resolved identity is pinned at enrollment
// anyway, so this runs once on a node's first start and never again.
//
// The lookup is grains.FQDN, the one the fqdn grain and the hub's
// certificate names use too, so a node is named what its fqdn grain
// says. DIVERGENCE 5.273.
func nodeFQDN(host string) string {
	return grains.FQDN(host)
}

// applyNodeIDModifiers is Salt's `minion_id_lowercase` and lexicon:allow
// `minion_id_remove_domain`, which the compatibility shim translates and lexicon:allow
// nothing read. `remove_domain` takes true, meaning any domain, or a
// domain to strip if the identity ends in it.
func applyNodeIDModifiers(cfg *config.Config, id string) string {
	if v, ok := cfg.Get("node_id_remove_domain"); ok && v != nil {
		switch t := v.(type) {
		case bool:
			if t {
				if host, _, found := strings.Cut(id, "."); found {
					id = host
				}
			}
		case string:
			suffix := "." + t
			if len(id) > len(suffix) && strings.EqualFold(id[len(id)-len(suffix):], suffix) {
				id = id[:len(id)-len(suffix)]
			}
		}
	}
	if cfg.Bool("node_id_lowercase", false) {
		id = strings.ToLower(id)
	}
	return id
}

// tree is what a state run reads from: the compiler's view of it and a
// module's view of it, which are the same tree seen two ways.
//
// Defined on the consumer, as an interface, so that the hub's file
// server and the node's own roots are interchangeable at the one place
// that chooses between them.
type stateTree interface {
	state.Loader
	exec.FileFetcher
}

// fileRootsFor and pillarRootsFor are the roots for one environment.
func (n *node) fileRootsFor(env string) map[string][]string {
	return rootsFrom(n.args, n.cfg, "file-root", "file_roots",
		[]string{filepath.Join(n.root, "state"), "/srv/halostat/states", "/srv/salt"}, env)
}

func (n *node) pillarRootsFor(env string) map[string][]string {
	return rootsFrom(n.args, n.cfg, "pillar-root", "pillar_roots",
		[]string{filepath.Join(n.root, "pillar"), "/srv/halostat/pillar", "/srv/pillar"}, env)
}

// rootsFrom builds the environment-to-directories map from the flags, the
// configuration, and the packaged defaults, in that order of preference.
func rootsFrom(args *cli.Args, cfg *config.Config, flag, key string, defaults []string, env string) map[string][]string {
	if dirs := repeatedFlag(args, flag); len(dirs) > 0 {
		return map[string][]string{env: dirs}
	}
	if configured := cfg.Roots(key); len(configured) > 0 {
		return configured
	}
	// The packaged defaults include Salt's own paths, so an existing tree
	// needs no move. SPEC section 27.3.
	var present []string
	for _, d := range defaults {
		if info, err := os.Stat(d); err == nil && info.IsDir() {
			present = append(present, d)
		}
	}
	if len(present) == 0 {
		present = defaults[:1]
	}
	return map[string][]string{env: present}
}

// repeatedFlag reads a flag that may be given more than once. The parser
// keeps only the last, so a comma-separated list is also accepted.
func repeatedFlag(args *cli.Args, name string) []string {
	v := args.Flag(name, "")
	if v == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// templateOptions reads the renderer settings a tree may set. They were
// declared, documented, and read by nothing, so a tree asking for
// `trim_blocks` did not get it.
func (n *node) templateOptions() *template.Options {
	opts := template.DefaultOptions()
	opts.TrimBlocks = n.cfg.Bool("template_trim_blocks", opts.TrimBlocks)
	opts.LstripBlocks = n.cfg.Bool("template_lstrip_blocks", opts.LstripBlocks)
	return &opts
}

// defaultRenderer reads SPEC section 10's `renderer`, the pipeline a
// file without a shebang gets. Declared, documented, and read by
// nothing, so a tree asking for `jinja|json` got `jinja|yaml`.
func (n *node) defaultRenderer() []string {
	spec := n.cfg.String("renderer", "")
	if spec == "" {
		return nil
	}
	var stages []string
	for _, part := range strings.Split(spec, "|") {
		if p := strings.TrimSpace(part); p != "" {
			stages = append(stages, p)
		}
	}
	return stages
}

// gpgOptions reads the gpg renderer's settings of SPEC section 12.6.
func (n *node) gpgOptions() render.GPGOptions {
	timeout, err := time.ParseDuration(n.cfg.String("gpg_timeout", "30s"))
	if err != nil {
		n.log.Warn(fmt.Sprintf("gpg_timeout: %v; using 30s", err), "component", "render")
		timeout = 30 * time.Second
	}
	return render.GPGOptions{
		Binary:  n.cfg.String("gpg_binary", ""),
		Home:    n.cfg.String("gpg_home", ""),
		Timeout: timeout,
	}
}

// compilePillarOrErr produces this node's pillar, from the hub where
// there is one and from the local roots otherwise.
func (n *node) compilePillarOrErr() (*value.Map, error) {
	// A node with a hub gets its pillar from the hub: SPEC 12.1 puts
	// the compilation there so that the node holds none of it and
	// cannot read another node's.
	var p *value.Map
	var err error
	if n.hubPillar != nil {
		p, err = n.hubPillar(n.pillarEnv, n.pillarAll)
	} else {
		p, err = n.compileLocalPillar()
	}
	// Every pillar the agent reads comes through here, and only a read
	// that succeeded says anything about quiesce: a failure must not lift
	// a quiesce the last good pillar set. The last known good pillar,
	// served while the hub is away, is a success, and says what it said
	// when it was saved.
	if err == nil {
		n.notePillarQuiesce(p)
	}
	return p, err
}

// compileLocalPillar assembles this node's pillar from its own roots.
//
// Separate from the function above so that the hub fetcher can reach it:
// a hub that turns out to compile no pillar leaves the node on its own
// tree, and that answer can arrive at the first read rather than at the
// probe.
func (n *node) compileLocalPillar() (*value.Map, error) {
	strategy, _ := value.ParseStrategy(n.cfg.String("pillar_source_merging_strategy", "smart"))
	c := &pillar.Compiler{
		Loader: n.pillars,
		Config: pillar.Config{
			// `salt['pillar.get']` inside a pillar file sees the pillar
			// built so far, so the dispatcher is built per render.
			NewSalt: func(partial *value.Map) template.Dispatcher {
				return exec.TemplateDispatcher{Registry: n.registry.Exec, Context: n.pillarContext(partial)}
			},
			Env:           n.pillarEnv,
			AllEnvs:       n.pillarAll,
			NodeID:        n.nodeID,
			Grains:        n.grainsNow(),
			ConfigValues:  n.cfg.Effective(config.Node),
			TrustedGrains: n.cfg.StringSlice("pillar_trusted_grains"),
			Strategy:      strategy,
			MergeLists:    n.cfg.Bool("pillar_merge_lists", false),
			Undefined:     n.undef,
			GPG:           n.gpgOptions(),
			OnSecret:      n.secrets.Add,
			Secrets:       n.secrets,
			Renderer:      n.defaultRenderer(),
			OnRendered:    n.logRendered,
			// SPEC 25.4, the same child the state compiler uses.
			Engine: n.renderEngine(),
			// Both are switches SPEC names and nothing read: 10.1.3's
			// `yaml_bool_11: false` for a tree that has been audited,
			// and 10.2.4's `random_seed: nondeterministic`.
			YAMLBool11:       n.cfg.OptionalBool("yaml_bool_11"),
			Nondeterministic: n.cfg.String("random_seed", "deterministic") == "nondeterministic",
			TemplateOptions:  n.templateOptions(),
			Local:            true,
		},
	}
	out := c.Compile()
	for _, w := range out.Warnings {
		n.log.Warn(w.String(), "component", "pillar")
	}
	return out.Pillar, out.Err()
}

// compileLocalPillarIn is compileLocalPillar for a named pillar
// environment, or for every environment merged when all is set, on a copy
// so the node's own environment is not changed by asking.
func (n *node) compileLocalPillarIn(env string, all bool) (*value.Map, error) {
	if env == n.pillarEnv && all == n.pillarAll {
		return n.compileLocalPillar()
	}
	in := n.forJob()
	in.pillarEnv, in.pillarAll = env, all
	in.pillars = fileserver.NewRoots(n.pillarRootsFor(env))
	return in.compileLocalPillar()
}

// compilePillar is the command-line form: a pillar that will not
// compile ends the invocation. The agent uses the form above, because a
// job that cannot be run has to be returned as a failure rather than
// take the process with it.
func (n *node) compilePillar() *value.Map {
	p, err := n.compilePillarOrErr()
	if err != nil {
		cli.Fatalf("%v", err)
	}
	return p
}

// context builds the module execution context for a local run, which
// assigns its own job identifier.
func (n *node) context(p *value.Map) *exec.Context {
	return n.contextFor(p, newJobID())
}

// pillarContext is the context a pillar file renders under.
//
// It is the run context with `pillar.refresh` taken away: the hook
// recompiles the pillar, and a pillar template that reached it would
// recompile the pillar it is in the middle of compiling.
func (n *node) pillarContext(partial *value.Map) *exec.Context {
	c := n.context(partial)
	c.RecompilePillar = nil
	return c
}

// contextFor is the same with the identifier supplied, so that a job
// driven from a hub carries the hub's jid all the way down: a module
// that logs one, and the return that is filed under it, name the same
// job.
func (n *node) contextFor(p *value.Map, jobID string) *exec.Context {
	return &exec.Context{
		// The job's context, so that a module's own work is inside the
		// job's span rather than beside it.
		Ctx: n.runContext(),
		// SPEC 25.4 again: `file.managed` with `template: jinja`
		// renders bytes that came off the file server, so it goes
		// wherever the SLS rendering goes.
		Render:       n.renderEngine(),
		Grains:       n.grainsNow(),
		Pillar:       p,
		Config:       n.cfg.Effective(config.Node),
		NodeID:       n.nodeID,
		Env:          n.env,
		JobID:        jobID,
		Test:         n.test,
		Files:        n.files,
		Dispatch:     dispatcher{n.registry.Exec},
		Events:       n.events,
		Mine:         n.mine,
		Beacons:      n.beacons,
		Schedule:     n.schedule,
		SaveConfig:   n.saveRuntimeConfig,
		LoadConfig:   n.loadRuntimeConfig,
		ReloadConfig: n.reloadRuntimeConfig,
		// The runner's own warnings -- today, that a command could not be
		// confined -- reach the node's log rather than standard error.
		Runner: &exec.OSRunner{Warn: func(msg string) {
			n.log.Warn(msg, "component", "exec")
		}},
		// `pillar.refresh` rebuilds through the same path a run uses,
		// so a node on a hub asks the hub and a local one recompiles
		// its roots, without the module knowing which it is.
		RecompilePillar: n.compilePillarOrErr,
		Extensions:      n.describeExtensions,
		SyncExtensions:  n.syncExtensions,
		Log: func(level, msg string) {
			// A module names its own level, so the threshold is the
			// logger's rather than a hard-coded pair.
			lv, _ := hlog.ParseLevel(level)
			n.log.Log(lv, msg, "component", "module")
		},
	}
}

// dispatcher lets a module call another module.
type dispatcher struct{ r *exec.Registry }

func (d dispatcher) Call(c *exec.Context, name string, args *value.Map) (any, error) {
	return d.r.Call(c, name, args)
}

func (d dispatcher) Has(name string) bool { return d.r.Has(name) }

// CallPositional is the optional half of the dispatcher interface, which
// a rendered file template needs so that `salt['pillar.get']('a:b')`
// binds its argument by position as Salt does.
func (d dispatcher) CallPositional(c *exec.Context, name string, args []any, kwargs *value.Map) (any, error) {
	return d.r.CallPositional(c, name, args, kwargs)
}

// newJobID is the identifier a local run files itself under. The format
// is shared with the hub's, so a jid means the same thing whichever end
// assigned it. SPEC section 6.3.
func newJobID() string { return string(job.NewID(time.Now())) }

func (n *node) out(v any) {
	if err := cli.Write(os.Stdout, v, n.format, n.indent); err != nil {
		cli.Fatalf("%v", err)
	}
}

// checkEnvPermitted applies env_allowlist and env_denylist.
//
// The denylist wins, and an empty allowlist means no restriction — the
// same shape as state_allowlist and state_denylist, because an operator
// who has learnt one should not have to learn the other.
//
// The patterns are Salt's glob, fnmatch, as every other glob in this tree
// is (5.501), and not Go's path.Match. path.Match writes a negated set
// `[^x]`, so `[!b]*` as a denylist denied `base` and permitted `dev`, the
// opposite of what it says; and it returned an error for a pattern that
// does not parse, which this skipped, so a denylist entry like `prod[`
// denied nothing at all, in the control that exists to deny. fnmatch has no
// such error: an unclosed `[` is a literal one. DIVERGENCE 5.551.
func checkEnvPermitted(cfg *config.Config, env string) error {
	for _, pattern := range cfg.StringSlice("env_denylist") {
		if fnmatch.Match(pattern, env) {
			return fmt.Errorf("environment %q is excluded by env_denylist (%q). SPEC section 28.3", env, pattern)
		}
	}
	allow := cfg.StringSlice("env_allowlist")
	if len(allow) == 0 {
		return nil
	}
	for _, pattern := range allow {
		if fnmatch.Match(pattern, env) {
			return nil
		}
	}
	return fmt.Errorf("environment %q is not in env_allowlist (%s). SPEC section 28.3",
		env, strings.Join(allow, ", "))
}

// buildLogger reads SPEC section 26.1's settings through hlog.FromConfig,
// which all three services share. They were once declared, documented,
// and consulted by nothing, so every diagnostic went to stderr at
// whatever level it happened to be and `log_level: error` on an
// unattended node changed nothing.
// useTemplateRandomKey points this process's template random filters at
// pki_dir/template-random.key (render.UseRandomKeyFile, DIVERGENCE 5.799).
// Read, or made, at the first render that needs it. A node that cannot
// read it still renders, and says why its templates' draws will not
// repeat on the next run.
//
// pkiDir is the directory the caller already resolved, `--pki-dir`
// included, so the key sits beside the node's other key material rather
// than in the configured pki_dir when a flag moved that.
func useTemplateRandomKey(pkiDir string, logger *hlog.Logger) {
	path := filepath.Join(pkiDir, render.RandomKeyFile)
	render.UseRandomKeyFile(path, func(err error) {
		logger.Warn("templates will draw different random values on every run: "+err.Error(),
			"component", "render", "path", path)
	})
}

func buildLogger(args *cli.Args, cfg *config.Config, secrets *redact.Set) (*hlog.Logger, error) {
	return hlog.FromConfig(cfg, hlog.Overrides{
		Level:  args.Flag("log-level", ""),
		Format: args.Flag("log-fmt", ""),
	}, "node", secrets)
}

// seedPillarSecrets teaches the redactor the secrets in a pillar the hub
// sent, before anything can print one.
//
// The hub names them: the values it decrypted compiling this pillar, and
// what external pillar sources returned (SPEC 26.1). Only those are
// masked. A hub that names none -- one older than the list -- leaves the
// node unable to tell, and then every value is treated as secret, as it
// always was; over-masking an address is the safe side of that line.
// Before DIVERGENCE 5.251 that was every hub: an IP address or host name
// in a pillar file that happened to be rendered with `gpg` became
// asterisks in every comment it appeared in, while the same value as a
// key in a state's changes printed in full.
func (n *node) seedPillarSecrets(pillar *value.Map, named *[]string) {
	if named == nil {
		n.secrets.AddTree(pillar)
		return
	}
	for _, v := range *named {
		n.secrets.Add(v)
	}
}

// seedConfiguredSecrets records the values of the settings whose names
// say they hold one. The key-name rule already exists for what a
// template sees as `opts`; this makes the same values unprintable.
func seedConfiguredSecrets(secrets *redact.Set, cfg *config.Config) {
	for _, v := range cfg.SecretValues() {
		secrets.AddTree(v)
	}
}

// runContext is what a module runs under: the job's context when there
// is a job, and a background one otherwise.
//
// A one-shot `halostat-node call` has no job and no span, and the nil
// span that produces is a working span -- so this is the only place
// that has to know the difference.
func (n *node) runContext() context.Context {
	if n.jobCtx != nil {
		return n.jobCtx
	}
	return context.Background()
}

// grainsNow is this node's grains as they are now. The map is replaced
// whole and never edited, so a caller may keep what it is given.
func (n *node) grainsNow() *value.Map {
	if n.grainsMu == nil {
		return n.grains
	}
	n.grainsMu.RLock()
	defer n.grainsMu.RUnlock()
	return n.grains
}

// setGrains replaces them. The refresh loop and `grains.*` called these
// assignments while every job started by copying the node, which reads
// the field: a data race the package's own race run does not reach,
// because nothing runs the two together.
func (n *node) setGrains(g *value.Map) {
	if n.grainsMu == nil {
		n.grains = g
		return
	}
	n.grainsMu.Lock()
	defer n.grainsMu.Unlock()
	n.grains = g
}
