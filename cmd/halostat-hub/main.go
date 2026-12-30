//go:debug tlsauth=no256ecc

// Command halostat-hub is the central service, the file server, the pillar
// compiler, and the full operator command line, in one binary. SPEC
// section 2.2.
//
// This build carries the control plane of SPEC section 6, the fleet
// commands of section 9, the runners of section 19.2, orchestration,
// reactors, the mine, metrics, and the tools that audit a tree before a
// hub exists. `files` and `ssh` are not built and say so rather than
// failing obscurely.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/builtin"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/hub"
	"github.com/halostat/halostat/internal/migrate"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/redact"
	"github.com/halostat/halostat/internal/render"
	"github.com/halostat/halostat/internal/value"
	"github.com/halostat/halostat/internal/version"
)

var usage = `halostat-hub — the central service and the operator command line

Usage:
  halostat-hub serve               run the control plane
  halostat-hub keys <subcommand>   enrollment and the key lifecycle
  halostat-hub run <target> <fun>  run a function across the fleet
  halostat-hub runner <fun>        run a function on the hub itself
  halostat-hub orch <subcommand>   orchestration, which runs on the hub
  halostat-hub jobs <subcommand>   the job cache
  halostat-hub policy <show|test>  the RBAC policy, and what it decides
  halostat-hub event <listen|tags> the event bus
  halostat-hub evidence anchors <node>  the evidence heads a node reported
  halostat-hub metrics             the Prometheus exposition
  halostat-hub ssh <target> <fun>  run on a machine with no agent
  halostat-hub doctor              check this hub and say what to fix
  halostat-hub extensions <sub>    the signed extensions this hub runs
  halostat-hub tree <sub> <dir>    sign a state tree for nodes that require it
  halostat-hub undo-pki-layout     move the key directory back for an older binary
  halostat-hub migrate <tree>      audit an existing Salt tree and report
  halostat-hub lint <path>...      render and parse a file without executing
  halostat-hub version             print the build identity

Still to come (SPEC section 32):
  files, the push in the other direction from salt-cp

Common flags:
  --help               describe the program without running a command
  --config <path>      configuration file, default <root>/hub.yaml
  --root <dir>         configuration root, default ` + config.DefaultRoot + `
                       state_dir and the other /var paths do not follow it
  --out <format>       summary (default), nested, json, yaml, txt, or quiet

serve flags:
  --listen <addr>      listen address, default :4510
  --relay              serve nodes and proxy them to an upstream hub (SPEC 5.3)
  --upstream <address> the hub this relay presents itself to
  --upstream-pki-dir <dir>  the key material this relay enrolled upstream with
  --upstream-cert <path>    its certificate, instead of --upstream-pki-dir
  --upstream-key <path>     its key
  --upstream-server-name <name>  the name to verify in the upstream's certificate
  --pki-dir <dir>      root of the key material, default ` + config.DefaultPKIDir + `;
                       this program keeps its files in <dir>/hub
  --names <a,b>        names to issue the hub's certificate for
  --log-level <level>  error, warn, info (default), debug, or trace
  --log-fmt <format>   json (default) or console

run flags:
  --batch <n|n%>       run against this many nodes at a time; the hub owns
                       the batch, so closing the terminal does not stop it
  --batch-wait <dur>   settle time between batches
  --batch-safe-limit <n>  stop the run once this many nodes have failed
  --batch-timeout <dur>   how long one batch waits for its returns
  --subset <n>         run against a random n of the matched set
  --progress           report dispatched, returned, and outstanding as it goes
  --async              print the jid and return at once
  --timeout <dur>      how long to gather returns, default 5m
  --test               run every state in test mode, changing nothing
  --parallel           let the job run alongside others on each node; a
                       state run still runs alone (SPEC section 9.6)
  --env <name>         the environment the job names
  --ttl <dur>          how long the job may be run, default 15m
  --offline <policy>   skip (default), queue, or require
  --sign-key <path>    sign the job with this key, for nodes that set
                       require_job_signature (SPEC section 25.6)
  --sign-extension <path>  sign the job through a bridged signer
                       extension instead of a local key (SPEC section 24.2)
  --as <name>          which operator certificate to present
  --cert <path>        an operator certificate, instead of --as
  --key <path>         its key
  --hub <address>      the hub to reach, default the host of listen, or localhost
                       when listen is a wildcard
  --server-name <name> the name to verify in the hub's certificate
  -L -E -G -P -I -J -S -N -C   the target kinds of SPEC section 8

runner flags:
  --as <name>          which operator certificate to present
  --hub <address>      the hub to reach, default the host of listen, or localhost
                       when listen is a wildcard

orch flags:
  --env <name>         the environment to compile the orchestration from
  --pillar <json>      pillar overrides the run compiles with
  --from <step>        which step orch resume picks up at
  --limit <n>          how many runs orch list shows
  --test               report what each step would do without dispatching

jobs flags:
  --limit <n>          how many jobs to list, default 20
  --as <name>          which operator certificate to present, for resume

policy flags:
  --runner             evaluate the function as a runner rather than a job
  --kwarg <k=v>        a keyword argument to include, repeatable as a comma
                       list; the value is read as run reads one, so true
                       and false are booleans and anything else a string

ssh flags:
  --roster <backend>   flat (default), sshconfig, cache, or ansible
  --roster-file <path> the roster file
  --thin <path>        the halostat-node binary to push
  --clean              remove the cached binary before and after
  --ssh-concurrency <n>  how many targets at once, default 8

metrics flags:
  --filter <substring> only families whose name contains this
  --as <name>          which operator certificate to present
  --hub <address>      the hub to reach, default the host of listen, or localhost
                       when listen is a wildcard

event flags:
  --tag <glob>         a tag to follow, repeatable as a comma list
  --from <position>    latest (default), earliest, or an offset
  --once               read what is there and stop, rather than following

lint flags:
  --rendered           print each file's rendered output, numbered, with the
                       template line each line came from

migrate flags:
  --pillar-root <dir>  audit a separate pillar tree with pillar rules
  --salt-config <path> also translate a Salt configuration file, repeatable
  --indent <n>         indent for json output
  --fail-on <level>    exit non-zero at blocking (default), review, or note
  --no-cmd-default-shell  audit as though the nodes will set
                       cmd_default_shell: false, the argument-vector form of
                       SPEC section 15.2, which makes every shell line in the
                       tree work to do
  --bridge-skeleton <dir>  write a Go bridge skeleton for each custom Python
                       module found, one command per module (SPEC 24.6)
`

// subUsage names the text that documents each subcommand's own flags,
// so an unknown flag is judged against the command actually asked for
// rather than against everything the program can do.
var subUsage = map[string][]string{
	"keys":   {keysUsage, rotateCAUsage},
	"jobs":   {jobsUsage},
	"policy": {policyUsage},
	"event":  {eventUsage},
	"runner": {runnerUsage},
	"orch":   {orchUsage},
	"ssh":    {sshUsage},

	"extensions":      {extensionsUsage},
	"tree":            {treeUsage},
	"evidence":        {evidenceUsage},
	"undo-pki-layout": {pki.UndoUsage},
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
	args, err := cli.Parse(os.Args[2:])
	if err != nil {
		// A command line that will not parse is a usage error, as an
		// unknown flag is. DIVERGENCE 5.219.
		cli.Usagef("%v", err)
	}

	// `--help` after any subcommand describes the program rather than
	// running it. A command that starts a listener or reaches for key
	// material needs a way to be asked what it is without doing it.
	if args.Help() {
		fmt.Print(usage)
		os.Exit(0)
	}
	cli.RejectUnknownFlags(args, "halostat-hub "+os.Args[1],
		append([]string{usage}, subUsage[os.Args[1]]...)...)

	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Println(version.Full("halostat-hub"))
	case "help", "--help", "-h":
		fmt.Print(usage)
	case "migrate":
		os.Exit(runMigrate(args))
	case "lint":
		os.Exit(runLint(args))
	case "serve":
		os.Exit(runServe(args))
	case "keys":
		os.Exit(runKeys(args))
	case "run":
		os.Exit(runRun(args))
	case "jobs":
		os.Exit(runJobs(args))
	case "policy":
		os.Exit(runPolicy(args))
	case "event":
		os.Exit(runEvent(args))
	case "evidence":
		os.Exit(runEvidence(args))
	case "runner":
		os.Exit(runRunner(args))
	case "metrics":
		os.Exit(runMetrics(args))
	case "orch":
		os.Exit(runOrch(args))
	case "files":
		cli.Fatalf("`files` is the hub-side file push, which is not built (SPEC section 32). " +
			"A node fetches from `salt://` today; this is the push in the other direction.")
	case "ssh":
		os.Exit(runSSH(args))
	case "doctor":
		os.Exit(runDoctor(args))
	case "extensions":
		os.Exit(runExtensions(args))
	case "undo-pki-layout":
		os.Exit(runUndoPKILayout(args))
	case "tree":
		os.Exit(runTree(args))
	default:
		fmt.Fprintf(os.Stderr, "halostat-hub: unknown subcommand %q\n\n%s", os.Args[1], usage)
		os.Exit(cli.ExitUsage)
	}
}

// runMigrate is the report of SPEC section 28.5. It produces a report, not
// a rewritten tree, because a tool that silently rewrites a production
// state tree is not trustworthy.
func runMigrate(args *cli.Args) int {
	if len(args.Positional) == 0 {
		cli.Usagef("migrate needs a tree to audit")
	}

	// `--config` names this program's own configuration everywhere else,
	// including `halostat-hub lint` two functions down. Using it here for
	// "a Salt file to translate" meant one flag with two meanings inside
	// one program, and the wrong one silently: pointing `--config` at
	// hub.yaml asked the audit to translate it as Salt.
	var configFiles []string
	if v := args.Flag("salt-config", ""); v != "" && v != "true" {
		configFiles = strings.Split(v, ",")
	}

	registries := builtin.New()
	rep, err := migrate.Run(migrate.Options{
		Root:        args.Positional[0],
		PillarRoot:  args.Flag("pillar-root", ""),
		ConfigFiles: configFiles,
		// The registries this build ships. The audit used to withhold
		// them, on the reasoning that a later build will have more
		// modules and judging a tree against an incomplete set reports
		// work that does not exist. The cost of that was worse: a real
		// tree with twenty-seven compilation errors was reported clean,
		// because the audit was not looking at the states at all. The
		// question an operator asks is "will this run", and the only
		// build that can answer it is this one.
		Registry:      registries.Exec.Signatures(),
		StateRegistry: registries.States.Signatures(),
		// So that an orchestration or a reactor file is not judged
		// against the node-side states, which do not hold `salt.state`
		// or a reaction and never will.
		OrchRegistry:   hub.OrchSignatures(),
		RunnerRegistry: hub.NewRunners().Signatures(),
		DefaultShell:   !args.Bool("no-cmd-default-shell", false),
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}

	summary, format, err := cli.ParseOut("summary", args.Flag("out", "summary"))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if summary {
		fmt.Print(rep.Summary())
	} else {
		indent := cli.IntFlag(args, "indent", 0, 0)
		if err := cli.Write(os.Stdout, rep.JSON(), format, indent); err != nil {
			cli.Fatalf("%v", err)
		}
	}

	// SPEC 24.6: the report detects a formula's `_modules/` and friends,
	// and this writes the bridge skeletons. Separate from the report on
	// purpose — `migrate` produces a report and does not rewrite a
	// tree, and writing Go files somewhere the operator did not ask for
	// would be the same kind of surprise.
	if dir := args.Flag("bridge-skeleton", ""); dir != "" && dir != "true" {
		if err := writeSkeletons(rep, dir); err != nil {
			cli.Fatalf("%v", err)
		}
	}

	counts := rep.Count()
	// An unrecognised level used to fall through to blocking, so
	// `--fail-on reveiw` audited less than it was asked to and said
	// nothing about it. A gate that quietly loosens is worse than no
	// gate.
	switch level := args.Flag("fail-on", "blocking"); level {
	case "note":
		if counts.Total > 0 {
			return 1
		}
	case "review":
		if counts.Blocking+counts.BySeverity[migrate.Review] > 0 {
			return 1
		}
	case "blocking":
		if counts.Blocking > 0 {
			return 1
		}
	default:
		cli.Fatalf("--fail-on %q is not a level; try blocking, review, or note", level)
	}
	return 0
}

// runLint renders and parses without executing.
func runLint(args *cli.Args) int {
	if len(args.Positional) == 0 {
		cli.Usagef("lint needs a path")
	}
	cfg, err := config.Load(config.Hub, config.LoadOptions{
		Path:         args.Flag("config", ""),
		Root:         args.Flag("root", config.DefaultRoot),
		AllowMissing: true,
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}

	// `lint` renders, and rendering a `#!yaml|gpg` file decrypts, so
	// this program can hold a secret even though it never applies a
	// state. SPEC 26.1 puts the redactor at the sink; here the sinks are
	// this loop's output and Fatalf.
	secrets := redact.New()
	cli.Redact = secrets.Scrub

	problems := 0
	for _, path := range args.Positional {
		src, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			problems++
			continue
		}
		res, err := render.Render(src, render.Options{
			File:     path,
			OnSecret: secrets.Add,
			Secrets:  secrets,
			// The gpg settings are read by both programs, and a lint
			// that could not find the keyring would report a file as
			// unrenderable when the node renders it perfectly well.
			GPG: render.GPGOptions{
				Binary:  cfg.String("gpg_binary", ""),
				Home:    cfg.String("gpg_home", ""),
				Timeout: gpgTimeout(cfg),
			},
			SLS:    strings.TrimSuffix(path, ".sls"),
			Env:    cfg.String("env", "base"),
			Grains: value.NewMap(0),
			Pillar: value.NewMap(0),
			Config: cfg.Effective(config.Hub),
			// Lint runs permissive on purpose: a tree is being checked
			// for structure, and this run has neither the node's grains
			// nor its pillar, so a strict undefined here would report a
			// problem that does not exist on the node.
			Undefined: 1,
		})
		for _, w := range res.Warnings {
			fmt.Println(secrets.Scrub(w.String()))
			problems++
		}
		// The rendered output, or the template around the error, after
		// the result line: what Salt shows at debug level in among its
		// module loading, here only for the file asked about. Scrubbed,
		// because rendering a pillar-reading template puts its values in
		// the text. DIVERGENCE 5.261.
		explained := render.Explain(src, path, res, err, args.Bool("rendered", false), secrets)
		if err != nil {
			fmt.Println(secrets.Scrub(err.Error()))
			if explained != "" {
				fmt.Println(secrets.Scrub(explained))
			}
			problems++
			continue
		}
		fmt.Printf("%s: renders and parses; pipeline %s\n", path, strings.Join(res.Pipeline, "|"))
		if explained != "" {
			fmt.Println(secrets.Scrub(explained))
		}
	}
	if problems > 0 {
		return 1
	}
	return 0
}

// gpgTimeout reads the per-decryption bound of SPEC section 12.6.
func gpgTimeout(cfg *config.Config) time.Duration {
	d, err := time.ParseDuration(cfg.String("gpg_timeout", "30s"))
	if err != nil {
		return 30 * time.Second
	}
	return d
}

// writeSkeletons generates a bridge for every custom Python module the
// audit found.
//
// One command per module, each a directory with a main.go, because that
// is what `go build` takes and what an operator will put in a bundle. A
// file that already exists is not overwritten: the second run of a
// migration should not discard the work done after the first.
func writeSkeletons(rep *migrate.Report, dir string) error {
	skeletons := migrate.Skeletons(rep.PyModules, rep.PyKinds)
	if len(skeletons) == 0 {
		fmt.Printf("no custom Python modules to generate a bridge for\n")
		return nil
	}
	written, kept := 0, 0
	for _, skeleton := range skeletons {
		path := filepath.Join(dir, filepath.FromSlash(skeleton.Path))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if _, err := os.Stat(path); err == nil {
			fmt.Printf("%s exists; leaving it alone\n", path)
			kept++
			continue
		}
		if err := os.WriteFile(path, []byte(skeleton.Source), 0o644); err != nil {
			return err
		}
		fmt.Printf("%s (%s, %d function(s) from %s)\n",
			path, skeleton.Kind, len(skeleton.Module.Functions), skeleton.Module.File)
		written++
	}
	fmt.Printf("\n%d skeleton(s) written, %d left alone. Each is a starting point: every\n"+
		"function returns an error until it is written, so a bridge that was\n"+
		"generated and forgotten fails loudly rather than answering nothing.\n", written, kept)
	return nil
}
