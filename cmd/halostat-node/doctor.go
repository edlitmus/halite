package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/halostat/halostat/internal/builtin"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/doctor"
	"github.com/halostat/halostat/internal/fips"
	"github.com/halostat/halostat/internal/nodeevidence"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/rendersandbox"
	"github.com/halostat/halostat/internal/value"
)

// runDoctor is SPEC 26.4's diagnostics for a node.
//
// It gathers the inputs and internal/doctor decides what they mean. The
// split is deliberate: every judgement in these checks — how close to
// expiry is too close, whether an unsigned extension is a warning or a
// failure, what a FIPS mismatch means on a platform with no kernel FIPS
// mode — is worth testing without a node to run it on, and none of it
// could be tested from here.
//
// Nothing here changes anything. An operator runs this when something
// is already wrong, and a diagnostic with a side effect is one nobody
// dares run twice.
func runDoctor(args *cli.Args) int {
	// setupWith, not setup: doctor changes nothing, so it does not move
	// the node's state out of the shared directory. It says the move is
	// pending instead (nodeStateDirCheck).
	n := setupWith(args, false)
	ctx := context.Background()

	report := doctor.Run(ctx, doctor.RoleNode, []doctor.Check{
		nodeConfigCheck(args, n),
		nodeCertificateCheck(args, n),
		nodeConnectivityCheck(args, n),
		nodeClockCheck(args, n),
		nodeFileServerCheck(n),
		nodeStateSignatureCheck(n),
		nodePillarCheck(n),
		nodeQuiesceCheck(n),
		nodeDiskCheck(n),
		nodeExtensionCheck(n),
		doctor.ModuleVerification(builtin.New().Trust()),
		nodeEvidenceCheck(n),
		nodeFIPSCheck(n),
		nodeRenderIsolationCheck(n),
		nodeStateDirCheck(n),
	})

	// Scrubbed on the way out, both ways out.
	//
	// The hub's doctor has done this since DIVERGENCE 5.110 and said why:
	// a check prints what it found, and the pillar check's finding is a
	// compilation error that can name a decrypted value. The node's did
	// not -- and the node compiles its *whole* tree, so it reaches more
	// GPG blocks than the hub does. Measured on this host: the node's
	// `--out json` printed the pillar file's path and its decryption
	// error verbatim.
	//
	// `cli.Redact` does not cover this. It is applied by `cli.Fatalf` and
	// nowhere else, so a report printed normally passes it by.
	switch n.format {
	case cli.JSON, cli.YAML:
		n.out(n.secrets.ScrubValue(doctor.Value(report)))
	default:
		fmt.Print(n.secrets.Scrub(n.doctorHeading() + report.Text()))
	}
	return report.ExitCode()
}

// doctorHeading is the line above the checks, kept apart from the printing
// so that a test can read what would be written.
func (n *node) doctorHeading() string {
	return fmt.Sprintf("halostat-node doctor — %s\n\n", n.nodeID)
}

// nodeConfigCheck re-reads the configuration from disk.
//
// Re-read rather than reported from what this process is running,
// because the interesting case is a file edited since the service
// started: this process is fine and the next restart is not, which is a
// failure found at the worst possible moment otherwise.
//
// And compared with what the *agent* started with, which is the other
// question an operator means, through the configuration record the agent
// writes to its evidence chain at startup. This command is a separate
// process: until DIVERGENCE 5.589 it compared the warning counts of two
// loads of the same file inside itself, and so reported "matches what
// this process is running" whatever the agent had started with.
func nodeConfigCheck(args *cli.Args, n *node) doctor.Check {
	path := args.Flag("config", "")
	root := args.Flag("root", config.DefaultRoot)
	fresh, err := config.Load(config.Node, config.LoadOptions{
		Path: path, Root: root, AllowMissing: true,
	})
	shown := path
	if shown == "" {
		shown = root
	}
	var warnings []string
	var running doctor.Running
	if fresh != nil {
		warnings = fresh.Warnings
		running = n.runningConfig(fresh)
	}
	return doctor.ConfigValidity(shown, err, warnings, running)
}

// runningConfig compares a freshly loaded configuration with the digest
// the agent recorded when it last started.
//
// The digest is the one startEvidence writes, over the same values, so a
// file nobody has touched digests to it and any edit to a setting does
// not. It says nothing about an agent that has since stopped and not
// restarted, which is why the detail names the record's time: an
// operator can tell "the agent started on this" from "the agent last
// started on this, a month ago" by reading it.
func (n *node) runningConfig(fresh *config.Config) doctor.Running {
	if !n.evidenceOn() {
		return doctor.Running{Basis: "this node keeps no evidence record " +
			"(`evidence: false`), which is where the agent records what it started with"}
	}
	rec, err := nodeevidence.LastOfKind(n.evidenceDir(), nodeevidence.KindConfig)
	if err != nil {
		return doctor.Running{Basis: "the evidence record could not be read: " + err.Error()}
	}
	if rec == nil || rec.Detail["digest"] == "" {
		return doctor.Running{Basis: "the evidence record holds no configuration record; " +
			"an agent writes one when it starts"}
	}
	basis := fmt.Sprintf("what the agent recorded when it last started (evidence record %d, %s)",
		rec.Seq, rec.TS)
	return doctor.Running{
		Known: true,
		Same:  nodeevidence.Digest(fresh.Values) == rec.Detail["digest"],
		Basis: basis,
	}
}

func nodeCertificateCheck(args *cli.Args, n *node) doctor.Check {
	files := n.pkiFiles(args)
	// Fourteen days: long enough that a renewal is this fortnight's
	// work rather than tonight's, short enough not to be background
	// noise for a quarter. A node holds one certificate and one CA, so
	// unlike the hub they share a window.
	const notice = 14 * 24 * time.Hour
	certs := map[string]doctor.Expected{}
	// ca.crt is a set during a CA rotation (SPEC 7.5), and each CA in it
	// expires on its own: reported one by one, so that the old CA running
	// out is not hidden behind the new one (DIVERGENCE 5.787).
	if files.Exists(pki.CACertFile) {
		cas, err := files.ReadCAs(pki.CACertFile)
		switch {
		case err != nil:
			certs["the hub's CA"] = doctor.Expected{Kind: doctor.EnrollmentCA, Unreadable: err, WarnWithin: notice}
		case len(cas) == 1:
			certs["the hub's CA"] = doctor.Expected{Kind: doctor.EnrollmentCA, Cert: cas[0], WarnWithin: notice}
		default:
			// Named with a fingerprint, as the hub's check is (5.835): two
			// CAs begun on one day share a common name, and a key of the
			// name alone let the later overwrite the earlier.
			for _, ca := range cas {
				certs["the hub's CA "+pki.Names([]*x509.Certificate{ca})] =
					doctor.Expected{Kind: doctor.EnrollmentCA, Cert: ca, WarnWithin: notice}
			}
		}
	}
	for label, held := range map[string]struct {
		file string
		kind doctor.CertificateKind
	}{
		"this node's certificate": {pki.NodeCertFile, doctor.NodeCertificate},
		// Renewed with it, and presented on the hub's ML-DSA-87 chain; a
		// node checked only on the P-384 one said nothing of this one
		// (DIVERGENCE 5.804.12).
		"this node's ML-DSA-87 certificate": {pki.NodePQCertFile, doctor.NodeCertificate},
	} {
		if !files.Exists(held.file) {
			continue
		}
		cert, err := files.ReadCert(held.file)
		if err != nil {
			// Reported as a failure rather than skipped: nothing will
			// connect with it, and a check that stays quiet about a file
			// it could not parse is one that passes on a broken node. As
			// unreadable, with the reason, and not as expired: an empty
			// certificate stood in for it, and its zero NotAfter printed
			// as "expired -9223372036854ms ago" (DIVERGENCE 5.594).
			certs[label] = doctor.Expected{Kind: held.kind, Unreadable: err, WarnWithin: notice}
			continue
		}
		certs[label] = doctor.Expected{Kind: held.kind, Cert: cert, WarnWithin: notice}
	}
	return doctor.CertificateExpiry(certs, time.Now())
}

func nodeConnectivityCheck(args *cli.Args, n *node) doctor.Check {
	hub := n.cfg.String("hub", "")
	return doctor.Connectivity(hub, func(ctx context.Context) (string, time.Duration, error) {
		client, _ := n.hubClient(args)
		started := time.Now()
		answer, err := client.Health(ctx)
		return answer, time.Since(started), err
	})
}

func nodeClockCheck(args *cli.Args, n *node) doctor.Check {
	// A minute: the hub's Date header is accurate to a second, and
	// nothing this decides — a job's window, a certificate's validity —
	// turns on less than minutes.
	const tolerate = time.Minute
	if n.cfg.String("hub", "") == "" {
		return doctor.ClockSkew(0, fmt.Errorf("no hub is configured"), tolerate)
	}
	client, _ := n.hubClient(args)
	// The health endpoint because it needs no certificate: a node whose
	// certificate has expired still wants to know whether its clock is
	// why.
	at, err := client.HealthDate(context.Background())
	if err != nil {
		return doctor.ClockSkew(0, err, tolerate)
	}
	return doctor.ClockSkew(time.Since(at), nil, tolerate)
}

func nodeFileServerCheck(n *node) doctor.Check {
	roots := n.cfg.StringSlice("file_roots:" + n.env)
	var unreadable error
	for _, root := range roots {
		if _, err := os.Stat(root); err != nil {
			unreadable = err
			break
		}
	}
	source := "local roots for " + n.env
	if n.cfg.String("hub", "") != "" && len(roots) == 0 {
		// A node managed from a hub compiles against the hub's tree,
		// which the connectivity check already covers. Saying that is
		// more use than reporting no roots as a fault.
		return doctor.FileServerReachable("the hub's file server", []string{"the hub"}, nil)
	}
	return doctor.FileServerReachable(source, roots, unreadable)
}

// nodeStateSignatureCheck reads the requirement and the accepted
// revisions, and fetches nothing: what the next state run starts from.
func nodeStateSignatureCheck(n *node) doctor.Check {
	state := doctor.StateSignatureState{Mode: "false", Now: time.Now()}
	if g := n.treeGuard; g.Active() {
		state.Mode = g.Mode.String()
		state.Keys = len(g.Keys)
		state.Local = n.treeSignatureLocal
		state.MaxAge = g.MaxAge
		records, err := g.Records.Records()
		state.RecordErr = err
		for _, r := range records {
			issued, _ := time.Parse(time.RFC3339Nano, r.Issued)
			state.Revisions = append(state.Revisions, doctor.StateRevision{
				Env: r.Env, Issued: issued, Signer: r.Signer, ID: r.ID})
		}
	}
	return doctor.StateSignatures(state)
}

func nodePillarCheck(n *node) doctor.Check {
	p, err := n.compilePillarOrErr()
	keys := 0
	if p != nil {
		keys = p.Len()
	}
	return doctor.PillarCompiles(err, keys)
}

// nodeQuiesceCheck reads the configuration and the agent's record of
// its last pillar, and compiles nothing: see doctor.Quiesce. It loads the
// record into a holder of its own and never attaches it to n, so the
// pillar check above, which compiles this node's local pillar, cannot
// overwrite what the agent recorded from the hub's.
func nodeQuiesceCheck(n *node) doctor.Check {
	held, _, recordErr := loadPillarQuiesce(pillarQuiescePath(n.cfg))
	var sources []quiesceSource
	if local, ok := localQuiesce(n.cfg); ok {
		sources = append(sources, local)
	}
	sources = append(sources, held.current()...)
	state := doctor.QuiesceState{Allowlist: effectiveAllowlist(sources), RecordErr: recordErr}
	for _, s := range sources {
		state.By = append(state.By, s.Name)
	}
	return doctor.Quiesce(state)
}

// nodeStateDirCheck gathers what doctor.StateDirectories judges.
func nodeStateDirCheck(n *node) doctor.Check {
	state := doctor.StateDirState{
		Dirs:     []string{nodeStateDir(n.cfg), nodeCacheDir(n.cfg)},
		Problems: stateDirProblems(n.cfg),
	}
	if m := n.sharedStateMove(); m.pending() {
		state.Pending = m.From
	}
	return doctor.StateDirectories(state)
}

func nodeDiskCheck(n *node) doctor.Check {
	return doctor.DiskFree(freeSpaceOf(
		nodeStateDir(n.cfg),
		nodeCacheDir(n.cfg),
	), 1<<30, 128<<20)
}

// freeSpaceOf measures every directory that exists, once each.
//
// A gigabyte warns and 128 MiB fails, in bytes rather than a
// percentage: 2% is comfortable on a large disk and nothing on a small
// one, and what stops working is a write of a particular size.
func freeSpaceOf(dirs ...string) map[string]doctor.FreeSpace {
	usage := map[string]doctor.FreeSpace{}
	for _, dir := range doctor.DirsOf(dirs...) {
		free, err := doctor.Free(dir)
		usage[dir] = doctor.FreeSpace{Free: free, Err: err}
	}
	return usage
}

func nodeExtensionCheck(n *node) doctor.Check {
	var trust []doctor.ExtensionTrust
	if n.extensions != nil {
		for _, name := range n.extensions.Names() {
			loaded, ok := n.extensions.Get(name)
			if !ok || loaded.Bundle == nil {
				continue
			}
			trust = append(trust, doctor.ExtensionTrust{
				Name:   name,
				Signed: loaded.Bundle.SignedBy != "",
			})
		}
	}
	return doctor.ExtensionSignatures(
		n.cfg.Bool("extension_require_signature", true), trust)
}

// nodeFIPSCheck gathers the two halves SPEC 27.4 asks to be compared.
//
// The kernel's state comes from this node's own `fips_mode` grain, so
// the check cannot disagree with what a tree targeting on that grain
// sees. It is passed as a pointer because on the BSDs and macOS the
// grain is a hardcoded false — correct there, since a kernel FIPS mode
// is a Linux concept — and "off" is not the same answer as "there is no
// such switch". The check gives different advice for the two, which
// matters: a warning that fires on every FreeBSD host is one nobody
// reads.
func nodeFIPSCheck(n *node) doctor.Check {
	state := doctor.FIPSState{
		Artifact: fips.Artifact(),
		Enabled:  fips.Enabled(),
		Enforced: fips.Enforced(),
		Module:   fips.Module(),
		Platform: runtime.GOOS,
	}
	if kernelHasFIPSMode() {
		kernel, _ := value.Traverse(n.grainsNow(), "fips_mode", ":")
		on, _ := kernel.(bool)
		state.Kernel = &on
	} else {
		state.NoKernel = runtime.GOOS + " has no kernel FIPS mode"
	}
	return doctor.FIPSConsistency(state)
}

// kernelHasFIPSMode reports whether this platform has a kernel FIPS
// mode at all, which is where the grain's false means "off" rather than
// "no such thing".
//
// Linux has `/proc/sys/crypto/fips_enabled` and Windows has the policy
// value the grain reads. The BSDs and macOS have neither, and
// internal/grains sets the grain false there so a template does not have
// to guard for the platform — a good choice there and the wrong one
// here.
func kernelHasFIPSMode() bool {
	switch runtime.GOOS {
	case "linux", "windows":
		return true
	default:
		return false
	}
}

// nodeRenderIsolationCheck starts the render child this node would render
// with and reports what it says about itself (issue 762).
//
// Starting a process is not a change in doctor's sense: nothing on the
// machine is different afterwards, and the child is closed before the
// report is printed. It is the only way to say what the child is under
// rather than what it was asked to be.
func nodeRenderIsolationCheck(n *node) doctor.Check {
	state := doctor.RenderIsolationState{
		Enabled:  n.cfg.Bool("render_sandbox", false),
		Required: n.cfg.StringSlice("render_sandbox_require"),
	}
	if _, err := rendersandbox.ParseRequirements(state.Required); err != nil {
		state.RequireError = err.Error()
		return doctor.RenderIsolation(state)
	}
	sb, ok := n.renderEngine().(*rendersandbox.Sandbox)
	if !ok {
		return doctor.RenderIsolation(state)
	}
	defer n.closeRenderSandbox()
	state.Started = true
	observed, err := sb.Observe()
	if err != nil {
		state.StartError = err.Error()
		return doctor.RenderIsolation(state)
	}
	state.UID, state.GID = observed.UID, observed.GID
	state.UpInterfaces, state.NetworkError = observed.UpInterfaces, observed.NetworkError
	state.Unmet, _ = sb.Unmet()
	state.Unenforced = sb.Unenforced()
	return doctor.RenderIsolation(state)
}
