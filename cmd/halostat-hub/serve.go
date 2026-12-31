package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/builtin"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/debugsock"
	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/extension"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/grains"
	"github.com/halostat/halostat/internal/hub"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/keystore"
	hlog "github.com/halostat/halostat/internal/log"
	"github.com/halostat/halostat/internal/metrics"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/redact"
	"github.com/halostat/halostat/internal/render"
	"github.com/halostat/halostat/internal/returner"
	"github.com/halostat/halostat/internal/target"
	"github.com/halostat/halostat/internal/tlsauth"
	"github.com/halostat/halostat/internal/transport"
	"github.com/halostat/halostat/internal/version"
)

// hubContext is what every hub subcommand that touches key material
// needs: the configuration, the CA, the key store, and a logger.
type hubContext struct {
	cfg   *config.Config
	log   *hlog.Logger
	files pki.Files
	store *keystore.Store
	auth  *keystore.Authority
	// denied is this process's handshake denylist. For an operator
	// command it is nowhere near a handshake, and the running hub picks
	// the decision up from the store; see hub.Server.Reconcile.
	denied *transport.Denylist
	// secrets is this process's redactor, the same one behind the
	// logger and `cli.Redact`. It is held here so that the pillar the
	// hub compiles can seed it: a hub that decrypts a value and then
	// logs it has redacted nothing. DIVERGENCE 5.110.
	secrets *redact.Set

	// The agentless path's pillar options, built the first time a roster
	// target needs its pillar (agentlessPillar), with the extension
	// runtime its external sources run in, which runSSH closes.
	agentlessOnce    sync.Once
	agentlessOpts    *hub.PillarOptions
	agentlessErr     error
	agentlessRuntime *extension.Runtime

	// trustSkipped is halostat_hub_trust_keys_skipped, on the serving hub's
	// registry. Nil in every other command, where setting it is a no-op.
	trustSkipped *metrics.Gauge
}

// openHub loads configuration and key material. create says whether an
// absent enrollment CA is an error or something to make.
// openHubForConfig builds the configuration and the logger, and stops
// there.
//
// For a command that reads settings and touches no key material. The
// full openHub resolves the enrollment CA, which is the right thing for
// anything that issues or verifies a certificate and a needless
// precondition for anything that does not.
func openHubForConfig(args *cli.Args) *hubContext {
	cfg, err := config.Load(config.Hub, config.LoadOptions{
		Path:         args.Flag("config", ""),
		Root:         args.Flag("root", config.DefaultRoot),
		AllowMissing: true,
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}
	secrets := redact.New()
	cli.Redact = secrets.Scrub
	logger, err := buildLogger(args, cfg, secrets)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	for _, w := range cfg.Warnings {
		logger.Warn(w, "component", "config")
	}
	files := openHubFiles(args, cfg, logger)
	useTemplateRandomKey(files.Dir, logger)
	return &hubContext{cfg: cfg, log: logger, secrets: secrets, files: files}
}

func openHub(args *cli.Args, create bool) *hubContext {
	cfg, err := config.Load(config.Hub, config.LoadOptions{
		Path:         args.Flag("config", ""),
		Root:         args.Flag("root", config.DefaultRoot),
		AllowMissing: true,
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}
	secrets := redact.New()
	cli.Redact = secrets.Scrub
	logger, err := buildLogger(args, cfg, secrets)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	for _, w := range cfg.Warnings {
		logger.Warn(w, "component", "config")
	}

	// The hub spawns processes too — git for gitfs, gpg for the
	// renderer, ssh and scp for agentless mode — and finds them on the
	// PATH its service manager happened to hand it. SPEC 25.4.
	if p := cfg.String("exec_path", ""); p != "" {
		if err := os.Setenv("PATH", p); err != nil {
			cli.Fatalf("could not set the execution path: %v", err)
		}
	}

	files := openHubFiles(args, cfg, logger)
	alg, err := pki.ParseKeyAlgorithm(cfg.String("key_algorithm", string(pki.ECDSAP384)))
	if err != nil {
		cli.Fatalf("%v", err)
	}

	var ca *pki.CA
	switch {
	case files.Exists(pki.CACertFile):
		ca, err = files.LoadCA(nil)
	case create:
		// The CA is created once, and every node in the estate will be
		// issued by it, so this is said out loud rather than logged at
		// debug and forgotten.
		ca, err = files.CreateCA(alg, "halostat enrollment CA", 10*365*24*time.Hour)
		if err == nil {
			fingerprint, _ := pki.FingerprintCert(ca.Cert)
			logger.Warn("created a new enrollment CA",
				"dir", files.Dir, "algorithm", caCurve(ca), "fingerprint", fingerprint)
		}
	default:
		cli.Fatalf("there is no enrollment CA in %s; `halostat-hub serve` creates one on first run", files.Dir)
	}
	if err != nil {
		cli.Fatalf("%v", err)
	}
	// A P-256 CA still loads and issues, because `keys rotate-ca` is the
	// way off it and needs it working (5.789). Said at every start of the
	// hub, as a warning, because nothing else in a running estate would
	// say it: every certificate it issues is P-384 over a P-256
	// signature. Only by `serve` (create): said by every `keys` command
	// too, it went to the stderr of `rotate-ca status --out json`, which
	// a script reads with its stdout, and broke the end-to-end test.
	if _, err := pki.AlgorithmOf(ca.Key); err != nil && create {
		logger.Warn("this hub's enrollment CA is not P-384; move the estate to a P-384 CA with "+
			"`halostat-hub keys rotate-ca begin`, which no node has to enroll again for (SPEC 7.5)",
			"dir", files.Dir, "algorithm", caCurve(ca))
	}
	// The ML-DSA-87 CA beside it (DIVERGENCE 5.804), made by `serve` the
	// first time this build starts, and said out loud as the CA is. Not
	// fatal: the P-384 chain is what every node can verify today, and a
	// hub that could not make the second CA serves the first as it did.
	if create {
		if pq, made, err := files.EnsurePQCA("halostat enrollment CA (ML-DSA-87)", 10*365*24*time.Hour); err != nil {
			logger.Warn("could not make or load the ML-DSA-87 enrollment CA; serving the P-384 chain alone",
				"dir", files.Dir, "error", err.Error())
		} else if made {
			fingerprint, _ := pki.FingerprintCert(pq.Cert)
			logger.Warn("created the ML-DSA-87 enrollment CA; nodes are sent it at their next renewal, "+
				"and are shown the ML-DSA-87 chain once they hold it",
				"dir", files.Dir, "fingerprint", fingerprint)
		}
	}

	if create {
		refuseAP256Estate(files)
	}

	store, err := keystore.Open(keysDir(cfg))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if create {
		warnOfP256Nodes(store, logger)
	}
	mode, err := keystore.ParseMode(cfg.String("enrollment_mode", string(keystore.ModeManual)))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	denied := transport.NewDenylist()
	useTemplateRandomKey(files.Dir, logger)
	return &hubContext{
		cfg:     cfg,
		log:     logger,
		files:   files,
		store:   store,
		denied:  denied,
		secrets: secrets,
		auth: &keystore.Authority{
			Store:    store,
			CA:       ca,
			CAFiles:  &files,
			Mode:     mode,
			Lifetime: cfg.Duration("certificate_lifetime", keystore.DefaultLifetime),
			Revoker:  denied,
		},
	}
}

// keysDir is where the enrollment records live: durable state, not
// cache, because losing it means the fleet enrols again.
func keysDir(cfg *config.Config) string {
	return filepath.Join(cfg.String("state_dir", config.DefaultStateDir), "keys")
}

// buildLogger is hlog.FromConfig, which all three services share. A
// first cut here read `log_fmt`, which is not a setting; the api kept
// that cut after this one was corrected, which is why there is now one
// copy rather than three.
// useTemplateRandomKey points this process's template random filters at
// pki_dir/template-random.key (render.UseRandomKeyFile, DIVERGENCE 5.799).
// Read, or made, at the first render that needs it. A hub that cannot
// read it still renders, and says why its templates' draws will not
// repeat on the next run.
//
// pkiDir is the directory the caller already resolved, `--pki-dir`
// included, so the key sits beside the hub's other key material rather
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
	}, "hub", secrets)
}

// runServe is the control plane of SPEC section 6.
func runServe(args *cli.Args) int {
	// Until the hub is serving, a fatal error is a fault in its
	// configuration or key material, and exits cli.ExitConfig so that the
	// unit's RestartPreventExitStatus= stops it rather than restarting it
	// every five seconds into the same error. The one startup failure a
	// restart can fix, a listen address that is not there yet, says so
	// below. DIVERGENCE 5.287.
	//
	// That includes a state or cache directory that cannot be opened.
	// Each one that has been seen to fail here was the account or the
	// sandbox (5.217, #317, the unit's CacheDirectory=), and a restart
	// changes neither. A filesystem that returns EIO at that moment stops
	// the unit too, which is the price of not reading errno at eleven
	// call sites in four packages.
	startupOver := cli.ConfigFaults()
	// Before openHub, which opens the log file, the configuration and the
	// stores.
	inherited := cli.CloseInheritedDescriptors()
	h := openHub(args, true)
	h.log.Info("closed descriptors inherited from the process that started the hub",
		"closed", inherited)
	// In token mode every enrolment depends on reading the token store, and
	// when it cannot be read the hub refuses each one with the reason in its
	// own log and none on the node. That is how it failed after a root-run
	// `keys token create` left the store owned by root. Say so at start,
	// where the person who just edited the file is looking. A warning and
	// not a refusal to start: the rest of the hub works, and the fix is a
	// chown away. #317.
	if h.auth.Mode == keystore.ModeToken {
		if err := h.store.CheckTokens(); err != nil {
			h.log.Warn("enrollment_mode is token and the token store cannot be read, so no token will be accepted",
				"error", err.Error(),
				"fix", "make the store belong to the account the hub runs as: chown -R <that account> "+filepath.Join(keysDir(h.cfg), "tokens"))
		}
	}
	// A hash_type the file server cannot publish would refuse every file
	// a node asks for, one request at a time (DIVERGENCE 5.469).
	if err := fileserver.CheckHashType(h.cfg.String("hash_type", "sha256")); err != nil {
		cli.Fatalf("hash_type: %v", err)
	}
	listen := args.Flag("listen", h.cfg.String("listen", fmt.Sprintf(":%d", transport.DefaultPort)))

	names := serverNames(args, listen)
	pair, err := servingCertificate(h, names, time.Now())
	if err != nil {
		cli.Fatalf("%v", err)
	}
	serving := hub.NewServingCert(pair)
	if cas, err := h.auth.CAs(); err == nil && len(cas.Ignored) > 0 {
		h.log.Warn("ca.crt holds CAs that are not an enrollment CA; they are ignored, and the hub does not trust or send them from there. Remove them from the file",
			"file", h.files.Path(pki.CACertFile), "ignored", pki.Names(cas.Ignored))
	}
	if pq, err := servingPQCertificate(h, names, time.Now()); err != nil {
		h.log.Warn("the hub's ML-DSA-87 certificate could not be loaded or issued; serving the P-384 chain alone",
			"error", err.Error())
	} else if pq != nil {
		serving.StorePQ(*pq)
	}

	n, err := h.auth.LoadDenylist()
	if err != nil {
		cli.Fatalf("%v", err)
	}

	jobs, err := job.OpenCache(filepath.Join(h.cfg.String("state_dir", config.DefaultStateDir), "jobs"))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	// SPEC 9.4: retention is by age and by size, whichever binds first,
	// and the hub enforces it rather than an external cron job.
	jobs.Retention = h.cfg.Duration("job_cache_retention", 30*24*time.Hour)
	jobs.MaxBytes = h.cfg.Int("job_cache_max_size", 10<<30)
	warnOfBatchesLeftBatching(h.log, jobs, time.Now())

	nodes, err := hub.OpenNodeCache(nodeCacheDir(h.cfg))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	nodes.StaleAfter = h.cfg.Duration("grain_stale_after", time.Hour)

	// SPEC 19.5's mine: what nodes publish for other nodes to read.
	mineStore, err := hub.OpenMineStore(
		filepath.Join(h.cfg.String("state_dir", config.DefaultStateDir), "mine"))
	if err != nil {
		cli.Fatalf("%v", err)
	}

	// SPEC 19.1 keeps an orchestration as a first-class object with its
	// own timeline, which is what makes `orch show` and `orch resume`
	// possible. It is durable state, beside the job cache.
	orchestrations, err := hub.OpenOrchStore(
		filepath.Join(h.cfg.String("state_dir", config.DefaultStateDir), "orch"))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	// A run still `running` belongs to a hub that stopped, and would say so
	// for ever. Said, because the operator who started it is waiting on it.
	interrupted, err := orchestrations.MarkInterrupted(time.Now())
	if err != nil {
		cli.Fatalf("marking the orchestrations the last hub left running: %v", err)
	}
	for _, run := range interrupted {
		h.log.Warn("an orchestration was running when the last hub stopped", "jid", string(run.JID),
			"sls", strings.Join(run.SLS, ","),
			"next", "halostat-hub orch show "+string(run.JID)+"; orch resume carries on from a step")
	}

	// SPEC 25.7's anchors: the heads nodes report, kept where the node
	// cannot reach. Durable state, because a record of what a node said
	// that is lost on a restart is a record a node can outwait.
	anchors, err := hub.OpenAnchorStore(anchorDir(h.cfg))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	anchors.Rate = h.cfg.Float("evidence_anchor_rate", hub.DefaultAnchorRate)
	anchors.Burst = int(h.cfg.Int("evidence_anchor_burst", hub.DefaultAnchorBurst))
	anchors.Warn = func(msg string, kv ...any) {
		h.log.Warn(msg, append([]any{"component", "evidence"}, kv...)...)
	}

	relaySubordinates, err := relaySubordinatesFrom(h.cfg)
	if err != nil {
		cli.Fatalf("%v", err)
	}

	groups, err := nodegroupsFrom(h.cfg)
	if err != nil {
		cli.Fatalf("%v", err)
	}

	// SPEC 18.1's reactor. A configuration that will not parse stops
	// the hub rather than starting one with a reactor that reacts to
	// nothing, which is indistinguishable from a quiet estate.
	reactorRaw, _ := h.cfg.Get("reactor")
	reactors, err := hub.ParseReactors(reactorRaw)
	if err != nil {
		cli.Fatalf("%v", err)
	}

	// The tree this hub serves. SPEC 13.5's two hiding settings and the
	// symlink policy live on it, and they were all three declared and
	// read by nothing until there was a file server to read them.
	var files *fileserver.Roots
	if roots := h.cfg.Roots("file_roots"); len(roots) > 0 {
		var err error
		if files, err = servedRoots(h, roots); err != nil {
			cli.Fatalf("%v", err)
		}
		for _, b := range h.cfg.StringSlice("fileserver_backend") {
			switch b {
			// The names s3fs.go and gitfs.go actually key off. This
			// list said roots and git only, so a hub configured for s3
			// warned that the build did not serve it and then started
			// the s3 file server on the next line.
			case "roots", "git", "gitfs", "s3", "s3fs":
			default:
				h.log.Warn("this build serves the roots, git, and s3 backends",
					"configured", b, "section", "13.2")
			}
		}
	}

	// The fetching backends of SPEC 13.3 and 13.4. Built before the
	// listener opens, so a bad remote, a missing keyring, or a
	// plaintext endpoint stops the hub where the operator who wrote it
	// is looking.
	gitBackend := h.gitBackend()
	s3Backend := h.s3Backend()
	if (gitBackend != nil || s3Backend != nil) && files == nil {
		// gitfs supplies the roots itself, so a hub serving only git
		// needs a file server even with no `file_roots`.
		files = fileserver.NewRoots(map[string][]string{})
		files.FollowSymlinks = h.cfg.Bool("fileserver_follow_symlinks", false)
		files.IgnoreGlobs = h.cfg.StringSlice("file_ignore_glob")
		if err := files.SetIgnoreRegexes(h.cfg.StringSlice("file_ignore_regex")); err != nil {
			cli.Fatalf("%v", err)
		}
	}
	localRoots := map[string][]string{}
	if files != nil {
		localRoots = files.SnapshotDirs()
	}
	fetching := &fetchingBackends{git: gitBackend, s3: s3Backend, local: localRoots, files: files}

	// The extension model of SPEC 24, on the hub. Opened before pillar
	// because an external pillar source is one of these, and a hub
	// whose configuration names a source it does not have must not
	// reach the point of serving pillar without it.
	// The registry is made before the extensions open, rather than where
	// the server is built, so that the trust keys skipped as they load
	// are on it (DIVERGENCE 5.793).
	registry := metricsRegistry(h.cfg)
	h.declareTrustKeysSkipped(registry)
	extensions := h.openExtensions()
	defer extensions.Close()

	// Hub-side pillar. Without pillar_roots the hub compiles none and
	// says so to a node that asks, rather than answering with an empty
	// pillar that looks like a successful compilation of nothing.
	pillarOpts, err := h.pillarOptions(extensions)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if pillarOpts != nil {
		// A setting that parses and does nothing is indistinguishable
		// from one that works, until the thing it was meant to change
		// does not change. SPEC 4.1 accepts the key; saying so is what
		// stops acceptance reading as agreement.
		for _, w := range h.cfg.InertWarnings() {
			h.log.Warn("this setting is accepted and does nothing",
				"setting", w.Setting, "effect", w.Effect, "section", w.Section)
		}
	}

	loaded, err := loadPolicy(h)
	if err != nil {
		cli.Fatalf("%v", err)
	}

	// The event bus of SPEC 17. Durable, so that a reactor restart is
	// lossless and an incident can be reconstructed -- which is the
	// property Salt's in-memory bus does not have.
	bus, err := eventbus.Open(filepath.Join(h.cfg.String("state_dir", config.DefaultStateDir), "events"))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	bus.Retention = h.cfg.Duration("event_retention", eventbus.DefaultRetention)
	bus.MaxBytes = h.cfg.Int("event_max_size", eventbus.DefaultMaxBytes)
	defer bus.Close()

	// Started before the server so that a span from the first dispatch
	// has somewhere to go, and drained after it so that the last batch
	// before a restart is not the one that is lost.
	tracer := buildTracer(h.cfg, h.log, h.secrets, "halostat-hub")
	defer stopTracer(tracer, h.log)

	server := &hub.Server{
		Tracer:             tracer,
		Authority:          h.auth,
		Log:                h.log,
		PingInterval:       h.cfg.Duration("hub_alive_interval", 30*time.Second),
		Jobs:               jobs,
		Nodes:              nodes,
		Orch:               orchestrations,
		Mine:               mineStore,
		Anchors:            anchors,
		NodeEventRate:      h.cfg.Float("node_event_rate", hub.DefaultNodeEventRate),
		MaxNodeConnections: int(h.cfg.Int("max_node_connections", hub.DefaultMaxNodeConnections)),
		NodeEventBurst:     int(h.cfg.Int("node_event_burst", hub.DefaultNodeEventBurst)),
		EnrollSourceRate:   h.cfg.Float("enroll_source_rate", hub.DefaultEnrollSourceRate),
		EnrollSourceBurst:  int(h.cfg.Int("enroll_source_burst", hub.DefaultEnrollSourceBurst)),
		Reactors:           reactors,
		Nodegroups:         groups,
		Files:              files,
		HashType:           h.cfg.String("hash_type", "sha256"),
		Pillar:             pillarOpts,
		Policy:             loaded,
		Events:             bus,
		EventTagCompat:     h.cfg.Bool("event_tag_compat", false),
		Metrics:            registry,
		AcceptRelays:       h.cfg.Bool("accept_relays", false),
		RelaySubordinates:  relaySubordinates,
		RelayRoutesFile:    filepath.Join(h.cfg.String("state_dir", config.DefaultStateDir), "relay-routes.json"),
		MaxRelayDepth:      int(h.cfg.Int("relay_max_depth", transport.MaxRelayDepth)),
	}
	if fetching.any() {
		// Set before the first fetch, which is why that fetch happens
		// here rather than where the backends were built: a hub whose
		// signing key was withdrawn refuses every ref at startup, and
		// counting those only from the second update onwards reports
		// the one that matters as zero.
		fetching.observeGit = server.ObserveGitFetch
		// The first fetch happens before the hub answers, so a node
		// asking in the first second gets the tree rather than an empty
		// environment. A failure is a warning: a hub that will not
		// start because a repository is unreachable is a hub that
		// cannot serve the local roots it also has.
		//
		// The signal context does not exist yet, and each backend
		// bounds its own requests.
		if err := fetching.update(context.Background()); err != nil {
			h.log.Warn("a fetching file server backend could not be updated at startup",
				"error", err.Error())
		}
		if gitBackend != nil {
			h.log.Info("git file server", "remotes", len(h.cfg.StringSlice("gitfs_remotes")),
				"environments", strings.Join(gitBackend.Envs(), ","),
				"verify_signatures", h.cfg.Bool("gitfs_verify_signatures", false))
		}
		if s3Backend != nil {
			h.log.Info("s3 file server", "buckets", len(h.cfg.StringSlice("s3_buckets")),
				"environments", strings.Join(s3Backend.Envs(), ","),
				"partition", h.cfg.String("s3_partition", "aws"))
		}
		server.UpdateFileServer = func(ctx context.Context) (any, error) {
			err := fetching.update(ctx)
			// The state is returned whether or not the update
			// succeeded: an operator running this after a push wants to
			// see what resolved and what was refused, and an error
			// alone says neither.
			out := fetching.describe()
			if err != nil {
				out["error"] = err.Error()
			}
			return out, nil
		}
	}

	ln, err := hub.Listen(listen, serving, h.trustedCAs, h.denied)
	if err != nil {
		if cli.ListenMayRecover(err) {
			cli.Exitf(1, "%v", err)
		}
		cli.Fatalf("%v", err)
	}

	envs := "none"
	if files != nil {
		envs = strings.Join(files.Envs(), ",")
	}
	fingerprint, _ := pki.FingerprintCert(h.issuingCA().Cert)
	h.log.Info("hub listening",
		"file_roots", envs,
		"address", ln.Addr().String(),
		"version", version.String(),
		"enrollment_mode", string(h.auth.Mode),
		"ca_fingerprint", fingerprint,
		"revocations_loaded", n,
		"keys", h.store.Dir(),
		"events", bus.Dir())

	// The opt-in profiling socket (SPEC 26.5). Opened here, before any of
	// the loops below has started writing, so that a path that cannot be
	// used stops the hub as a fault in its configuration -- and stops it
	// before there is anything running to leave half done.
	var debug *debugsock.Socket
	if path := strings.TrimSpace(h.cfg.String("debug_socket", "")); path != "" {
		mutex, block := h.cfg.Int("debug_mutex_fraction", 0), h.cfg.Int("debug_block_rate", 0)
		if debug, err = debugsock.Open(path, mutex, block); err != nil {
			cli.Fatalf("%v", err)
		}
		h.log.Info("serving runtime profiles on a socket only this account can open",
			"socket", path, "mutex_fraction", mutex, "block_rate_ns", block)
	} else if h.cfg.Int("debug_mutex_fraction", 0) != 0 || h.cfg.Int("debug_block_rate", 0) != 0 {
		cli.Fatalf("debug_mutex_fraction and debug_block_rate need debug_socket: " +
			"without it nothing can read the profiles they turn on, and they cost the hub time")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// A batch in flight belongs to the hub, so stopping the hub stops
	// it -- rather than leaving a goroutine delivering into a store
	// that is being shut down. `jobs resume` picks it up afterwards.
	server.Context = ctx
	server.QueueMaxTTL = h.cfg.Duration("queue_max_ttl", hub.DefaultQueueMaxTTL)
	// The loops started beside the API, each of which writes to disk:
	// the certificate, the key store's events, the job cache, the
	// reactor's reactions and offset, the event returner's offset. A bare
	// `go` let any of them go on writing after "the hub stopped" was
	// logged and this returned, and the returner was closed under a
	// shipper still sending to it. They are waited for below.
	// DIVERGENCE 5.567.
	var loops sync.WaitGroup
	// The hub's own certificate, renewed at half its life and served
	// without a restart, as a node's is. DIVERGENCE 5.259.
	// A CA rotation's switch, found by the reconcile loop, renews the
	// hub's certificate at once rather than at its next check.
	caChanged := make(chan struct{}, 1)
	server.OnCAChange = func(*pki.CASet) {
		select {
		case caChanged <- struct{}{}:
		default:
		}
	}
	loops.Go(func() { h.keepServingRenewed(ctx, serving, names, caChanged) })
	// The operator command line is a separate process, so the running
	// hub follows the key store rather than being told.
	loops.Go(func() { server.Reconcile(ctx, 2*time.Second) })
	if len(reactors) > 0 {
		reactor := &hub.Reactor{
			Server:     server,
			Entries:    reactors,
			Workers:    int(h.cfg.Int("reactor_workers", 0)),
			QueueDepth: int(h.cfg.Int("reactor_queue_depth", 0)),
			MaxDepth:   int(h.cfg.Int("max_causality_depth", 0)),
			Timeout:    h.cfg.Duration("reactor_timeout", 0),
			// Where it had read to. SPEC 17.2 makes a reactor restart
			// lossless, and it is lossless because this file exists.
			OffsetFile: filepath.Join(h.cfg.String("state_dir", config.DefaultStateDir), "reactor.offset"),
		}
		h.log.Info("reactor started",
			"entries", len(reactors), "tags", strings.Join(hub.ReactorTags(reactors), ","))
		loops.Go(func() {
			if err := reactor.Run(ctx); err != nil {
				h.log.Error("the reactor stopped", "error", err.Error())
			}
		})
	}
	if shipper := h.eventReturner(server); shipper != nil {
		defer shipper.Returner.Close()
		h.log.Info("shipping the event stream to a returner",
			"returner", shipper.Returner.Name(), "tags", strings.Join(shipper.Tags, ","))
		loops.Go(func() {
			if err := shipper.Run(ctx); err != nil {
				h.log.Error("the event returner stopped", "error", err.Error())
			}
		})
	}
	if fetching.any() {
		// One ticker for both backends, at the shorter of the two
		// intervals: two tickers rebuilding the same search path would
		// race to publish it.
		if interval := fetchInterval(h); interval > 0 {
			loops.Go(func() {
				ticker := time.NewTicker(interval)
				defer ticker.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
						if err := fetching.update(ctx); err != nil {
							h.log.Warn("a fetching file server backend could not be updated",
								"error", err.Error())
						}
					}
				}
			})
		}
	}
	// SPEC 5.3: a relay serves its own nodes and presents itself
	// upstream as a single client.
	if r := startRelay(ctx, h, args, server); r != nil {
		defer func() {
			if spooled := r.Spooled(); spooled > 0 {
				h.log.Warn("this relay is stopping with returns still spooled",
					"returns", spooled)
			}
		}()
	}
	// Before anything is served, which is the one moment no runner call of
	// this process can be in flight (DIVERGENCE 5.528).
	if n, err := server.AbandonRunnerJobs(); err != nil {
		h.log.Warn("closing runner calls a previous run left dispatched", "error", err.Error())
	} else if n > 0 {
		h.log.Warn("closed runner calls that were in flight when the hub last stopped", "calls", n)
	}
	loops.Go(func() { maintain(ctx, h, server, jobs, bus) })

	if debug != nil {
		loops.Go(func() {
			if err := debug.Serve(ctx); err != nil {
				h.log.Warn("the profiling socket stopped", "socket", debug.Path, "error", err.Error())
			}
		})
	}

	// From here a failure is the running hub's, and a restart is the
	// right answer to it.
	startupOver()
	err = server.Serve(ctx, ln)
	// Ends the context for the loops when Serve failed on its own, and
	// gives the signals back: a reaction whose runner does not let go is
	// then ended by a second SIGTERM or ^C, as it was before the hub
	// waited for it, rather than by nothing.
	stop()
	waitForLoops(h, &loops)
	// What nodes reported is written after they are admitted
	// (hub.NodeCache.Report, DIVERGENCE 5.797); a hub that stops in order
	// writes what is still in memory, so that a restart answers a target
	// on grains for a node that has not reconnected yet.
	nodes.Flush()
	if err != nil {
		h.log.Error("the hub stopped", "error", err.Error())
		return 1
	}
	h.log.Info("the hub stopped")
	return 0
}

// waitForLoops waits for serve's background loops, and says what it is
// waiting for when that is not over at once.
//
// Each loop returns when its context ends, except for what it is in the
// middle of: a reaction is bounded by `reactor_timeout` only where its
// runner honours the context, and a hub that sat silent while it waited
// would look like one that had hung.
func waitForLoops(h *hubContext, loops *sync.WaitGroup) {
	done := make(chan struct{})
	go func() { loops.Wait(); close(done) }()
	select {
	case <-done:
		return
	case <-time.After(2 * time.Second):
	}
	h.log.Info("waiting for the reactor and the hub's background work to finish; " +
		"a second signal stops the hub without waiting")
	<-done
}

// loadPolicy reads the RBAC file of SPEC 23.5.
//
// A missing file is not an error and is not a grant: the hub starts,
// says so, and authorizes nothing until one exists. Deny by default has
// to mean that when the file is absent as well as when it is empty, or
// it means nothing at all.
func loadPolicy(h *hubContext) (*policy.Policy, error) {
	path := h.cfg.PathUnderRoot("policy", "policy.yaml")
	src, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		h.log.Warn("there is no policy file, so no operator may submit a job",
			"path", path, "fix", "halostat-hub keys operator create <name> --admin", "section", "23.5")
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the policy at %s: %w", path, err)
	}
	loaded, warnings, err := policy.Load(src, path)
	if err != nil {
		return nil, err
	}
	for _, w := range warnings {
		h.log.Warn(w.String(), "component", "policy", "path", path)
	}
	applyCatalog(loaded)
	// The table dispatch compiles targets with, so the policy judges
	// `N@group` on what it expands to (DIVERGENCE 5.839). Read by the
	// same function serve hands the server, so the two cannot differ.
	if loaded.Nodegroups, err = nodegroupsFrom(h.cfg); err != nil {
		return nil, err
	}
	h.log.Info("policy loaded",
		"path", path, "roles", len(loaded.Roles), "bindings", len(loaded.Bindings),
		"never_granted_by_wildcard", len(loaded.ArbitraryCode))
	return loaded, nil
}

// applyCatalog gives a loaded policy what it judges a wildcard by: the
// functions this build ships, and which of them run arbitrary code.
// Every name it does not ship -- an extension function above all --
// needs naming in a role, because the node runs it as arbitrary code
// and the hub cannot know which extensions a node has. DIVERGENCE 5.564.
//
// Both registries: SPEC 23.5 names `module.run`, which is a state
// module rather than an execution one. It is not submittable in this
// build, and listing it costs nothing and covers the build where it is.
func applyCatalog(loaded *policy.Policy) {
	registries := builtin.New()
	loaded.UseCatalog(registries.Exec.Signatures(), registries.States.Signatures())
}

// arbitraryCodeFunctions is the set of shipped functions a wildcard never
// grants, from the same catalog applyCatalog gives the policy, so the
// bootstrap file and `policy show` list what the hub enforces.
func arbitraryCodeFunctions() map[string]bool {
	var p policy.Policy
	applyCatalog(&p)
	return p.ArbitraryCode
}

// gpgOptionsFor is SPEC 12.6's renderer settings, which the hub needs
// because an encrypted pillar file is decrypted where it is compiled.
func gpgOptionsFor(cfg *config.Config) render.GPGOptions {
	return render.GPGOptions{
		Binary:  cfg.String("gpg_binary", ""),
		Home:    cfg.String("gpg_home", ""),
		Timeout: cfg.Duration("gpg_timeout", 30*time.Second),
	}
}

// checkRootsAreNotTheHubsOwn refuses a file root that holds the hub's
// own state, cache, or key material.
//
// This is not hypothetical. Setting `file_roots: /srv/halostat` beside
// `state_dir: /srv/halostat/state` is an easy thing to write, and it
// makes the hub serve its key store and its job cache -- every return
// in the estate, which is where pillar-derived values end up -- to
// every enrolled node. It happened in this project's own lab. A
// refusal at startup is the only place to catch it, because everything
// afterwards looks like it is working.
func checkRootsAreNotTheHubsOwn(h *hubContext, roots map[string][]string) error {
	// The open store's directory when there is one; a context opened for
	// its configuration alone has none, and then the directory a hub
	// opens its store from, which is the same one.
	keys := keysDir(h.cfg)
	if h.store != nil {
		keys = h.store.Dir()
	}
	private := map[string]string{
		"the key material": h.files.Dir,
		"the key store":    keys,
		"durable state":    h.cfg.String("state_dir", config.DefaultStateDir),
		"the cache":        h.cfg.String("cache_dir", config.DefaultCacheDir),
	}
	for env, dirs := range roots {
		for _, dir := range dirs {
			served, err := rootForms(dir)
			if err != nil {
				return fmt.Errorf("file root %q: %w", dir, err)
			}
			for what, path := range private {
				if path == "" {
					continue
				}
				mine, err := rootForms(path)
				if err != nil {
					continue
				}
				// Every spelling of one against every spelling of the other:
				// a root that is a link into the state directory is the state
				// directory, whatever it is called. DIVERGENCE 5.540.
				for _, s := range served {
					for _, m := range mine {
						if contains(s, m) || contains(m, s) {
							return fmt.Errorf(
								"file_roots for %q serves %s, which holds %s (%s): "+
									"every enrolled node could read it. Move one of the two.",
								env, s, what, m)
						}
					}
				}
			}
		}
	}
	return nil
}

// rootForms is a path as written, made absolute, and as it resolves once
// every symlink in it is followed, when that is a different place.
//
// The comparison used filepath.Abs alone, which does not follow a link, so
// `/srv/salt -> /var/lib/halostat` was not recognised as the state
// directory it is and the hub served its key store and job cache to every
// node, which is what the check exists to stop. A path that does not exist
// yet has no resolution, and its absolute form is all there is.
func rootForms(path string) ([]string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	forms := []string{abs}
	if real, err := filepath.EvalSymlinks(abs); err == nil && real != abs {
		forms = append(forms, real)
	}
	return forms, nil
}

// contains reports whether inner is outer or is beneath it.
func contains(outer, inner string) bool {
	if outer == inner {
		return true
	}
	rel, err := filepath.Rel(outer, inner)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// relaySubordinatesFrom reads `relay_subordinates`, refusing at load a
// table that is not a mapping of strings to lists of strings: a relay
// whose globs did not parse would claim nothing, and finding that when
// its nodes go missing is finding it late.
func relaySubordinatesFrom(cfg *config.Config) (map[string][]string, error) {
	m := cfg.Map("relay_subordinates")
	if m == nil || m.Len() == 0 {
		return nil, nil
	}
	out := map[string][]string{}
	for _, e := range m.Entries() {
		relay, ok := e.Key.(string)
		if !ok || relay == "" {
			return nil, fmt.Errorf("relay_subordinates: a relay must be named by its node id, and %v is not one", e.Key)
		}
		list, ok := e.Val.([]any)
		if !ok {
			return nil, fmt.Errorf("relay_subordinates: %s must be a list of node-id globs", relay)
		}
		for _, item := range list {
			g, ok := item.(string)
			if !ok || g == "" {
				return nil, fmt.Errorf("relay_subordinates: %s holds %v, which is not a node-id glob", relay, item)
			}
			out[relay] = append(out[relay], g)
		}
	}
	return out, nil
}

// nodegroupsFrom reads the nodegroup table, checked at load rather than
// at use: a cycle or a reference to a group that does not exist is a
// configuration error, and finding it when a job is dispatched means
// finding it at the worst moment.
func nodegroupsFrom(cfg *config.Config) (target.Nodegroups, error) {
	m := cfg.Map("nodegroups")
	if m == nil || m.Len() == 0 {
		return nil, nil
	}
	groups := target.Nodegroups{}
	for _, e := range m.Entries() {
		name, ok := e.Key.(string)
		if !ok {
			return nil, fmt.Errorf("a nodegroup name must be a string, and %v is not", e.Key)
		}
		expr, ok := e.Val.(string)
		if !ok {
			return nil, fmt.Errorf("nodegroup %q must be a target expression, and %v is not", name, e.Val)
		}
		groups[name] = expr
	}
	if err := target.ValidateNodegroups(groups); err != nil {
		return nil, err
	}
	return groups, nil
}

// maintain does the hub's two housekeeping jobs: settling jobs whose
// window has passed, so that "what is running" has an answer, and
// enforcing the job cache's retention, so that a hub left running does
// not fill its disk. Salt's local_cache does. // lexicon:allow
func maintain(ctx context.Context, h *hubContext, server *hub.Server, jobs *job.Cache, bus *eventbus.Bus) {
	settle := time.NewTicker(time.Minute)
	defer settle.Stop()
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	// The `fsync: interval` class of SPEC 17.2. The security-relevant
	// tags are already durable when Append returns; this is the rest.
	sync := time.NewTicker(5 * time.Second)
	defer sync.Stop()

	sweep := func() {
		if removed, err := jobs.Prune(); err != nil {
			h.log.Warn("pruning the job cache", "error", err.Error())
		} else if removed > 0 {
			h.log.Info("pruned the job cache", "removed", removed)
		}
		if removed, err := bus.Prune(); err != nil {
			h.log.Warn("pruning the event bus", "error", err.Error())
		} else if removed > 0 {
			h.log.Info("pruned the event bus", "segments", removed)
		}
	}
	sweep()
	for {
		select {
		case <-ctx.Done():
			return
		case <-settle.C:
			if _, err := server.Settle(); err != nil {
				h.log.Warn("settling finished jobs", "error", err.Error())
			}
		case <-sync.C:
			if err := bus.Sync(); err != nil {
				h.log.Warn("syncing the event bus", "error", err.Error())
			}
		case <-prune.C:
			sweep()
		}
	}
}

// servingCertificate loads the hub's own certificate, issuing one if
// there is none or if the one on disk is past half its life.
//
// It used to issue only when the one on disk had already expired, which
// together with loading it once made the hub's certificate the one in
// the estate nothing renewed: a hub that ran past day 90 served an
// expired certificate until it was restarted, and a restart before then
// changed nothing. It now renews at SPEC 7.4's halfway point, the rule
// nodes renew by, at startup and from keepServingRenewed while it runs.
// DIVERGENCE 5.259.
//
// The hub's serving key and the CA key are separate, per SPEC 7.5.
func servingCertificate(h *hubContext, names []string, now time.Time) (tls.Certificate, error) {
	if h.files.Exists(pki.HubCertFile) && h.files.Exists(pki.HubKeyFile) {
		cert, err := h.files.ReadCert(pki.HubCertFile)
		if err != nil {
			return tls.Certificate{}, err
		}
		stale := h.servingStale(cert)
		// A certificate that is not for the key beside it is what a hub
		// stopped between issueServingCertificate's two writes leaves:
		// the new key, the old certificate. The hub holds its own CA, so
		// it can always issue itself another, and does, rather than
		// failing to start on a pair it wrote itself.
		pair, pairErr := h.files.KeyPair(pki.HubCertFile, pki.HubKeyFile)
		if !pki.DueForRenewal(cert, now) && !stale && pairErr == nil {
			return h.withCA(pair, nil)
		}
		switch {
		case pairErr != nil:
			h.log.Warn("the hub's certificate and key do not make a pair; issuing a certificate for the key",
				"error", pairErr.Error())
		case stale:
			h.log.Info("the hub's certificate is from a CA it no longer issues from, or over a key this build no longer makes; renewing it",
				"issuer", cert.Issuer.CommonName)
		case now.Before(cert.NotAfter):
			h.log.Info("the hub's certificate is past half its life; renewing it",
				"not_after", cert.NotAfter.UTC().Format(time.RFC3339))
		default:
			h.log.Warn("the hub's certificate has expired; issuing another",
				"not_after", cert.NotAfter.UTC().Format(time.RFC3339))
		}
	}
	return issueServingCertificate(h, names)
}

// issueServingCertificate issues the hub a certificate for names, under
// the key it already has, or a new one when there is none.
//
// The key is kept across renewals, as it was across the re-issue that
// followed an expiry. A node rotates its key at every renewal; the hub
// does not, because hub.key and hub.crt are two files written one after
// the other, and a new key written beside an old certificate was a pair
// the next start could not load.
//
// Except a key this build no longer makes: a P-256 one (5.789). Kept, it
// was kept for ever -- `keys rotate-ca` moved the CA and every node to
// P-384 and the hub went on serving TLS on the P-256 key it was first
// given, which the lab rotation of 2026-12-07 found on both an upstream
// hub and a relay. It is replaced here, at the next renewal, which a
// P-256 key makes due at once (servingStale). The old key is moved aside
// rather than overwritten, the new one written, the certificate issued
// for it, and only then the old one removed; a hub stopped anywhere in
// that is mended at its next start by servingCertificate, which issues a
// certificate for whatever key it finds when the two do not pair.
func issueServingCertificate(h *hubContext, names []string) (tls.Certificate, error) {
	key, err := h.files.ReadKey(pki.HubKeyFile)
	var aside string
	if err == nil {
		if _, algErr := pki.AlgorithmOf(key); algErr != nil {
			aside = h.files.Path(pki.HubKeyFile + ".replaced." + time.Now().UTC().Format("20060102T150405"))
			if err := atomicfile.Rename(h.files.Path(pki.HubKeyFile), aside); err != nil {
				return tls.Certificate{}, fmt.Errorf("moving aside the hub's key, which this build no longer makes: %w", err)
			}
			h.log.Info("replacing the hub's serving key, which this build no longer makes",
				"reason", algErr.Error())
			err = algErr
		}
	}
	if err != nil {
		alg, perr := pki.ParseKeyAlgorithm(h.cfg.String("key_algorithm", string(pki.ECDSAP384)))
		if perr != nil {
			return tls.Certificate{}, perr
		}
		key, err = pki.GenerateKey(alg)
		if err != nil {
			return tls.Certificate{}, err
		}
		if err := h.files.WriteKey(pki.HubKeyFile, key); err != nil {
			return tls.Certificate{}, err
		}
	}
	// Read again rather than cached: this runs when the reconcile loop has
	// just found the CAs changed, and must issue from what changed.
	cas, _, err := h.auth.ReloadCAs()
	if err != nil {
		return tls.Certificate{}, err
	}
	der, err := cas.Issuer.IssueHub(key, names, h.cfg.Duration("certificate_lifetime", keystore.DefaultLifetime))
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := h.files.WriteCert(pki.HubCertFile, der); err != nil {
		return tls.Certificate{}, err
	}
	h.log.Info("issued the hub's serving certificate", "names", strings.Join(names, ","))
	if aside != "" {
		// Nothing pairs with it now: the certificate it served is
		// superseded, and the key protected nothing but TLS.
		if err := os.Remove(aside); err != nil {
			h.log.Warn("could not remove the hub's replaced key", "path", aside, "error", err.Error())
		}
	}
	return h.withCA(h.files.KeyPair(pki.HubCertFile, pki.HubKeyFile))
}

// keepServingRenewed renews the hub's certificate for as long as the hub
// runs: it looks every twentieth of the certificate's life, between ten
// seconds and an hour, and renews once half the life has passed, as a
// node's agent does. The new pair is served to the next handshake;
// connections already open keep theirs.
//
// A failure is logged and tried again at the next check, never fatal:
// the certificate it failed to replace still works until it expires,
// and `doctor` warns thirty days before that.
//
// It also renews, at once, a certificate the hub's CA no longer issues
// from: caChanged is the reconcile loop telling it a `keys rotate-ca
// switch` has happened (hub.Server.OnCAChange), and nodes asked to renew
// for that switch are waiting on this to be issued by the new CA before
// `finish` can stop trusting the old.
func (h *hubContext) keepServingRenewed(ctx context.Context, serving *hub.ServingCert, names []string, caChanged <-chan struct{}) {
	for {
		every := time.Hour
		if leaf, err := x509.ParseCertificate(serving.Load().Certificate[0]); err == nil {
			every = pki.RenewalCheckEvery(leaf)
			if pki.DueForRenewal(leaf, time.Now()) || h.servingStale(leaf) {
				pair, err := issueServingCertificate(h, names)
				if err != nil {
					h.log.Warn("renewing the hub's certificate failed; trying again at the next check",
						"not_after", leaf.NotAfter.UTC().Format(time.RFC3339),
						"next_check", every.String(), "error", err.Error())
				} else {
					serving.Store(pair)
					if fresh, err := x509.ParseCertificate(pair.Certificate[0]); err == nil {
						every = pki.RenewalCheckEvery(fresh)
						h.log.Info("renewed the hub's certificate",
							"not_after", fresh.NotAfter.UTC().Format(time.RFC3339))
					}
				}
			}
		}
		// The ML-DSA-87 pair by the same rule, and a CA that appeared or
		// changed since the last look. Stored only when it is a different
		// certificate, so a look that changes nothing changes nothing.
		if pq, err := servingPQCertificate(h, names, time.Now()); err != nil {
			h.log.Warn("renewing the hub's ML-DSA-87 certificate failed; trying again at the next check",
				"next_check", every.String(), "error", err.Error())
		} else if pq != nil {
			if held := serving.LoadPQ(); held == nil || string(held.Certificate[0]) != string(pq.Certificate[0]) {
				serving.StorePQ(*pq)
				h.log.Info("serving the hub's ML-DSA-87 certificate")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		case <-caChanged:
		}
	}
}

// servingPQCertificate is servingCertificate for the hub's ML-DSA-87
// pair: nil when the hub has no ML-DSA-87 CA, the pair on disk while it
// is under half its life and from the CA the hub holds, and a new one
// otherwise. The CA is appended after the leaf, as withCA appends the
// P-384 one.
func servingPQCertificate(h *hubContext, names []string, now time.Time) (*tls.Certificate, error) {
	set, _, err := h.auth.ReloadCAs()
	if err != nil {
		return nil, err
	}
	if set.PQ == nil {
		return nil, nil
	}
	if h.files.Exists(pki.HubPQCertFile) && h.files.Exists(pki.HubPQKeyFile) {
		cert, certErr := h.files.ReadCert(pki.HubPQCertFile)
		pair, pairErr := h.files.KeyPair(pki.HubPQCertFile, pki.HubPQKeyFile)
		if certErr == nil && pairErr == nil && !pki.DueForRenewal(cert, now) && pki.IssuerID(cert) == pki.KeyID(set.PQ.Cert) {
			pair.Certificate = append(pair.Certificate, set.PQ.Cert.Raw)
			return &pair, nil
		}
	}
	key, err := h.files.ReadKey(pki.HubPQKeyFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		pq, gerr := pki.GeneratePQKey()
		if gerr != nil {
			return nil, gerr
		}
		if err := h.files.WriteKey(pki.HubPQKeyFile, pq); err != nil {
			return nil, err
		}
		key = pq
	case err != nil:
		return nil, err
	}
	der, err := set.PQ.IssueHubPQ(key, names, h.cfg.Duration("certificate_lifetime", keystore.DefaultLifetime))
	if err != nil {
		return nil, err
	}
	if err := h.files.WriteCert(pki.HubPQCertFile, der); err != nil {
		return nil, err
	}
	h.log.Info("issued the hub's ML-DSA-87 serving certificate", "names", strings.Join(names, ","))
	pair, err := h.files.KeyPair(pki.HubPQCertFile, pki.HubPQKeyFile)
	if err != nil {
		return nil, err
	}
	pair.Certificate = append(pair.Certificate, set.PQ.Cert.Raw)
	return &pair, nil
}

// withCA appends the enrollment CA to the chain the hub presents.
//
// A client that already holds the CA ignores it, as TLS clients ignore
// any anchor they were sent. A node enrolling for the first time has
// only a pinned fingerprint, and this is what it checks that fingerprint
// against — so the CA has to be on the wire for there to be anything to
// check. It is a public certificate: `/v1/enroll` already returns it,
// and every enrolled node holds a copy. The private key stays here.
//
// Through a CA rotation it is the CA that issued the hub's certificate,
// which until the hub's certificate is renewed after `switch` is not the
// one the hub issues from.
func (h *hubContext) withCA(pair tls.Certificate, err error) (tls.Certificate, error) {
	if err != nil {
		return pair, err
	}
	if h.auth == nil || len(pair.Certificate) == 0 {
		return pair, nil
	}
	set, err := h.auth.CAs()
	if err != nil {
		return pair, nil
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return pair, nil
	}
	if ca := set.TrustedOf(leaf); ca != nil {
		pair.Certificate = append(pair.Certificate, ca.Raw)
	}
	return pair, nil
}

// trustedCAs is what the listener verifies a client against: every CA in
// ca.crt, as the reconcile loop last read it, and the ML-DSA-87 CA, which
// certifies nodes' ML-DSA-87 certificates since issue 1209 (DIVERGENCE
// 5.804.3). 5.804 left that CA out because it certified no client. It
// signs only what keystore.Authority issues under pki.IssueNodePQ, and
// every serial it issues is on the record beside the P-384 one, so the
// denylist covers it as it does the other.
func (h *hubContext) trustedCAs() transport.Roots {
	if set, err := h.auth.CAs(); err == nil {
		return set.ClientCAs()
	}
	return transport.Roots{h.auth.CA.Cert}
}

// issuingCA is the CA the hub issues from now, or the one it started with
// if the files cannot be read.
func (h *hubContext) issuingCA() *pki.CA {
	if set, err := h.auth.CAs(); err == nil {
		return set.Issuer
	}
	return h.auth.CA
}

// servingStale reports whether the hub's certificate is from a CA other
// than the one it issues from -- after `keys rotate-ca switch` -- or over
// a key this build no longer makes, which issueServingCertificate then
// replaces (5.789).
func (h *hubContext) servingStale(leaf *x509.Certificate) bool {
	if k, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P384() {
		return true
	}
	set, err := h.auth.CAs()
	if err != nil {
		return false
	}
	return pki.IssuerID(leaf) != pki.KeyID(set.Issuer.Cert)
}

// hostFQDN is the lookup serverNames uses for this host's qualified
// name: grains.FQDN, the one a node's identity and its fqdn grain use, so
// the hub's certificate names this machine as its own node and grain do.
// It asked for the canonical name alone (DIVERGENCE 5.273), and with no
// deadline until 5.264; grains.FQDN gives up after two seconds. A
// variable so a test can stand in for DNS.
var hostFQDN = grains.FQDN

// serverNames is what a node may dial this hub by. A name missing from
// here is a handshake failure at the node, so the default is generous
// about the local machine and the operator adds the rest.
func serverNames(args *cli.Args, listen string) []string {
	if v := args.Flag("names", ""); v != "" && v != "true" {
		return strings.Split(v, ",")
	}
	seen := map[string]bool{}
	var names []string
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		names = append(names, name)
	}
	add("localhost")
	add("127.0.0.1")
	add("::1")
	if host, err := os.Hostname(); err == nil {
		add(host)
		add(hostFQDN(host))
	}
	if host, _, err := net.SplitHostPort(listen); err == nil && host != "0.0.0.0" && host != "::" {
		add(host)
	}
	return names
}

// metricsRegistry answers with a registry unless the operator turned
// metrics off.
//
// On by default: SPEC 26.2's rule is that every bounded queue and every
// drop path has a counter, and a default that has to be switched on is
// one that is off in the estate where it was needed.
func metricsRegistry(cfg *config.Config) *metrics.Registry {
	if !cfg.Bool("metrics", true) {
		return nil
	}
	return metrics.NewRegistry()
}

// eventReturner builds the `event_return` shipper of SPEC 20.3, or nil
// when none is configured.
//
// A returner that cannot carry events is refused here rather than at
// the first event: an estate that configured `event_return` is relying
// on the audit trail arriving somewhere, and finding out at the first
// event means finding out from its absence.
func (h *hubContext) eventReturner(server *hub.Server) *hub.EventReturn {
	name := h.cfg.String("event_return", "")
	if name == "" {
		return nil
	}
	// Checked before anything is built, so a returner that cannot carry
	// events is refused by name rather than by being sent one.
	if err := returner.CheckEventReturn(name); err != nil {
		cli.Fatalf("event_return: %v", err)
	}
	stateDir := h.cfg.String("state_dir", config.DefaultStateDir)
	built, err := returner.New(name, returner.Options{
		StateDir: stateDir,
		// No sender name. This read `id`, which no hub setting declares
		// and which could never hold anything: the Salt shim renames
		// `id` to `node_id` as the file is loaded, so the key is gone
		// before anything reads it (DIVERGENCE 5.593). A hub has no
		// identity of its own to give a returner, and the empty name is
		// what every hub has always sent: syslog names the host from
		// os.Hostname, and the webhook sends no X-Halostat-Node header.
		NodeID:  "",
		Timeout: h.cfg.Duration("returner_timeout", 30*time.Second),
		Log: func(level, msg string, kv ...any) {
			if level == "warn" {
				h.log.Warn(msg, kv...)
				return
			}
			h.log.Info(msg, kv...)
		},

		Path:      h.cfg.String("returner_file", ""),
		MaxBytes:  h.cfg.Int("returner_file_max_size", 0),
		KeepFiles: int(h.cfg.Int("returner_file_keep", 5)),

		SyslogAddress:  h.cfg.String("returner_syslog_address", ""),
		SyslogNetwork:  h.cfg.String("returner_syslog_network", "tcp"),
		SyslogTag:      h.cfg.String("returner_syslog_tag", "halostat"),
		SyslogFacility: h.cfg.String("returner_syslog_facility", "daemon"),
		SyslogTLS:      h.cfg.Bool("returner_syslog_tls", false),
		SyslogCAFile:   h.cfg.String("returner_syslog_ca_file", ""),

		URL:         h.cfg.String("returner_webhook_url", ""),
		CAFile:      h.cfg.String("returner_webhook_ca_file", ""),
		Secret:      hubReturnerSecret(h),
		Hash:        h.cfg.String("returner_webhook_hash", "sha256"),
		MaxAttempts: int(h.cfg.Int("returner_webhook_attempts", 5)),
		SpoolDir:    filepath.Join(stateDir, "event-return-spool"),
		SpoolMax:    h.cfg.Int("returner_spool_max_size", 256<<20),

		SMTPAddress:  h.cfg.String("returner_smtp_address", ""),
		SMTPFrom:     h.cfg.String("returner_smtp_from", ""),
		SMTPTo:       splitList(h.cfg.String("returner_smtp_to", "")),
		SMTPSubject:  h.cfg.String("returner_smtp_subject", ""),
		SMTPUsername: h.cfg.String("returner_smtp_username", ""),
		SMTPPassword: h.cfg.String("returner_smtp_password", ""),
		SMTPTLS:      h.cfg.Bool("returner_smtp_tls", true),
	})
	if err != nil {
		cli.Fatalf("event_return: %v", err)
	}
	return &hub.EventReturn{
		Server:     server,
		Returner:   built,
		Tags:       splitList(h.cfg.String("event_return_tags", "")),
		OffsetFile: filepath.Join(stateDir, "event-return.offset"),
		From:       h.cfg.String("event_return_from", ""),
		Batch:      int(h.cfg.Int("event_return_batch", 200)),
	}
}

// hubReturnerSecret reads the webhook signing secret, preferring the
// file: a secret in the configuration is a secret in whatever
// distributes the configuration.
func hubReturnerSecret(h *hubContext) string {
	if path := h.cfg.String("returner_webhook_secret_file", ""); path != "" {
		secret, err := config.ReadSecretFile(path)
		if err != nil {
			cli.Fatalf("event_return: %v", err)
		}
		return secret
	}
	return h.cfg.String("returner_webhook_secret", "")
}

// splitList reads a comma-separated setting.
func splitList(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// fetchInterval is how often the fetching backends are refreshed.
//
// The shorter of the two configured intervals, because they share one
// ticker: two tickers rebuilding the same search path would race to
// publish it, and the loser's view would win at random.
func fetchInterval(h *hubContext) time.Duration {
	git := h.cfg.Duration("gitfs_update_interval", 5*time.Minute)
	s3 := h.cfg.Duration("s3_update_interval", 5*time.Minute)
	switch {
	case git <= 0:
		return s3
	case s3 <= 0:
		return git
	case s3 < git:
		return s3
	}
	return git
}

// caCurve names a CA's key for a log line: "ECDSA P-384".
func caCurve(ca *pki.CA) string {
	if k, ok := ca.Key.Public().(*ecdsa.PublicKey); ok {
		return "ECDSA " + k.Curve.Params().Name
	}
	return fmt.Sprintf("%T", ca.Key.Public())
}

// refuseAP256Estate stops `serve` when this process refuses P-256
// certificates -- GODEBUG tlsauth=no256ecc, this binary's default
// (DIVERGENCE 5.804.10) -- and the hub's enrollment CA bundle or its
// serving certificate is P-256. Such a hub would verify no node and no
// operator, and present a chain it cannot sign for, so it would run and
// answer nobody; the rotation that takes an estate off a P-256 CA (SPEC
// 7.5) needs its nodes connected. The error says to start the hub with
// GODEBUG=tlsauth=all until then.
func refuseAP256Estate(files pki.Files) {
	cas, err := files.ReadCAs(pki.CACertFile)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if err := tlsauth.RefusedP256("this hub's enrollment CA bundle, "+files.Path(pki.CACertFile)+",", cas...); err != nil {
		cli.Fatalf("%v", err)
	}
	if !files.Exists(pki.HubCertFile) {
		return
	}
	serving, err := files.ReadCert(pki.HubCertFile)
	if err != nil {
		return // servingCertificate replaces one it cannot read
	}
	if err := tlsauth.RefusedP256("this hub's serving certificate, "+files.Path(pki.HubCertFile)+",", serving); err != nil {
		cli.Fatalf("%v", err)
	}
}

// warnOfP256Nodes names the accepted nodes whose current certificate is
// P-256, when this process refuses P-256 certificates. Each is refused
// from now on -- its client sends no certificate, so the hub sees an
// anonymous connection -- and cannot renew onto P-384, since renewing
// needs the certificate it holds (5.804.10). Said once at start: nothing
// else in a running hub would.
func warnOfP256Nodes(store *keystore.Store, logger *hlog.Logger) {
	if !tlsauth.RefusesP256() {
		return
	}
	records, err := store.List()
	if err != nil {
		return
	}
	var nodes []string
	for _, rec := range records {
		if rec.State != keystore.Accepted || rec.Cert == "" {
			continue
		}
		if cert, err := pki.DecodeCert([]byte(rec.Cert)); err == nil && tlsauth.IsP256(cert) {
			nodes = append(nodes, rec.NodeID)
		}
	}
	if len(nodes) == 0 {
		return
	}
	named := nodes
	if len(named) > 20 {
		named = named[:20]
	}
	logger.Warn("these nodes hold a P-256 certificate, which this hub refuses under GODEBUG "+
		"tlsauth=no256ecc, its default; renew each with the hub started under GODEBUG=tlsauth=all "+
		"(`halostat-node renew --force`), then start the hub without it",
		"count", len(nodes), "nodes", strings.Join(named, ","))
}

// nodeCacheDir is where the hub keeps what its nodes reported
// (hub.NodeCache): cache_dir/nodes.
//
// One function because two paths named it and disagreed. serve wrote the
// cache under cache_dir, and `halostat-hub ssh --roster cache`, which lists
// "the nodes the hub has heard of", read it under state_dir -- a
// directory nothing wrote, so on every install whose two directories
// differ, which is every default one, the roster was empty, and it made
// that empty directory as it looked (DIVERGENCE 5.794).
func nodeCacheDir(cfg *config.Config) string {
	return filepath.Join(cfg.String("cache_dir", config.DefaultCacheDir), "nodes")
}

// servedRoots is file_roots as this hub serves them: refused if they hold
// the hub's own files, with the symlink policy and SPEC 13.5's two hiding
// settings applied.
//
// One function for every path that reads the tree. `halostat-hub ssh` built
// its own from file_roots alone, so an agentless state run sent every
// target the files file_ignore_glob and file_ignore_regex hide from every
// node -- `.git`, a secret beside a state -- and followed symlinks serve
// refuses (finding 23 of the 2026-12-10 audit, DIVERGENCE 5.927).
func servedRoots(h *hubContext, roots map[string][]string) (*fileserver.Roots, error) {
	if err := checkRootsAreNotTheHubsOwn(h, roots); err != nil {
		return nil, err
	}
	files := fileserver.NewRoots(roots)
	files.FollowSymlinks = h.cfg.Bool("fileserver_follow_symlinks", false)
	files.IgnoreGlobs = h.cfg.StringSlice("file_ignore_glob")
	if err := files.SetIgnoreRegexes(h.cfg.StringSlice("file_ignore_regex")); err != nil {
		return nil, err
	}
	return files, nil
}
