package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/edlitmus/halite/internal/account"
	"github.com/edlitmus/halite/internal/api"
	"github.com/edlitmus/halite/internal/apitoken"
	"github.com/edlitmus/halite/internal/builtin"
	"github.com/edlitmus/halite/internal/certreload"
	"github.com/edlitmus/halite/internal/cli"
	"github.com/edlitmus/halite/internal/config"
	hlog "github.com/edlitmus/halite/internal/log"
	"github.com/edlitmus/halite/internal/metrics"
	"github.com/edlitmus/halite/internal/pki"
	"github.com/edlitmus/halite/internal/policy"
	"github.com/edlitmus/halite/internal/redact"
	"github.com/edlitmus/halite/internal/tlsauth"
	"github.com/edlitmus/halite/internal/transport"
	"github.com/edlitmus/halite/internal/version"
	"github.com/edlitmus/halite/internal/yaml"
)

// service is what `serve` assembles.
type service struct {
	cfg  *config.Config
	log  *hlog.Logger
	root string
	// secrets is the redactor every record this service writes passes
	// through. See setup.
	secrets *redact.Set
}

// runServe starts the HTTP API of SPEC section 22.
func runServe(args *cli.Args) int {
	// Until the API is serving, a fatal error is a fault in its
	// configuration, its certificates or its state directory, and exits
	// cli.ExitConfig, which the unit's RestartPreventExitStatus= stops
	// on. The one start-up failure a restart can fix, a listener whose
	// address is not there yet, says so below and exits 1, which the unit
	// restarts. Both used to exit 1, and the unit stopped on 1, so an API
	// whose listen address came up late at boot stayed down. DIVERGENCE
	// 5.289, the mirror of the hub's 5.287.
	//
	// Nothing in this phase talks to the network: the hub is not asked
	// anything until a request needs it, OIDC discovery waits for the
	// first login, and the LDAP directory for the first bind. So a hub,
	// an identity provider or a directory that is down at boot is not a
	// start-up failure at all, and none of them is classified here.
	startupOver := cli.ConfigFaults()
	s := setup(args)

	tokens, err := apitoken.Open(
		filepath.Join(s.cfg.String("state_dir", config.DefaultStateDir), "tokens"))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	// Tokens issued before the digest index existed have no entry in it,
	// and Redeem looks nowhere else. Here and not in Open, because this is
	// the account the entries must belong to (Store.Reindex).
	if n, err := tokens.Reindex(); err != nil {
		cli.Fatalf("indexing the token store: %v", err)
	} else if n > 0 {
		s.log.Info("indexed tokens issued before the digest index", "tokens", n)
	}

	accounts := accountSource(s, args)
	policies := policySource(s, args)
	hub, err := hubClient(s, args)
	if err != nil {
		cli.Fatalf("%v", err)
	}

	hooks := loadHooks(s)
	hookSet := api.NewHooks(hooks)
	if path := s.cfg.String("hook_client_revoked", ""); path != "" {
		revoked, err := api.OpenRevokedSenders(path)
		if err != nil {
			cli.Fatalf("%v", err)
		}
		hookSet.Revoked = revoked
	}
	hookSet.Started = time.Now()

	server := &api.Server{
		Accounts:      accounts,
		Hooks:         hookSet,
		Tokens:        tokens,
		PolicySource:  policies,
		Hub:           hub,
		Signatures:    builtin.New().Exec.Signatures(),
		Log:           s.log,
		MaxBody:       s.cfg.Int("max_body", 64<<20),
		TokenLifetime: s.cfg.Duration("token_lifetime", 12*time.Hour),
		TokenIdle:     s.cfg.Duration("token_idle", 4*time.Hour),
		Metrics:       metricsRegistry(s.cfg),
		OIDC:          s.oidcProvider(),
		LDAP:          s.ldapClient(),
	}
	certs := servingCertificate(s, args)
	addr := args.Flag("listen", s.cfg.String("listen", ":4511"))
	ln, err := api.Listen(addr, certs, hookClientCA(s, hooks))
	if err != nil {
		if cli.ListenMayRecover(err) {
			cli.Exitf(1, "%v", err)
		}
		cli.Fatalf("%v", err)
	}

	// The file as read at start, for the two startup lines below; the
	// server reads it again on each change.
	atStart, _ := accounts.Current()
	if locked := atStart.LockedOut(); len(locked) > 0 {
		// Before the first login rather than at it: these accounts are
		// configured with a TOTP this build cannot check, so they are
		// refused however correct the password is.
		s.log.Warn("these accounts require a second factor this build cannot check "+
			"and cannot log in; TOTP is HMAC-SHA-1 and this process is in FIPS mode (SPEC 27.4)",
			"accounts", locked)
	}

	s.log.Info("api listening",
		"address", ln.Addr().String(),
		"version", version.String(),
		"accounts", len(atStart.Names()),
		"hooks", len(hooks),
		"hub", hub.HubURL,
		"tokens", tokens.Dir())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Expired tokens are pruned on an interval rather than at every
	// read: the store is small, and a login should not pay for the
	// housekeeping of every token ever issued.
	go pruneTokens(ctx, s, tokens)

	// From here a failure is the running API's, and a restart is the
	// right answer to it: the `return 1` below, which the unit used to
	// stop on.
	startupOver()
	srv := server.Serve(ln)
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		s.log.Error("the api stopped", "error", err.Error())
		return 1
	}
	s.log.Info("the api stopped")
	return 0
}

// setup reads the configuration and opens the log.
func setup(args *cli.Args) *service {
	root := args.Flag("root", config.DefaultRoot)
	cfg, err := config.Load(config.API, config.LoadOptions{
		Path:         args.Flag("config", ""),
		Root:         root,
		AllowMissing: true,
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}
	for _, w := range cfg.Warnings {
		fmt.Fprintln(os.Stderr, w)
	}

	// SPEC 26.1's redactor, which this service went without: its logger
	// was built with none and its fatal messages were not scrubbed, so
	// the guarantee the hub and the node give -- a log line added later
	// cannot print a configured secret, because the sink removes it --
	// did not hold for the service that holds the directory's bind
	// password, the identity provider's client secret and every
	// webhook's shared secret. Seeded here with the settings whose names
	// say they are secret; the `_file` forms and the hooks' secrets are
	// added where they are read, since only the reader knows the value.
	secrets := redact.New()
	cli.Redact = secrets.Scrub
	for _, v := range cfg.SecretValues() {
		secrets.AddTree(v)
	}

	// The same function the hub and the node build theirs with. This
	// one used to be its own copy, reading `log_fmt` -- not a setting --
	// and opening no file, so `log_format` and `log_file` in api.yaml
	// did nothing.
	logger, err := hlog.FromConfig(cfg, hlog.Overrides{
		Level:  args.Flag("log-level", ""),
		Format: args.Flag("log-fmt", ""),
	}, "api", secrets)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	// A setting that parses and does nothing is indistinguishable from
	// one that works, until the thing it was meant to change does not
	// change. SPEC 4.1 accepts the key; saying so is what stops
	// acceptance reading as agreement.
	for _, w := range cfg.InertWarnings() {
		logger.Warn("this setting is accepted and does nothing",
			"setting", w.Setting, "effect", w.Effect, "section", w.Section)
	}

	return &service{cfg: cfg, log: logger, root: root, secrets: secrets}
}

// loadHooks reads the webhook ingress of SPEC 22.2.
func loadHooks(s *service) []*api.Hook {
	// Named literally rather than through a helper, so the
	// declared-and-unread audit can see that something reads it: a key
	// nothing reads is a promise the configuration file makes and the
	// program does not keep.
	rawHooks, _ := s.cfg.Get("hooks")
	hooks, err := api.ParseHooks(rawHooks)
	if err != nil {
		// A hook configuration that will not parse stops the service
		// rather than starting one that serves some of the hooks and
		// 404s the rest.
		cli.Fatalf("%v", err)
	}
	// A hook's secret may come from a file, so it is known only now.
	for _, h := range hooks {
		s.secrets.Add(h.Secret)
	}
	return hooks
}

// loadAccounts reads the local account file of SPEC 23.2.
//
// An absent file is an empty set rather than an error: an estate on
// OIDC alone has none, and refusing to start without one would make the
// break-glass path mandatory.
func loadAccounts(s *service, args *cli.Args) *account.File {
	path := args.Flag("accounts", s.cfg.String("accounts", filepath.Join(s.root, "accounts.yaml")))
	raw, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		s.log.Warn("no local account file; this service authenticates nobody locally", "path", path)
		return &account.File{Path: path, Accounts: map[string]*account.Account{}}
	}
	if err != nil {
		cli.Fatalf("%v", err)
	}
	f, err := account.Load(raw, path)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	return f
}

// accountSource is the local account file for a running service: read
// now, so that a bad file stops the start as it always has, and read
// again whenever it changes, so that removing or disabling a person
// takes effect without a restart (DIVERGENCE 5.842). loadAccounts is
// the one-shot read the account commands use.
func accountSource(s *service, args *cli.Args) *account.Source {
	path := args.Flag("accounts", s.cfg.String("accounts", filepath.Join(s.root, "accounts.yaml")))
	src, err := account.OpenSource(path)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if f, _ := src.Current(); len(f.Accounts) == 0 {
		if _, err := os.Stat(src.Path()); errors.Is(err, os.ErrNotExist) {
			s.log.Warn("no local account file; this service authenticates nobody locally until one is written",
				"path", path)
		}
	}
	return src
}

// policySource reads the RBAC of SPEC 23.5, and reads it again when it
// changes (DIVERGENCE 5.979): an edit to policy.yaml reaches the next
// request and the next login without a restart. A file that does not
// load at start still stops the service; one that stops loading later
// makes it authorize nothing until it is fixed, and says so here.
func policySource(s *service, args *cli.Args) *policy.Source {
	path := args.Flag("policy", s.cfg.PathUnderRoot("policy", "policy.yaml"))
	// The catalog the hub judges a wildcard by. The API authorizes the
	// operator before it forwards under its own certificate, and without
	// this it never knew which functions run arbitrary code:
	// `functions: ['*']` passed `cmd.run` here, which reached the node
	// whenever the API's own role named it. DIVERGENCE 5.564.
	registries := builtin.New()
	started := false
	source, err := policy.OpenSource(path, policy.SourceOptions{
		Prepare: func(p *policy.Policy) {
			p.UseCatalog(registries.Exec.Signatures(), registries.States.Signatures())
		},
		Report: func(warnings []yaml.Warning, err error) {
			for _, w := range warnings {
				s.log.Warn(w.String(), "component", "policy")
			}
			switch {
			case err != nil && started:
				s.log.Error("the policy file no longer loads; nothing is authorized until it is fixed",
					"path", path, "error", err.Error())
			case err == nil && started:
				s.log.Info("read the policy file again after a change", "path", path)
			}
		},
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}
	started = true
	if p, _ := source.Current(); p == nil {
		// Deny by default, and said out loud: a service that
		// authorized nothing without explaining why would look broken.
		s.log.Warn("no policy file; this service authorizes nothing until one is written", "path", path)
	}
	return source
}

// hubClient is this service's own identity on the control plane.
//
// Its own operator certificate, not the hub's key material: the API is
// a client, and the whole point of the separation is that compromising
// it yields one certificate bounded by one policy rather than the
// control plane itself.
// It returns its error rather than exiting, because `doctor` builds one
// too and a diagnostic that exits on the first thing it finds wrong
// reports nothing about everything else. `serve` still exits: it has
// nothing to do without a hub. DIVERGENCE 5.160.
func hubClient(s *service, args *cli.Args) (*transport.Client, error) {
	files, err := apiFiles(args, s.cfg)
	if err != nil {
		return nil, err
	}
	name := args.Flag("as", s.cfg.String("api_operator", "api"))

	certPath := args.Flag("cert", files.Path(pki.OperatorCertFile(name)))
	keyPath := args.Flag("key", files.Path("operator-"+name+".key"))
	// Read from disk again before every request (transport CertFiles),
	// not loaded once. An operator certificate has no renewal: it is
	// issued again with `keys operator create`, in place, and the API
	// went on presenting the one it started with until that expired --
	// 30 days by default -- and was refused by the hub from then on, so
	// re-issuing it also meant restarting the API. Now the next request
	// after a re-issue presents the new one, on a new connection.
	// DIVERGENCE 5.254 named this; 5.271 is the change. The old
	// certificate is not revoked by a re-issue, so a request in flight
	// across the change is not refused either.
	logInfo := func(msg string, kv ...any) {
		if s.log != nil {
			s.log.Info(msg, kv...)
		}
	}
	logWarn := func(msg string, kv ...any) {
		if s.log != nil {
			s.log.Warn(msg, kv...)
		}
	}
	certs, err := certreload.NewClient(certPath, keyPath, logInfo, logWarn)
	if err != nil {
		return nil, fmt.Errorf("this service has no usable operator certificate at %s; "+
			"`halite-hub keys operator create %s` makes one: %w", certPath, name, err)
	}
	// Read again when it changes, as the operator certificate is: a CA
	// rotation (SPEC 7.5) changes the hub's CA under a running API, and
	// the API's copy of ca.crt is replaced by whoever deploys it (5.787).
	cas, err := certreload.NewCAs(files.Path(pki.CACertFile), logInfo, logWarn)
	if err != nil {
		return nil, err
	}
	// Said here, not left to the handshake's `bad certificate`: this
	// binary refuses P-256 certificates by default (DIVERGENCE 5.804.10).
	if err := tlsauth.RefusedP256("the hub's CA bundle, "+files.Path(pki.CACertFile)+",", cas.Load()...); err != nil {
		return nil, err
	}
	if err := tlsauth.RefusedP256("the operator certificate "+certPath, certs.Load().Leaf); err != nil {
		return nil, err
	}

	address := args.Flag("hub", s.cfg.String("hub", ""))
	if address == "" {
		return nil, errors.New("this service has no hub; set `hub` in the configuration or pass --hub")
	}
	url := address
	if !strings.Contains(address, "://") {
		if !strings.Contains(address, ":") {
			url = fmt.Sprintf("https://%s:%d", address, transport.DefaultPort)
		} else {
			url = "https://" + address
		}
	}
	client := &transport.Client{
		HubURL:     url,
		CAs:        cas.Load(),
		CAFiles:    cas,
		CertFiles:  certs,
		ServerName: args.Flag("server-name", ""),
		Timeout:    30 * time.Second,
	}
	pqCerts, pqCAs, err := hubClientPQ(certPath, keyPath, files.Path(pki.PQCACertFile), logInfo, logWarn)
	if err != nil {
		logWarn("the ML-DSA-87 operator pair is not used, so P-384 is presented to the hub", "error", err.Error())
	} else if pqCerts != nil {
		client.PQCertFiles, client.PQCAFiles = pqCerts, pqCAs
	}
	return client, nil
}

// hubClientPQ is the ML-DSA-87 operator pair `keys operator create` writes
// beside the P-384 one, and the ML-DSA-87 CA, both read again when they
// change as the P-384 ones are. Without them the API could not reach a hub
// under GODEBUG=tlsauth=pq, which refuses every P-384 chain (DIVERGENCE
// 5.804.8).
//
// Optional, as an operator's and a node's pair are: (nil, nil, nil) when
// the pair is not there, and an error -- said, and P-384 used -- when it
// is there and cannot be. Not fatal, unlike a half-set `tls_cert_mldsa87`:
// that is a setting somebody wrote, and this is a file the API finds, and
// an API that refused to start over it would take down a working P-384
// service. Looked for at startup only: a pair that appears later is used
// after a restart, and one replaced in place is followed without one
// (DIVERGENCE 5.804.8). The CA is trusted only beside a pair, for the reason
// operatorPQPair gives: trusting it asks the hub for its ML-DSA-87 chain.
func hubClientPQ(certPath, keyPath, caPath string, info, warn func(string, ...any)) (*certreload.Reloader, *certreload.CAs, error) {
	if !strings.HasSuffix(certPath, ".crt") || !strings.HasSuffix(keyPath, ".key") {
		return nil, nil, nil
	}
	certPQ := pki.OperatorPQBase(strings.TrimSuffix(certPath, ".crt")) + ".crt"
	keyPQ := pki.OperatorPQBase(strings.TrimSuffix(keyPath, ".key")) + ".key"
	_, certErr := os.Stat(certPQ)
	_, keyErr := os.Stat(keyPQ)
	if errors.Is(certErr, fs.ErrNotExist) && errors.Is(keyErr, fs.ErrNotExist) {
		return nil, nil, nil
	}
	certs := certreload.NewClientPQ(certPQ, keyPQ, info, warn)
	cas, err := certreload.NewCAs(caPath, info, warn)
	if err != nil {
		return nil, nil, fmt.Errorf("the ML-DSA-87 CA the hub's chain is verified with: %w", err)
	}
	return certs, cas, nil
}

// servingCertificate is what the API presents to its own clients.
// servingCertificate loads the API's certificate and keeps serving it
// from disk: a certificate renewed in place, as a certificate state does,
// is presented from the next connection on, without a restart. It used to
// be loaded once here and served for the life of the process, the defect
// the node's metrics listener had (DIVERGENCE 5.248, 5.250). A certificate
// that cannot be used at startup is still fatal, as before.
// servingCertificate is the listener's GetCertificate: `tls_cert`, and
// beside it `tls_cert_mldsa87` when that is set, chosen per client by
// transport.ChooseLeaf. Without the second, a client under
// GODEBUG=tlsauth=pq could not use the API at all, since it refuses every
// P-384 chain (DIVERGENCE 5.804.7).
func servingCertificate(s *service, args *cli.Args) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	certPath := args.Flag("tls-cert", s.cfg.String("tls_cert", ""))
	keyPath := args.Flag("tls-key", s.cfg.String("tls_key", ""))
	if certPath == "" || keyPath == "" {
		cli.Fatalf("this service needs a serving certificate; set `tls_cert` and `tls_key`, " +
			"or pass --tls-cert and --tls-key")
	}
	certs, err := certreload.New(certPath, keyPath,
		func(msg string, kv ...any) { s.log.Info(msg, kv...) },
		func(msg string, kv ...any) { s.log.Warn(msg, kv...) })
	if err != nil {
		cli.Fatalf("%v", err)
	}
	// Under this binary's tlsauth=no256ecc a P-256 serving certificate
	// loads, the listener comes up, and every handshake then fails with
	// `certificate is not allowed by GODEBUG setting` (DIVERGENCE 5.804.11).
	if err := tlsauth.RefusedP256("the serving certificate "+certPath, certs.Load().Leaf); err != nil {
		cli.Fatalf("%v", err)
	}
	return transport.GetLeaf(certs, servingCertificatePQ(s))
}

// servingCertificatePQ is the ML-DSA-87 pair, or nil when none is set.
// Both settings or neither: one alone is a mistake, and serving P-384 only
// would hide it until a client under tlsauth=pq was refused.
func servingCertificatePQ(s *service) *certreload.Reloader {
	certPath := s.cfg.String("tls_cert_mldsa87", "")
	keyPath := s.cfg.String("tls_key_mldsa87", "")
	if certPath == "" && keyPath == "" {
		return nil
	}
	if certPath == "" || keyPath == "" {
		cli.Fatalf("`tls_cert_mldsa87` and `tls_key_mldsa87` go together; set both, or neither")
	}
	certs, err := certreload.NewPQ(certPath, keyPath,
		func(msg string, kv ...any) { s.log.Info(msg, kv...) },
		func(msg string, kv ...any) { s.log.Warn(msg, kv...) })
	if err != nil {
		cli.Fatalf("%v", err)
	}
	return certs
}

// pruneTokens drops expired records once they are past the retention
// an audit needs.
func pruneTokens(ctx context.Context, s *service, tokens *apitoken.Store) {
	keep := s.cfg.Duration("token_retention", 30*24*time.Hour)
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		if n, err := tokens.Prune(keep); err != nil {
			s.log.Warn("could not prune the token store", "error", err.Error())
		} else if n > 0 {
			s.log.Info("pruned expired tokens", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// metricsRegistry answers with a registry unless the operator turned
// metrics off. On by default, for the reason SPEC 26.2 gives: a
// backpressure design is auditable only if the counters are there
// before anyone needs them.
func metricsRegistry(cfg *config.Config) *metrics.Registry {
	if !cfg.Bool("metrics", true) {
		return nil
	}
	return metrics.NewRegistry()
}

// hookClientCA loads `hook_client_ca`, the CA bundle the senders to
// `auth: mtls` hooks are issued from, or returns nil when none is set.
//
// An mtls hook with no CA stops the service. It would load, and no
// delivery could ever reach it, which is the dead-or-open setting
// DIVERGENCE 5.327 refused mtls for in the first place.
//
// Read at startup. Rotating the CA is: add the new one to the bundle beside
// the old, restart, reissue the senders, then remove the old one and
// restart again. A sender's own certificate needs no change here when it
// is renewed, because only the issuer and the name are checked.
func hookClientCA(s *service, hooks []*api.Hook) *x509.CertPool {
	path := s.cfg.String("hook_client_ca", "")
	var mtls []string
	for _, h := range hooks {
		if h.Auth == "mtls" {
			mtls = append(mtls, h.Path)
		}
	}
	if path == "" {
		if len(mtls) > 0 {
			cli.Fatalf("hooks %v use `auth: mtls` and `hook_client_ca` is not set, so no delivery to them "+
				"could be verified; set it to the CA bundle their senders are issued from", mtls)
		}
		return nil
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		cli.Fatalf("hook_client_ca: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		cli.Fatalf("hook_client_ca: %s holds no PEM certificate", path)
	}
	return pool
}
