package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/extension"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/metrics"
)

// The hub's half of SPEC 24.
//
// The node has had this since the extension model landed; the hub has
// not, and the eight `extension_*` settings it already accepted did
// nothing on it. That mattered once external pillar existed: pillar
// compiles on the hub, so a `pillar`-kind extension has nowhere else to
// run.
//
// Same store, same verification, same pins as the node, because an
// extension that is trusted differently depending on which program
// loads it is an extension whose trust nobody can state. What differs is
// where it comes from: a node fetches `_ext/` from the hub, and the hub
// reads its own file roots.

// openExtensions loads the signed extensions in the hub's cache.
//
// Failures are warnings rather than a stopped hub, with one exception
// the caller enforces: an `ext_pillar` entry naming an extension that
// did not load is fatal, because a hub that serves pillar without the
// source that holds the secrets is the partial pillar SPEC 12.7 refuses.
func (h *hubContext) openExtensions() *extension.Runtime {
	if _, err := h.confineExtensions(); err != nil {
		h.log.Warn("no extension is started", "error", err.Error())
		return &extension.Runtime{}
	}
	store := &extension.Store{
		Dir:     h.extensionDir(),
		Options: h.extensionLoadOptions(),
		Pins:    h.extensionPins(),
	}
	installed, err := store.Load()
	if err != nil {
		h.log.Warn("the extension cache could not be read",
			"dir", store.Dir, "error", err.Error())
		return &extension.Runtime{}
	}
	usable, problems := store.Usable(installed)
	for _, problem := range problems {
		h.log.Warn("an extension was refused", "error", problem.Error())
	}

	runtime := &extension.Runtime{
		// Outside the cache, deliberately. The cache holds bundles
		// verified on every load, and a writable directory inside one
		// is a file the manifest does not list.
		WorkDirFor: func(name string) string {
			return filepath.Join(h.extensionWorkDir(), name)
		},
		RunAs:      h.cfg.String("extension_user", ""),
		RunAsGroup: h.cfg.String("extension_group", ""),
		Timeout:    h.cfg.Duration("extension_timeout", 60*time.Second),
		PoolSize:   int(h.cfg.Int("extension_pool_size", 4)),
		Log: func(name, level, message string) {
			if level == "warn" || level == "error" {
				h.log.Warn("extension", "extension", name, "message", message)
				return
			}
			h.log.Info("extension", "extension", name, "message", message)
		},
		Event: func(name, tag string, data json.RawMessage) {
			h.log.Info("extension event", "extension", name, "tag", tag, "data", string(data))
		},
	}
	for _, bundle := range usable {
		if err := runtime.Add(bundle); err != nil {
			h.log.Warn("an extension could not be registered",
				"extension", bundle.Manifest.Name, "error", err.Error())
			continue
		}
		h.log.Info("extension loaded",
			"extension", bundle.Manifest.Name,
			"version", bundle.Manifest.Version,
			"kind", bundle.Manifest.Kind)
	}
	return runtime
}

// warmExtension starts one process so the handshake happens and the
// extension's declared signatures are known.
//
// Done at startup rather than at the first pillar request: a bundle
// whose executable will not run on this platform is a thing to learn
// when the hub starts, not when the first node asks for its secrets.
func (h *hubContext) warmExtension(loaded *extension.Loaded) error {
	ctx, cancel := context.WithTimeout(context.Background(),
		h.cfg.Duration("extension_timeout", 60*time.Second))
	defer cancel()
	return loaded.Start(ctx)
}

// extensionDir is the verified bundle cache.
func (h *hubContext) extensionDir() string {
	if dir := h.cfg.String("extension_dir", ""); dir != "" {
		return dir
	}
	if root := h.confinedRoot(); root != "" {
		return filepath.Join(root, "bundles")
	}
	return filepath.Join(h.cfg.String("state_dir", config.DefaultStateDir), "ext")
}

// extensionWorkDir is where extensions may write, which is never inside
// the cache they are verified from.
func (h *hubContext) extensionWorkDir() string {
	if root := h.confinedRoot(); root != "" {
		return filepath.Join(root, "work")
	}
	return filepath.Join(h.cfg.String("state_dir", config.DefaultStateDir), "ext-work")
}

// confinedRoot is where extensions live when they run as extension_user,
// or "" when they run as the hub: state_dir is the hub's alone, 0700, and
// that account could not reach anything in it (DIVERGENCE 5.862).
func (h *hubContext) confinedRoot() string {
	if h.cfg.String("extension_user", "") == "" {
		return ""
	}
	return extension.ConfinedRoot(h.cfg.String("state_dir", config.DefaultStateDir))
}

// confineExtensions readies the account extensions run as, or answers why
// none can: nil, nil when extension_user is unset.
func (h *hubContext) confineExtensions() (*extension.Account, error) {
	return extension.Confine(h.cfg.String("extension_user", ""), h.cfg.String("extension_group", ""),
		h.extensionDir(), h.extensionWorkDir())
}

func (h *hubContext) extensionLoadOptions() extension.LoadOptions {
	// A line that does not parse is skipped with a warning, never
	// fatal: this runs at startup, and a hub that would not start over
	// a typo in its own configuration is one that cannot be sent the
	// highstate that corrects it. Skipping fails closed, because nothing
	// the skipped key signed verifies against the keys left
	// (extension.ParseTrustKeys, DIVERGENCE 5.791 and 5.792).
	keys, skipped := extension.ParseTrustKeys(h.cfg.StringSlice("extension_trust_keys"))
	for _, err := range skipped {
		h.log.Warn("an extension trust key was skipped",
			"setting", "extension_trust_keys", "error", err.Error())
	}
	h.trustSkipped.With("extension_trust_keys").Set(float64(len(skipped)))
	return extension.LoadOptions{
		TrustKeys:        keys,
		RequireSignature: h.cfg.Bool("extension_require_signature", true),
	}
}

// extensionPins reads `extension_pins`, a mapping of name to version
// and root.
func (h *hubContext) extensionPins() map[string]extension.Pin {
	raw, _ := h.cfg.Get("extension_pins")
	pins, err := extension.ParsePins(raw)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	return pins
}

// rootsSource serves `_ext/` out of the hub's own file roots.
//
// A node reaches the file server over the wire; the hub is the file
// server, so it reads the roots directly. The bundle is verified and
// pinned exactly as a node's is — being the source of a file is not a
// reason to trust it, and a hub whose tree has been written to by
// something else is precisely the case the signature is for.
type rootsSource struct {
	roots *fileserver.Roots
	env   string
}

func (s *rootsSource) List(prefix string) ([]extension.SourceFile, error) {
	paths, err := s.roots.List(s.env)
	if err != nil {
		return nil, err
	}
	var out []extension.SourceFile
	for _, p := range paths {
		if !strings.HasPrefix(p, prefix) {
			continue
		}
		// The digest only decides whether a file the cache already
		// holds needs fetching again; the signature is what decides
		// whether it may run. Reading the file to hash it is what the
		// wire protocol's manifest saves a node, and a hub reading its
		// own disk does not need saving.
		_, digest, err := s.roots.Read(s.env, p)
		if err != nil {
			return nil, err
		}
		out = append(out, extension.SourceFile{Path: p, Digest: digest})
	}
	return out, nil
}

func (s *rootsSource) Fetch(path string) ([]byte, error) {
	body, _, err := s.roots.Read(s.env, path)
	return body, err
}

// syncExtensions fetches what the tree offers into the cache.
//
// SPEC 24.5's distinction holds here as on a node: this fetches and
// does not load. What the hub runs does not change until it is
// restarted, so an extension published into the tree cannot change a
// running hub's behaviour.
func (h *hubContext) syncExtensions(roots *fileserver.Roots, env string) (extension.Report, error) {
	if roots == nil {
		return extension.Report{}, nil
	}
	// Made here rather than assumed. `make install` creates state_dir,
	// but a hub can reasonably be told to fetch its extensions before
	// it has ever served -- and the failure without this is a staging
	// error naming a directory two levels above the one the operator
	// configured.
	dir := h.extensionDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return extension.Report{}, err
	}
	acct, err := h.confineExtensions()
	if err != nil {
		return extension.Report{}, err
	}
	syncer := &extension.Syncer{
		Source:  &rootsSource{roots: roots, env: env},
		Dir:     dir,
		Options: h.extensionLoadOptions(),
		Pins:    h.extensionPins(),
		Share:   acct,
	}
	return syncer.Sync()
}

// declareTrustKeysSkipped registers halostat_hub_trust_keys_skipped and
// exports it at 0, so that `> 0` is the whole alert and a hub that has
// skipped nothing still has the series.
//
// A gauge, set each time the setting is read, because it describes the
// configuration and not events: the node's family of the same shape
// says why (newNodeMetrics). Labelled by setting although the hub reads
// one such list today, so that the node's and the hub's families are
// queried the same way.
func (h *hubContext) declareTrustKeysSkipped(registry *metrics.Registry) {
	h.trustSkipped = registry.Gauge("halostat_hub_trust_keys_skipped",
		"Lines of a trusted-key setting that are not a usable key and were skipped, by setting.", "setting")
	h.trustSkipped.With("extension_trust_keys").Set(0)
}
