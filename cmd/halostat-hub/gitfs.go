package main

import (
	"context"
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/gitfs"
	"github.com/halostat/halostat/internal/s3fs"
	"github.com/halostat/halostat/internal/value"
)

// gitBackend builds the git file server backend of SPEC 13.3, or nil
// when `fileserver_backend` does not name it.
//
// Checked at startup: a remote with an unusable URL, an unknown ref
// type, or signature verification with no keyring stops the hub here,
// where the operator who wrote it is looking.
func (h *hubContext) gitBackend() *gitfs.Backend {
	if !namesBackend(h.cfg, "git") && !namesBackend(h.cfg, "gitfs") {
		return nil
	}
	remotes := gitRemotes(h)
	if len(remotes) == 0 {
		cli.Fatalf("fileserver_backend names git and gitfs_remotes is empty")
	}
	cache := h.cfg.String("gitfs_cache_dir", "")
	if cache == "" {
		cache = filepath.Join(h.cfg.String("cache_dir", config.DefaultCacheDir), "gitfs")
	}
	backend, err := gitfs.New(gitfs.Options{
		Remotes:          remotes,
		CacheDir:         cache,
		Base:             h.cfg.String("gitfs_base", "main"),
		RefTypes:         splitList(h.cfg.String("gitfs_ref_types", "branches")),
		AllowEnvs:        h.cfg.StringSlice("gitfs_env_allowlist"),
		DenyEnvs:         h.cfg.StringSlice("gitfs_env_denylist"),
		VerifySignatures: h.cfg.Bool("gitfs_verify_signatures", false),
		Keyring:          h.cfg.String("gitfs_keyring", ""),
		Timeout:          h.cfg.Duration("gitfs_timeout", 5*time.Minute),
		Log: func(level, msg string, kv ...any) {
			if level == "warn" || level == "error" {
				h.log.Warn(msg, kv...)
				return
			}
			h.log.Info(msg, kv...)
		},
	})
	if err != nil {
		cli.Fatalf("gitfs: %v", err)
	}
	return backend
}

// namesBackend reports whether `fileserver_backend` lists one.
func namesBackend(cfg *config.Config, name string) bool {
	for _, b := range cfg.StringSlice("fileserver_backend") {
		if strings.TrimSpace(b) == name {
			return true
		}
	}
	return false
}

// gitRemotes reads `gitfs_remotes`, which is a list of URLs or of
// mappings with per-remote overrides.
//
// Both shapes, because SPEC 13.3 asks for per-remote configuration and
// most estates have one repository and want to write one line.
func gitRemotes(h *hubContext) []gitfs.Remote {
	raw, ok := h.cfg.Get("gitfs_remotes")
	if !ok || raw == nil {
		return nil
	}
	list, isList := raw.([]any)
	if !isList {
		cli.Fatalf("`gitfs_remotes` is a list of repositories, not %s", value.TypeName(raw))
	}
	defaultRoot := h.cfg.String("gitfs_root", "")

	var out []gitfs.Remote
	for _, item := range list {
		switch v := item.(type) {
		case string:
			out = append(out, gitfs.Remote{URL: v, Root: defaultRoot})
		case *value.Map:
			remote := gitfs.Remote{Root: defaultRoot}
			for _, e := range v.Entries() {
				key := value.KeyString(e.Key)
				switch key {
				case "url":
					remote.URL = value.KeyString(e.Val)
				case "name":
					remote.Name = value.KeyString(e.Val)
				case "root":
					remote.Root = value.KeyString(e.Val)
				case "base":
					remote.Base = value.KeyString(e.Val)
				case "ref_types":
					remote.RefTypes = stringsFrom(e.Val)
				case "insecure":
					remote.Insecure = value.Truthy(e.Val)
				default:
					// A misspelt per-remote key is a setting that does
					// nothing, which is what this project's whole
					// configuration handling exists to prevent.
					cli.Fatalf("`gitfs_remotes`: %q is not a per-remote setting; "+
						"use url, name, root, base, ref_types, or insecure", key)
				}
			}
			out = append(out, remote)
		default:
			cli.Fatalf("`gitfs_remotes`: a repository is a URL or a mapping, not %s",
				value.TypeName(item))
		}
	}
	return out
}

func stringsFrom(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, item := range t {
			if s := value.KeyString(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// fetchingBackends are the file server backends that go and get
// something, as against `roots`, which reads the filesystem.
type fetchingBackends struct {
	git *gitfs.Backend
	s3  *s3fs.Backend
	// local is the configured `file_roots`, captured once. They go
	// first in the search path.
	local map[string][]string
	files *fileserver.Roots
	// observeGit reports how long a git fetch took and what it refused,
	// for the hub's registry. Nil on a hub with metrics turned off.
	observeGit func(took time.Duration, refusals map[string]int)
}

func (f *fetchingBackends) any() bool { return f != nil && (f.git != nil || f.s3 != nil) }

// update fetches every backend and rebuilds the file server's search
// path.
//
// Rebuilt wholesale rather than added to, because a branch or a prefix
// that has gone away must stop being served: an update that only added
// would keep serving an environment nobody has any more.
//
// The configured `file_roots` go first, so a local directory still
// shadows a fetched tree for the same path — the order
// `fileserver_backend` lists them in and the order an operator expects.
func (f *fetchingBackends) update(ctx context.Context) error {
	if f == nil || f.files == nil {
		return nil
	}
	var problems []string
	if f.git != nil {
		started := time.Now()
		err := f.git.Update(ctx)
		if f.observeGit != nil {
			// Timed whether or not it worked, and the refusals counted
			// either way: a remote that is getting slower until it
			// times out is the failure worth seeing before it happens,
			// and a ref refused for an untrusted signature was a log
			// line and nothing an alert could watch.
			f.observeGit(time.Since(started), f.git.Refusals())
		}
		if err != nil {
			problems = append(problems, "git: "+err.Error())
		}
	}
	if f.s3 != nil {
		if err := f.s3.Update(ctx); err != nil {
			problems = append(problems, "s3: "+err.Error())
		}
	}

	combined := make(map[string][]string, len(f.local))
	for env, dirs := range f.local {
		combined[env] = append([]string(nil), dirs...)
	}
	if f.git != nil {
		for env, dirs := range f.git.Roots() {
			combined[env] = append(combined[env], dirs...)
		}
	}
	if f.s3 != nil {
		for env, dirs := range f.s3.Roots() {
			combined[env] = append(combined[env], dirs...)
		}
	}
	f.files.SetDirs(combined)

	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// describe is what `fileserver.update` answers with.
func (f *fetchingBackends) describe() map[string]any {
	out := map[string]any{}
	if f.git != nil {
		out["git"] = f.git.Describe()
	}
	if f.s3 != nil {
		out["s3"] = f.s3.Describe()
	}
	envs := map[string]bool{}
	for env := range f.files.SnapshotDirs() {
		envs[env] = true
	}
	list := make([]string, 0, len(envs))
	for env := range envs {
		list = append(list, env)
	}
	sort.Strings(list)
	out["environments"] = list
	return out
}
