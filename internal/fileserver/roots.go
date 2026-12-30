// Package fileserver resolves halostat:// and salt:// paths against
// configured roots.
//
// Path containment is the security property this package exists to
// guarantee. Salt's CVE-2020-11652 was a directory traversal in exactly
// this code path, so every request resolves the path and confirms the
// result is inside the configured root *after* symlink resolution, and the
// property is covered by a test asserting that no input escapes. SPEC
// section 13.5.
package fileserver

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/halostat/halostat/internal/fnmatch"
	"github.com/halostat/halostat/internal/state"
	"github.com/halostat/halostat/internal/template"
)

// ErrOutsideRoot is returned when a requested path resolves outside every
// configured root.
var ErrOutsideRoot = errors.New("path resolves outside the configured root")

// Roots is a roots-backed file server: environment names to an ordered
// list of directories, searched in order with the first match winning.
type Roots struct {
	// Dirs maps an environment to its ordered search path.
	//
	// Read through `dirsFor`, never directly, because a backend that
	// fetches — gitfs — replaces it while handlers are serving.
	Dirs map[string][]string
	// mu guards Dirs. Zero-valued and unused by a file server whose
	// roots never change, which is every one that serves only `roots`.
	mu sync.RWMutex
	// FollowSymlinks permits a symlink inside a served tree to be
	// followed. A symlink pointing outside the root is refused whatever
	// this says.
	FollowSymlinks bool
	// IgnoreGlobs hides matching paths from listing and from fetching.
	IgnoreGlobs []string
	// IgnoreRegexes does the same with RE2 patterns, for the shapes a
	// glob cannot express. SPEC 13.5 requires both, and both apply to
	// every backend.
	IgnoreRegexes []*regexp.Regexp

	// folds caches, by root, whether the root's filesystem folds case;
	// see ignoredIn.
	folds sync.Map
}

// SetIgnoreRegexes compiles the patterns, reporting the one that is
// wrong rather than silently hiding nothing.
//
// A file server that quietly ignores a malformed hide rule serves the
// files it was told to hide, which is the failure that matters here.
func (r *Roots) SetIgnoreRegexes(patterns []string) error {
	var compiled []*regexp.Regexp
	for _, pattern := range patterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("file_ignore_regex %q: %w", pattern, err)
		}
		compiled = append(compiled, re)
	}
	r.IgnoreRegexes = compiled
	return nil
}

// NewRoots builds a file server over the given roots.
func NewRoots(dirs map[string][]string) *Roots {
	return &Roots{Dirs: dirs}
}

// Envs lists the environments, with the default first and the rest sorted,
// so that compilation order is stable.
func (r *Roots) Envs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.Dirs))
	for env := range r.Dirs {
		out = append(out, env)
	}
	sort.Strings(out)
	for i, e := range out {
		if e == "base" && i != 0 {
			out = append([]string{"base"}, append(out[:i:i], out[i+1:]...)...)
			break
		}
	}
	return out
}

// Resolve turns a relative path into an absolute one inside a root,
// searching the environment's directories in order.
//
// The returned path is guaranteed to be inside the root it was found in,
// with symlinks resolved.
func (r *Roots) Resolve(env, rel string) (string, error) {
	dirs, ok := r.dirsFor(env)
	if !ok {
		return "", fmt.Errorf("environment %q has no roots configured", env)
	}
	clean := path.Clean("/" + strings.ReplaceAll(rel, "\\", "/"))
	if r.ignored(clean) {
		return "", fs.ErrNotExist
	}

	var lastErr error = fs.ErrNotExist
	for _, dir := range dirs {
		full, err := containedPath(dir, clean, r.FollowSymlinks)
		if err != nil {
			if errors.Is(err, ErrOutsideRoot) {
				// A traversal attempt is reported rather than quietly
				// falling through to the next root.
				return "", err
			}
			lastErr = err
			continue
		}
		if _, err := os.Stat(full); err != nil {
			lastErr = err
			continue
		}
		if r.ignoredIn(dir, clean) {
			return "", fs.ErrNotExist
		}
		return full, nil
	}
	return "", lastErr
}

// realRoot is a configured root as an absolute path with a symlink
// resolved once.
//
// A root that is itself a symlink is ordinary: an estate that keeps its
// tree elsewhere and links it into the configuration root has one. Both
// serving a file and listing the tree have to resolve it, and they did
// not — containedPath resolved it and List did not, so a hub configured
// this way served any file asked for by name while reporting an empty
// tree. A node then compiled nothing and said no top file was found,
// which is true and says nothing about why.
func realRoot(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	return abs, nil
}

// containedPath joins a root and a cleaned relative path and confirms the
// result is inside the root after symlink resolution.
func containedPath(root, cleanRel string, followSymlinks bool) (string, error) {
	absRoot, err := realRoot(root)
	if err != nil {
		return "", err
	}

	joined := filepath.Join(absRoot, filepath.FromSlash(cleanRel))
	if !within(absRoot, joined) {
		return "", fmt.Errorf("%w: %s", ErrOutsideRoot, cleanRel)
	}

	// The lexical check above stops `../` traversal. This second check
	// stops a symlink inside the tree from pointing out of it, which the
	// lexical check cannot see.
	real, err := filepath.EvalSymlinks(joined)
	if err != nil {
		if os.IsNotExist(err) {
			// A path that does not exist yet cannot escape; the caller's
			// Stat reports the absence.
			return joined, nil
		}
		return "", err
	}
	if real != joined && !followSymlinks {
		// The path is a symlink and following is disabled.
		if !within(absRoot, real) {
			return "", fmt.Errorf("%w: %s", ErrOutsideRoot, cleanRel)
		}
		return "", fmt.Errorf("%s is a symlink and fileserver_follow_symlinks is false", cleanRel)
	}
	if !within(absRoot, real) {
		return "", fmt.Errorf("%w: %s resolves to %s", ErrOutsideRoot, cleanRel, real)
	}
	return joined, nil
}

// within reports whether p is root or is inside it, comparing whole path
// components so that /srv/salt-other is not treated as inside /srv/salt.
func within(root, p string) bool {
	if p == root {
		return true
	}
	return strings.HasPrefix(p, root+string(filepath.Separator))
}

// ignored is the one test of file_ignore_glob and file_ignore_regex, and
// both Resolve (serving) and List (listing) call it with the same
// relative path, so a file cannot be hidden from one and shown by the
// other. gitfs and s3fs trees are served through these same Roots, so
// it is their hide rule too.
//
// A glob is matched with Salt's fnmatch, against the path relative to
// the root -- which is what Salt's roots backend matches when it lists
// -- and, as halostat always has, against the base name, so `*.swp`
// written by somebody thinking of a name rather than a path still hides
// a nested one. DIVERGENCE 5.295.
//
// Salt's own serving path, find_file, matches the glob against the
// absolute path under the root instead, so a relative glob such as
// `secrets/*` hides a file from Salt's listing but not from a
// `cp.get_file` of it. That is a disagreement inside Salt, and it is
// deliberately not reproduced: matching the absolute path here would
// also make the cache directories gitfs and s3fs serve from part of
// what an operator's glob is matched against.
func (r *Roots) ignored(clean string) bool {
	rel := strings.TrimPrefix(clean, "/")
	for _, g := range r.IgnoreGlobs {
		if fnmatch.Match(g, rel) || fnmatch.Match(g, path.Base(clean)) {
			return true
		}
	}
	for _, re := range r.IgnoreRegexes {
		if re.MatchString(rel) {
			return true
		}
	}
	return false
}

// ignoredIn is ignored for a path under one root, folding case where the
// root's filesystem does.
//
// On a filesystem that folds case -- macOS's by default, Windows' -- the
// rules were matched against the name in the request, and `Secret.KEY`
// fetched the file `*.key` hid, while the listing, which reads names off
// the disk, agreed it was hidden. A node read what the operator had hidden
// by asking for it in other letters (finding 131 of the 2026-12-10 audit,
// DIVERGENCE 5.958). Folded there, in the listing as in the fetch, so the
// two still say the same thing; and only there, because on a filesystem
// that does not fold, `Secret.KEY` is another file that the rule does not
// name.
func (r *Roots) ignoredIn(dir, clean string) bool {
	if r.ignored(clean) {
		return true
	}
	if !r.rootFoldsCase(dir) {
		return false
	}
	folded := strings.ToLower(strings.TrimPrefix(clean, "/"))
	for _, g := range r.IgnoreGlobs {
		g = strings.ToLower(g)
		if fnmatch.Match(g, folded) || fnmatch.Match(g, path.Base("/"+folded)) {
			return true
		}
	}
	for _, re := range r.IgnoreRegexes {
		if insensitive, err := regexp.Compile("(?i)" + re.String()); err == nil && insensitive.MatchString(folded) {
			return true
		}
	}
	return false
}

// rootFoldsCase answers, once per root, whether its filesystem folds case.
func (r *Roots) rootFoldsCase(dir string) bool {
	if known, ok := r.folds.Load(dir); ok {
		return known.(bool)
	}
	folds := foldsCase(dir)
	r.folds.Store(dir, folds)
	return folds
}

// foldsCase is whether the filesystem holding dir folds case: whether a
// name with its letters' case swapped reaches the same file. It asks of
// the root's own name, or of the first entry in it with a letter in its
// name. A root where neither has a letter cannot be asked, and is taken to
// fold, because folding only hides more. A variable so that a test on a
// filesystem that does not fold can say that one does.
var foldsCase = func(dir string) bool {
	root, err := realRoot(dir)
	if err != nil {
		return true
	}
	if same, ok := sameUnderSwappedCase(filepath.Dir(root), filepath.Base(root)); ok {
		return same
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return true
	}
	for _, e := range entries {
		if same, ok := sameUnderSwappedCase(root, e.Name()); ok {
			return same
		}
	}
	return true
}

// sameUnderSwappedCase reports whether name and name with its letters'
// case swapped are one file in dir; ok is false when the name has no
// letter to swap or cannot be read.
func sameUnderSwappedCase(dir, name string) (same, ok bool) {
	swapped := strings.Map(func(c rune) rune {
		if unicode.IsUpper(c) {
			return unicode.ToLower(c)
		}
		return unicode.ToUpper(c)
	}, name)
	if swapped == name {
		return false, false
	}
	original, err := os.Lstat(filepath.Join(dir, name))
	if err != nil {
		return false, false
	}
	other, err := os.Lstat(filepath.Join(dir, swapped))
	if err != nil {
		return false, true
	}
	return os.SameFile(original, other), true
}

// Read returns the contents of a path in an environment.
func (r *Roots) Read(env, rel string) ([]byte, string, error) {
	full, err := r.Resolve(env, rel)
	if err != nil {
		return nil, "", err
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return nil, "", err
	}
	return b, full, nil
}

// ---- state.Loader ----

// slsCandidates lists the file names a dotted SLS name may live in, in the
// order Salt searches them.
func slsCandidates(sls string) []string {
	rel := strings.ReplaceAll(sls, ".", "/")
	return []string{rel + ".sls", rel + "/init.sls"}
}

// Source implements state.Loader: it resolves a dotted SLS name to its
// bytes.
//
// It refuses a name that is not in its one spelling, as the compiler
// does before its state_denylist sees it. Both sides call
// state.CanonicalSLS, so the loader cannot come to fold a spelling the
// denylist was never shown: the compiler and the loader are the pair
// that disagreed in DIVERGENCE 5.294.
func (r *Roots) Source(env, sls string) ([]byte, string, error) {
	if _, err := state.CanonicalSLS(sls); err != nil {
		return nil, "", err
	}
	for _, candidate := range slsCandidates(sls) {
		b, full, err := r.Read(env, candidate)
		if err == nil {
			return b, full, nil
		}
		if errors.Is(err, ErrOutsideRoot) {
			return nil, "", err
		}
	}
	return nil, "", fmt.Errorf("%w: %s in environment %s", state.ErrNotFound, sls, env)
}

// Templates implements state.Loader: template includes and imports address
// files by path within the environment.
func (r *Roots) Templates(env string) template.Loader {
	return envTemplates{r: r, env: env}
}

type envTemplates struct {
	r   *Roots
	env string
}

// Load implements template.Loader.
func (e envTemplates) Load(name string) (string, string, error) {
	// A template include may be written as a path, as a salt:// URI, or as
	// a dotted SLS name; all three appear in real trees.
	for _, candidate := range templateCandidates(name) {
		b, full, err := e.r.Read(e.env, candidate)
		if err == nil {
			return string(b), full, nil
		}
		if errors.Is(err, ErrOutsideRoot) {
			return "", "", err
		}
	}
	return "", "", fmt.Errorf("%w: %s", template.ErrNotFound, name)
}

func templateCandidates(name string) []string {
	rel := StripScheme(name)
	out := []string{rel}
	if !strings.Contains(rel, "/") && strings.Contains(rel, ".") && !strings.HasSuffix(rel, ".sls") {
		out = append(out, slsCandidates(rel)...)
	}
	if !strings.HasSuffix(rel, ".sls") {
		out = append(out, rel+".sls")
	}
	return out
}

// StripScheme removes a halostat:// or salt:// prefix and any ?env= query.
//
// salt:// is accepted permanently rather than deprecated, because it
// appears in tens of thousands of lines of existing SLS and there is no
// value in churning it. SPEC section 13.1.
func StripScheme(uri string) string {
	s := uri
	for _, scheme := range []string{"halostat://", "salt://"} {
		if strings.HasPrefix(s, scheme) {
			s = s[len(scheme):]
			break
		}
	}
	if i := strings.IndexByte(s, '?'); i >= 0 {
		s = s[:i]
	}
	return s
}

// EnvFromURI reads the environment out of a halostat:// or salt:// query
// string. Both `env` and `saltenv` are accepted.
func EnvFromURI(uri, def string) string {
	i := strings.IndexByte(uri, '?')
	if i < 0 {
		return def
	}
	for _, pair := range strings.Split(uri[i+1:], "&") {
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		if k == "env" || k == "saltenv" {
			return v
		}
	}
	return def
}

// IsManagedURI reports whether a source string names a file this server
// serves, as opposed to an http:// or a local path.
func IsManagedURI(uri string) bool {
	return strings.HasPrefix(uri, "halostat://") || strings.HasPrefix(uri, "salt://")
}

// List walks an environment's roots and returns every file path, relative
// and slash-separated, sorted and de-duplicated.
func (r *Roots) List(env string) ([]string, error) {
	dirs, ok := r.dirsFor(env)
	if !ok {
		return nil, fmt.Errorf("environment %q has no roots configured", env)
	}
	seen := map[string]bool{}
	var out []string
	for _, dir := range dirs {
		absRoot, err := realRoot(dir)
		if err != nil {
			return nil, err
		}
		err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(absRoot, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if r.ignoredIn(dir, "/"+rel) {
				return nil
			}
			if seen[rel] {
				return nil
			}
			seen[rel] = true
			out = append(out, rel)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

// dirsFor is the search path for an environment.
func (r *Roots) dirsFor(env string) ([]string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	dirs, ok := r.Dirs[env]
	return dirs, ok
}

// SetDirs replaces the whole search path.
//
// Wholesale rather than merged, because a branch that has gone away
// must stop being served: an update that only added would keep serving
// an environment nobody has any more.
func (r *Roots) SetDirs(dirs map[string][]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Dirs = dirs
}

// SnapshotDirs is the current search path, copied.
func (r *Roots) SnapshotDirs() map[string][]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string][]string, len(r.Dirs))
	for env, list := range r.Dirs {
		out[env] = append([]string(nil), list...)
	}
	return out
}
