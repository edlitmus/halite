package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/value"
	"github.com/halostat/halostat/internal/yaml"
)

// Role names which binary a configuration belongs to.
type Role int

const (
	// Node is `halostat-node`.
	Node Role = iota
	// Hub is `halostat-hub`.
	Hub
	// API is `halostat-api`.
	API
)

func (r Role) String() string {
	switch r {
	case Hub:
		return "hub"
	case API:
		return "api"
	default:
		return "node"
	}
}

// FileName is the default configuration file for a role.
func (r Role) FileName() string { return r.String() + ".yaml" }

// DropInDir is the default drop-in fragment directory for a role.
func (r Role) DropInDir() string { return r.String() + ".d" }

// Config is a loaded, merged, shimmed configuration.
type Config struct {
	Role Role
	// root is the configuration root this configuration was loaded from:
	// what `--root` named, or the platform's default when it named
	// nothing.
	//
	// It is held here because several settings are documented as defaults
	// *relative to the root* -- `pki_dir` is `<config root>/pki`, `policy`
	// is `<config root>/policy.yaml` -- and a fallback written as
	// `config.DefaultPKIDir` is relative to the root the binary was
	// compiled for rather than the one the operator named. That made
	// `--root` relocate the configuration file and nothing the
	// configuration file describes. DIVERGENCE 5.143.
	root string
	// Files lists every file that contributed, in the order they merged.
	Files []string
	// Values is the merged mapping after the compatibility shim ran.
	Values *value.Map
	// Shim records what the compatibility shim translated and refused.
	Shim ShimResult
	// Warnings are the lines the process emits once at start.
	Warnings []string
}

// LoadOptions control a load.
type LoadOptions struct {
	// Path is the primary configuration file. Empty means the default for
	// the role under Root.
	Path string
	// DropInDir overrides the drop-in directory. Empty means the default.
	DropInDir string
	// Root is the configuration root, default /etc/halostat.
	Root string
	// Overrides are applied last, above every file, which is how a command
	// line flag beats a file.
	Overrides *value.Map
	// AllowMissing makes an absent primary file produce an empty
	// configuration rather than an error.
	AllowMissing bool
}

// Load reads a configuration: the primary file, then every drop-in
// fragment in lexical order, then the overrides. Later sources deep merge
// over earlier ones, so a drop-in can add a key without restating the
// file it extends.
func Load(role Role, opts LoadOptions) (*Config, error) {
	root := opts.Root
	if root == "" {
		root = DefaultRoot
	}
	path := opts.Path
	if path == "" {
		path = filepath.Join(root, role.FileName())
	}
	dropIn := opts.DropInDir
	if dropIn == "" && opts.Path != "" && isSaltConfigName(opts.Path) {
		// A Salt configuration file read in place keeps Salt's drop-ins
		// beside it -- `/etc/salt/minion` reads `/etc/salt/minion.d/` -- // lexicon:allow
		// which is where a Salt estate keeps `id:` and `master:`. SPEC // lexicon:allow
		// 27.5 promises such a file "runs", and `halostat-hub migrate` has
		// always read the directory and reported its keys as translated.
		// The running node and hub did not, so a node configured that way
		// started as its hostname rather than as the id in its drop-in,
		// with nothing said. DIVERGENCE 5.228.
		dropIn = opts.Path + ".d"
	}
	if dropIn == "" {
		dropIn = filepath.Join(root, role.DropInDir())
	}

	cfg := &Config{Role: role, root: root, Values: value.NewMap(16)}

	merged, err := loadFile(path, opts.AllowMissing)
	if err != nil {
		return nil, err
	}
	if merged != nil {
		cfg.Files = append(cfg.Files, path)
	} else {
		merged = value.NewMap(0)
	}

	fragments, err := dropInFiles(dropIn)
	if err != nil {
		return nil, err
	}
	for _, f := range fragments {
		v, err := loadFile(f, false)
		if err != nil {
			return nil, err
		}
		if v == nil {
			continue
		}
		cfg.Files = append(cfg.Files, f)
		merged = value.Merge(merged, v, value.MergeOpts{Strategy: value.Recurse}).(*value.Map)
	}

	if opts.Overrides != nil && opts.Overrides.Len() > 0 {
		merged = value.Merge(merged, opts.Overrides, value.MergeOpts{Strategy: value.Recurse}).(*value.Map)
	}

	shimmed, res := ApplyShim(merged, func(k string) bool { return IsKnownKey(role, k) })
	cfg.Values = shimmed
	cfg.Shim = res
	cfg.Warnings = append(res.Warnings(), unreadableBooleans(role, shimmed)...)
	if err := res.Err(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func loadFile(path string, allowMissing bool) (*value.Map, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && allowMissing {
			return nil, nil
		}
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	v, _, err := yaml.Parse(b, yaml.DefaultOptions(path))
	if err != nil {
		return nil, err
	}
	if v == nil {
		return value.NewMap(0), nil
	}
	m, ok := v.(*value.Map)
	if !ok {
		return nil, fmt.Errorf("%s: a configuration file must hold a mapping, found %s", path, value.TypeName(v))
	}
	return m, nil
}

func dropInFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading %s: %w", dir, err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".conf") {
			continue
		}
		out = append(out, filepath.Join(dir, name))
	}
	sort.Strings(out)
	return out, nil
}

// isSaltConfigName reports whether a configuration file is named as
// Salt names its own, `minion` or `master`, with no extension. Only those // lexicon:allow
// read their drop-ins from beside them: a halostat file passed with
// --config keeps `<config root>/<role>.d`, which is where its fragments
// are, and `node.yaml.d` is nowhere anyone keeps anything.
func isSaltConfigName(path string) bool {
	switch filepath.Base(path) {
	case "minion", "master": // lexicon:allow -- Salt's own file names
		return true
	}
	return false
}

// ---- typed access ----

// Get resolves a colon-delimited key path.
func (c *Config) Get(path string) (any, bool) {
	return value.Traverse(c.Values, path, ":")
}

// String reads a string setting.
func (c *Config) String(path, def string) string {
	v, ok := c.Get(path)
	if !ok || v == nil {
		return def
	}
	if s, ok := v.(string); ok {
		return s
	}
	return def
}

// Root is the configuration root this configuration was loaded from.
//
// A zero Config -- one built by a test with a struct literal rather than
// by Load -- has no root, and this answers the platform default for it,
// because every caller wants a path it can join to and none of them wants
// to handle an empty string.
func (c *Config) Root() string {
	if c.root == "" {
		return DefaultRoot
	}
	return c.root
}

// PathUnderRoot reads a setting whose documented default is a path
// relative to the configuration root.
//
// `pki_dir` is documented as `<config root>/pki` and `policy` as
// `<config root>/policy.yaml`, and both were written in the code as
// `config.DefaultPKIDir` and `config.DefaultPolicy` -- constants fixed at
// build time from the *platform's* root, not from the root this
// configuration was loaded with. So `halostat-hub policy show --root
// /opt/staging` read production's `policy.yaml` and said so in its own
// output, and `halostat-hub keys list --root /opt/staging` reached for
// production's enrollment CA. Both measured on a live host.
//
// The two things that had to agree were the flag and every default
// documented relative to what the flag names, and nothing held them
// together: the root was an argument to Load and then discarded.
// DIVERGENCE 5.143.
func (c *Config) PathUnderRoot(key, name string) string {
	return c.String(key, filepath.Join(c.Root(), name))
}

// OptionalBool reads a boolean setting that has three states: set true,
// set false, and not set at all. `yaml_bool_11` is one — its default is
// "on unless a tree says otherwise", and a plain Bool cannot tell an
// explicit `false` from an absent key.
func (c *Config) OptionalBool(path string) *bool {
	v, ok := c.Get(path)
	if !ok || v == nil {
		return nil
	}
	b := c.Bool(path, false)
	return &b
}

// Bool reads a boolean setting.
func (c *Config) Bool(path string, def bool) bool {
	v, ok := c.Get(path)
	if !ok || v == nil {
		return def
	}
	if b, ok := readBool(v); ok {
		return b
	}
	return def
}

// Int reads an integer setting.
func (c *Config) Int(path string, def int64) int64 {
	v, ok := c.Get(path)
	if !ok || v == nil {
		return def
	}
	switch t := v.(type) {
	case int64:
		return t
	case float64:
		return int64(t)
	case string:
		// Bit size 0, the width of int, which int64.go holds at 64, so the
		// value is the same as with 64. What changes is that code scanning
		// can see int(cfg.Int(...)) at the call sites is exact, and stops
		// raising go/incorrect-integer-conversion each time a caller moves
		// (DIVERGENCE 5.690.1).
		if n, err := strconv.ParseInt(t, 10, 0); err == nil {
			return n
		}
	}
	return def
}

// Float reads a fractional setting.
//
// Accepts an integer as well, because 0 and 1 are the two values an
// operator is most likely to write for a rate and YAML gives both of
// them to Go as int64.
func (c *Config) Float(path string, def float64) float64 {
	v, ok := c.Get(path)
	if !ok || v == nil {
		return def
	}
	switch t := v.(type) {
	case float64:
		return t
	case int64:
		return float64(t)
	case string:
		if f, err := strconv.ParseFloat(t, 64); err == nil {
			return f
		}
	}
	return def
}

// IsSet reports whether a key was written at all.
//
// The difference between "not set" and "set to the zero value" is the
// whole of some settings: `tracing_sample_rate: 0` means record nothing
// and an absent one means use the default, and they are opposite
// intentions that a float cannot distinguish. OptionalBool is the same
// idea for booleans; this answers it for any type.
func (c *Config) IsSet(path string) bool {
	v, ok := c.Get(path)
	return ok && v != nil
}

// Duration reads a duration, accepting either a Go duration string or a
// bare number of seconds, which is how Salt writes intervals.
func (c *Config) Duration(path string, def time.Duration) time.Duration {
	v, ok := c.Get(path)
	if !ok || v == nil {
		return def
	}
	// One rule, in value.ParseDuration -- which accepts a bare number of
	// seconds, as `15m` and `900` both appear in a real configuration. A
	// setting this cannot read falls back to the default, which is this
	// function's contract and is why it takes one.
	if d, err := value.ParseDuration(v); err == nil {
		return d
	}
	return def
}

// StringSlice reads a list of strings, accepting a bare string as a
// one-item list.
func (c *Config) StringSlice(path string) []string {
	v, ok := c.Get(path)
	if !ok || v == nil {
		return nil
	}
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, s)
				continue
			}
			out = append(out, value.KeyString(item))
		}
		return out
	}
	return nil
}

// Map reads a nested mapping.
func (c *Config) Map(path string) *value.Map {
	v, ok := c.Get(path)
	if !ok {
		return nil
	}
	m, _ := v.(*value.Map)
	return m
}

// Roots reads a `file_roots` or `pillar_roots` block: environment name to
// an ordered list of directories.
func (c *Config) Roots(path string) map[string][]string {
	m := c.Map(path)
	if m == nil {
		return nil
	}
	out := map[string][]string{}
	for _, e := range m.Entries() {
		env := value.KeyString(e.Key)
		switch t := e.Val.(type) {
		case string:
			out[env] = []string{t}
		case []any:
			var dirs []string
			for _, item := range t {
				if s, ok := item.(string); ok {
					dirs = append(dirs, s)
				}
			}
			out[env] = dirs
		}
	}
	return out
}

// Redacted returns a copy of the values with secret-bearing keys replaced,
// which is what the `opts` template variable is bound to. SPEC section
// 10.2.7 requires the secrets be gone before a template can read them.
func (c *Config) Redacted() *value.Map {
	return redact(value.Deep(c.Values).(*value.Map))
}

// Effective is Redacted with every default filled in: for each key the
// role recognises and this configuration does not set, the value the
// code applies when it reads that key. It is what `opts`, `config.get`,
// `config.option` and `config.values` answer from.
//
// They answered from Redacted, which holds only what the file sets, so
// `config.get pki_dir` on a node with no `pki_dir` line said None while
// the node kept its keys in `<config root>/pki`. Salt's answers from its
// opts, which carry every default, and a tree that asks a node where its
// key material lives -- docs/metrics.md's certificate state is one --
// needs the answer the node itself uses. DIVERGENCE 5.242.
//
// The defaults come from Keys, the table the loader and the generated
// documentation already share. Two kinds of entry are not filled in:
//   - a default that is a description rather than a value, written in
//     angle brackets (`timezone` is "<the node's local zone>"), because
//     a tree handed the description would act on it;
//   - an empty default, so that `config.get`'s own `default` argument
//     still applies to a key nothing sets.
//
// A key whose default sits under the configuration root follows the
// root this configuration was loaded with, as PathUnderRoot does, so
// `--root /opt/staging` reports staging's pki directory and not the
// platform's.
func (c *Config) Effective(role Role) *value.Map {
	out := c.Redacted()
	for _, k := range Keys {
		def := k.DefaultFor(role)
		if !k.appliesTo(role) || def == "" || strings.HasPrefix(def, "<") {
			continue
		}
		if _, set := c.Get(k.Name); set {
			continue
		}
		if isSecretKey(strings.ToLower(k.Name)) {
			continue
		}
		if name, ok := rootRelative[k.Name]; ok {
			out.Set(k.Name, filepath.Join(c.Root(), name))
			continue
		}
		out.Set(k.Name, typedDefault(def))
	}
	return out
}

// rootRelative names the keys whose default is a path under the
// configuration root, and the name under it: the pairs every
// PathUnderRoot call passes. TestEveryRootRelativeKeyIsKnownToEffective
// holds the two together.
var rootRelative = map[string]string{
	"pki_dir": "pki",
	"policy":  "policy.yaml",
}

// typedDefault reads a default from the key table as the loader would
// read the same text written in a configuration file's YAML: "4510" is a
// number and "true" a boolean, so a tree comparing `hub_port` with 4510
// gets the answer it would get had the file set it.
func typedDefault(s string) any {
	switch s {
	case "true":
		return true
	case "false":
		return false
	}
	if n, err := strconv.ParseInt(s, 10, 0); err == nil { // bit size 0: see Int
		return n
	}
	if strings.Contains(s, ".") {
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f
		}
	}
	return s
}

// secretKeyParts name a configuration key as secret-bearing when any of
// them appears in it.
var secretKeyParts = []string{
	"password", "passwd", "secret", "token", "key_data", "private_key",
	"credential", "api_key", "shared_secret", "passphrase",
}

// redact replaces, in place, every value a secret-named key holds, at any
// depth, and the credentials in every URL.
//
// It went into mappings and not lists, and ext_pillar and gitfs_remotes
// are lists: an extension's inline `token`, inside a list element, reached
// every pillar template as `opts`, and from there any node the tree
// author chose (finding 75 of the 2026-12-10 audit, DIVERGENCE 5.924). A
// git remote carries its credential in the value rather than under a
// key, `https://user:token@host/repo`, so a URL's user information is
// removed wherever one appears.
func redact(m *value.Map) *value.Map {
	for _, e := range m.Entries() {
		key := strings.ToLower(value.KeyString(e.Key))
		if isSecretKey(key) {
			m.Set(e.Key, "<redacted>")
			continue
		}
		m.Set(e.Key, redactValue(e.Val))
	}
	return m
}

func redactValue(v any) any {
	switch t := v.(type) {
	case *value.Map:
		return redact(t)
	case []any:
		for i, item := range t {
			t[i] = redactValue(item)
		}
		return t
	case string:
		return redactURL(t)
	}
	return v
}

// redactURL is s with a URL's user information replaced, or s unchanged
// when it holds none.
func redactURL(s string) string {
	scheme := strings.Index(s, "://")
	if scheme < 0 {
		return s
	}
	rest := s[scheme+3:]
	authority := rest
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority = rest[:end]
	}
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return s
	}
	return s[:scheme+3] + "<redacted>@" + rest[at+1:]
}

// IsSecretKey reports whether a setting's name says it holds a secret,
// which is how the redactor of SPEC 26.1 knows which configured values
// it must never print.
func IsSecretKey(key string) bool { return isSecretKey(key) }

// SecretValues is the value of every setting this configuration sets
// whose name says it holds a secret, for seeding the redactor of SPEC
// 26.1.
//
// One function rather than a loop in each service: the node had one and
// the API had none, so a password in api.yaml was printable by any log
// line that happened to carry it. A setting in the `_file` form is not
// here -- its value is a path -- and the service that reads the file
// adds what it read.
func (c *Config) SecretValues() []any {
	var out []any
	for _, k := range Keys {
		if !isSecretKey(k.Name) {
			continue
		}
		if v, ok := c.Get(k.Name); ok {
			out = append(out, v)
		}
	}
	return out
}

func isSecretKey(key string) bool {
	// A key that names a location holds a path, and the path is not the
	// secret — the file's contents are. Redacting it turns "the secret
	// at /etc/halostat/deploy.secret is mode 644" into a diagnostic with
	// the one fact an operator needed taken out of it.
	if strings.HasSuffix(key, "_file") || strings.HasSuffix(key, "_path") {
		return false
	}
	for _, part := range secretKeyParts {
		if strings.Contains(key, part) {
			return true
		}
	}
	// `priv` alone is how Salt spells a private key path in a roster.
	return key == "priv" || key == "priv_passwd"
}

// LoadDefinitions reads every fragment in a directory and deep-merges
// them in lexical order, returning nil for a directory that is not
// there.
//
// It exists for the directories SPEC names beside the main
// configuration: `beacons.d` in section 16.1 and `schedule.d` in
// section 20.1. Each fragment is a mapping of names to definitions —
// the directory already says what kind they are — and they merge, so an
// operator can drop one beacon into one file without restating the
// rest, and a node can write its own runtime changes into a file of its
// own without touching what a package manager put there.
//
// A fragment that wraps its definitions in the kind's own name is
// refused rather than read as a definition called `beacons`. That is
// the shape of the main configuration file and it is an easy thing to
// write here by habit; read literally it produces a beacon with an
// impossible name, and the node said so in a way nobody could act on.
func LoadDefinitions(dir, kind string) (*value.Map, []string, error) {
	files, err := dropInFiles(dir)
	if err != nil {
		return nil, nil, err
	}
	if len(files) == 0 {
		return nil, nil, nil
	}

	merged := value.NewMap(0)
	var read []string
	for _, f := range files {
		v, err := loadFile(f, false)
		if err != nil {
			return nil, nil, err
		}
		if v == nil {
			continue
		}
		fragment := v
		// Checked per fragment rather than on the merged result: a
		// wrapped file mixed with an unwrapped one merges into
		// something with several keys, and the wrapper would then slip
		// through as a definition with an impossible name.
		if err := refuseWrapper(f, fragment, kind); err != nil {
			return nil, nil, err
		}
		out := value.Merge(merged, fragment, value.MergeOpts{})
		m, ok := out.(*value.Map)
		if !ok {
			return nil, nil, fmt.Errorf("%s: a fragment is a mapping of names to definitions", f)
		}
		merged = m
		read = append(read, f)
	}
	return merged, read, nil
}

// refuseWrapper catches a fragment written in the shape of the main
// configuration file.
func refuseWrapper(file string, fragment *value.Map, kind string) error {
	raw, wrapped := fragment.Get(kind)
	if !wrapped {
		return nil
	}
	if _, isMap := raw.(*value.Map); !isMap {
		return nil
	}
	return fmt.Errorf(
		"%s: a fragment here is a mapping of names to definitions with no `%s:` above "+
			"them -- the directory already says what they are. Remove the one line and "+
			"outdent the rest", file, kind)
}

// ReadSecretFile reads a shared secret out of a file.
//
// The trailing newline an editor adds is removed, because a secret that
// works when pasted and fails when read from a file is a diagnosis
// nobody enjoys. Empty is an error: a file that exists and holds
// nothing is a deployment that half worked, and treating it as "no
// secret configured" is how an unauthenticated path appears.
//
// A file others can read is refused. This is a signing key: with it,
// anyone on the machine can forge a signed delivery from this node, and
// starting anyway would mean the one check that would have caught it
// passed silently. The message says what to run, in the terms the
// platform uses: a mode on unix, an access control list on Windows,
// where a mode says nothing about who can read a file.
func ReadSecretFile(path string) (string, error) {
	others, err := fileperm.Others(path)
	if err != nil {
		return "", fmt.Errorf("reading the secret at %s: %w", path, err)
	}
	if len(others) > 0 {
		return "", fmt.Errorf("the secret at %s can be read by %s; %s",
			path, strings.Join(others, ", "), fileperm.Advice(path))
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("reading the secret at %s: %w", path, err)
	}
	secret := strings.TrimRight(string(raw), "\r\n")
	if secret == "" {
		return "", fmt.Errorf("the secret at %s is empty", path)
	}
	return secret, nil
}
