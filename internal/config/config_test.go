package config

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/fileperm/permtest"
	"github.com/halostat/halostat/internal/value"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadMergesDropInsInLexicalOrder(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "node.yaml"), "hub: hub1.example\nlog_level: info\nfile_roots:\n  base:\n    - /srv/salt\n")
	write(t, filepath.Join(root, "node.d", "20-logging.yaml"), "log_level: debug\n")
	write(t, filepath.Join(root, "node.d", "10-roots.yaml"), "file_roots:\n  prod:\n    - /srv/prod\n")

	cfg, err := Load(Node, LoadOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Files) != 3 {
		t.Errorf("files = %v, want the primary plus two fragments", cfg.Files)
	}
	if got := cfg.String("log_level", ""); got != "debug" {
		t.Errorf("log_level = %q; the later fragment must win", got)
	}
	roots := cfg.Roots("file_roots")
	if len(roots["base"]) != 1 || len(roots["prod"]) != 1 {
		t.Errorf("file_roots = %v; a fragment must add an environment without restating the others", roots)
	}
}

func TestOverridesBeatEveryFile(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "node.yaml"), "log_level: info\n")
	cfg, err := Load(Node, LoadOptions{Root: root, Overrides: value.MapOf("log_level", "trace")})
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.String("log_level", ""); got != "trace" {
		t.Errorf("log_level = %q, want the override", got)
	}
}

func TestMissingFileIsAnErrorUnlessAllowed(t *testing.T) {
	root := t.TempDir()
	if _, err := Load(Node, LoadOptions{Root: root}); err == nil {
		t.Error("a missing configuration file should be reported")
	}
	if _, err := Load(Node, LoadOptions{Root: root, AllowMissing: true}); err != nil {
		t.Errorf("AllowMissing should tolerate an absent file: %v", err)
	}
}

// TestSaltConfigTranslates covers SPEC section 27.5: reading a Salt minion
// configuration, reporting what was translated, and running.
func TestSaltConfigTranslates(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "minion")
	write(t, path, `master: salt.example
master_port: 4506
id: web1.prod
state_whitelist:
  - webserver.*
grains:
  role: web
nonsense_key: 1
`)
	cfg, err := Load(Node, LoadOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.String("hub", ""); got != "salt.example" {
		t.Errorf("master did not become hub: %q", got)
	}
	if got := cfg.Int("hub_port", 0); got != 4506 {
		t.Errorf("master_port did not become hub_port: %d", got)
	}
	if got := cfg.String("node_id", ""); got != "web1.prod" {
		t.Errorf("id did not become node_id: %q", got)
	}
	if got := cfg.StringSlice("state_allowlist"); len(got) != 1 || got[0] != "webserver.*" {
		t.Errorf("state_whitelist did not become state_allowlist: %v", got)
	}
	if cfg.Values.Has("master") || cfg.Values.Has("id") {
		t.Error("the Salt spellings should not survive the translation")
	}

	// Every translation is reported, once, with the removal version.
	if len(cfg.Shim.Translated) != 4 {
		t.Errorf("translated = %v, want four keys", cfg.Shim.Translated)
	}
	joined := strings.Join(cfg.Warnings, "\n")
	if !strings.Contains(joined, ShimRemovalVersion) {
		t.Errorf("warnings must name the removal version: %s", joined)
	}
	// A key that is neither halostat's nor Salt's is reported, not silently
	// dropped.
	if len(cfg.Shim.Unknown) != 1 || cfg.Shim.Unknown[0] != "nonsense_key" {
		t.Errorf("unknown = %v", cfg.Shim.Unknown)
	}
	// A key halostat already owns is not reported as translated.
	if got := cfg.Map("grains"); got == nil {
		t.Error("grains should pass through untouched")
	}
}

// TestAutoAcceptIsRefused is the one place the shim declines to be helpful.
func TestAutoAcceptIsRefused(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "master")
	write(t, path, "auto_accept: True\nfile_roots:\n  base: [/srv/salt]\n")

	cfg, err := Load(Hub, LoadOptions{Path: path})
	if err == nil {
		t.Fatal("auto_accept must be refused, not translated")
	}
	if !strings.Contains(err.Error(), "enrollment_mode") {
		t.Errorf("the refusal should point at the supported path: %v", err)
	}
	if cfg.Values.Has("auto_accept") {
		t.Error("auto_accept must not survive into the configuration")
	}
	if len(cfg.Shim.Refused) != 1 {
		t.Errorf("refused = %v", cfg.Shim.Refused)
	}
}

func TestACLKeysArePreservedForReview(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "master")
	write(t, path, "publisher_acl:\n  ops:\n    - test.ping\npeer:\n  '.*':\n    - grains.items\n")

	cfg, err := Load(Hub, LoadOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	// A mechanical translation into RBAC is not sound, so the keys are
	// kept under legacy_acl for the operator to read. Nothing drafts a
	// policy from them; the migration tool reports them and stops.
	legacy := cfg.Map("legacy_acl")
	if legacy == nil || !legacy.Has("publisher_acl") || !legacy.Has("peer") {
		t.Fatalf("legacy_acl = %v", legacy)
	}
	if cfg.Values.Has("policy") {
		t.Error("the shim must not fabricate a policy")
	}
}

// TestACLWarningsDoNotClaimATranslation holds the start-up line a Salt
// ACL key produces to what the shim does with it.
//
// The rename table's note for publisher_acl, publisher_acl_blacklist,
// external_auth and client_acl said "translated into RBAC rules; review
// the result", and Warnings appends the note to the line every process
// prints at start and `doctor` repeats. There is no result to review:
// the key goes to legacy_acl, the policy is untouched (the test above
// holds that), and the hub never reads legacy_acl. So the line must not
// say translated, and must say where the key went and what to write.
func TestACLWarningsDoNotClaimATranslation(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "master") // lexicon:allow
	write(t, path, "publisher_acl:\n  ops:\n    - test.ping\n"+
		"publisher_acl_blacklist:\n  users:\n    - root\n"+
		"external_auth:\n  pam:\n    alice:\n      - '.*'\n"+
		"client_acl:\n  bob:\n    - grains.items\n"+
		"peer:\n  '.*':\n    - grains.items\n"+
		"peer_run:\n  '.*':\n    - manage.up\n")

	cfg, err := Load(Hub, LoadOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, w := range cfg.Warnings {
		if !strings.Contains(w, `halostat calls it "policy"`) {
			continue
		}
		seen++
		low := strings.ToLower(w)
		if strings.Contains(low, "translated into") || strings.Contains(low, "review the result") {
			t.Errorf("the warning claims a translation that never happens: %s", w)
		}
		for _, truth := range []string{"not translated", "legacy_acl", "never consulted"} {
			if !strings.Contains(low, truth) {
				t.Errorf("the warning should say %q: %s", truth, w)
			}
		}
	}
	if seen != 6 {
		t.Errorf("saw %d ACL warnings, want 6: %v", seen, cfg.Warnings)
	}
}

func TestTypedAccessors(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "node.yaml"), `hub: h
job_queue_depth: 250
parallel_jobs: true
grains_refresh_interval: 45m
hub_alive_interval: 90
extension_trust_keys:
  - key-a
  - key-b
`)
	cfg, err := Load(Node, LoadOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Int("job_queue_depth", 0); got != 250 {
		t.Errorf("Int = %d", got)
	}
	if !cfg.Bool("parallel_jobs", false) {
		t.Error("Bool = false")
	}
	if got := cfg.Duration("grains_refresh_interval", 0).Minutes(); got != 45 {
		t.Errorf("Duration from a string = %v", got)
	}
	if got := cfg.Duration("hub_alive_interval", 0).Seconds(); got != 90 {
		t.Errorf("Duration from a bare number should be seconds, got %v", got)
	}
	if got := cfg.StringSlice("extension_trust_keys"); len(got) != 2 {
		t.Errorf("StringSlice = %v", got)
	}
}

// TestRedactedHidesSecrets covers what `opts` is bound to in a template:
// a template that can read the configuration must not be able to read a
// credential out of it.
func TestRedactedHidesSecrets(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "hub.yaml"), `listen: ":4510"
ext_pillar:
  vault:
    url: https://vault.example
    token: s.verysecret
    api_key: abc123
`)
	cfg, err := Load(Hub, LoadOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	red := cfg.Redacted()
	got, _ := value.Traverse(red, "ext_pillar:vault:token", ":")
	if got != "<redacted>" {
		t.Errorf("token = %#v, want it redacted", got)
	}
	got, _ = value.Traverse(red, "ext_pillar:vault:api_key", ":")
	if got != "<redacted>" {
		t.Errorf("api_key = %#v, want it redacted", got)
	}
	got, _ = value.Traverse(red, "ext_pillar:vault:url", ":")
	if got != "https://vault.example" {
		t.Errorf("url should survive: %#v", got)
	}
	// Redaction must not damage the loaded configuration itself.
	live, _ := cfg.Get("ext_pillar:vault:token")
	if live != "s.verysecret" {
		t.Errorf("Redacted mutated the configuration: %#v", live)
	}
}

func TestKeyTableCoversTheShimTargets(t *testing.T) {
	// Every key the shim renames into must be a key some role recognises,
	// or the loader would report the translated key as unknown.
	for _, r := range Renames() {
		if r.Halostat == r.Salt || r.Halostat == "policy" {
			continue
		}
		known := false
		for _, role := range []Role{Node, Hub, API} {
			if IsKnownKey(role, r.Halostat) {
				known = true
				break
			}
		}
		if !known {
			t.Errorf("the shim renames %q to %q, which no role recognises", r.Salt, r.Halostat)
		}
	}
}

// A key that names a location holds a path, and the path is not the
// secret. Redacting it turns "the secret at /etc/halostat/deploy.secret is
// mode 644" into a diagnostic with the one fact an operator needed taken
// out of it — which is how this was found.
func TestAKeyNamingAFileIsNotItselfSecret(t *testing.T) {
	secret := []string{
		"password", "smtp_passwd", "returner_webhook_secret",
		"api_token", "key_data", "private_key", "shared_secret",
		"gpg_passphrase", "priv", "priv_passwd",
	}
	notSecret := []string{
		"returner_webhook_secret_file", "secret_file", "token_file",
		"password_file", "private_key_path", "tls_cert", "state_dir",
	}
	for _, key := range secret {
		if !IsSecretKey(key) {
			t.Errorf("%s is not treated as secret", key)
		}
	}
	for _, key := range notSecret {
		if IsSecretKey(key) {
			t.Errorf("%s is redacted, and it names a path", key)
		}
	}
}

// The contents still are, wherever they are read.
func TestASecretFilesContentsAreRefusedWhenReadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deploy.secret")
	if err := os.WriteFile(path, []byte("s3cret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Opened and closed the way the platform does it. A chmod is not
	// that on Windows, and while this test used one it asserted a
	// refusal that arrived for the wrong reason: os.Stat reports 0666
	// for every writable file there, so no secret file was ever
	// accepted and the message told the operator to run a chmod.
	permtest.OpenToEveryone(t, path)
	_, err := ReadSecretFile(path)
	if err == nil {
		t.Fatal("a world-readable signing key was accepted")
	}
	// The path is in the message, because the operator has to know
	// which file.
	if !strings.Contains(err.Error(), path) {
		t.Errorf("the error does not name the file: %v", err)
	}

	permtest.MakePrivate(t, path)
	got, err := ReadSecretFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The trailing newline an editor adds is removed: a secret that
	// works when pasted and fails when read from a file is a diagnosis
	// nobody enjoys.
	if got != "s3cret" {
		t.Errorf("read %q", got)
	}

	if err := os.WriteFile(path, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(path); err == nil {
		t.Error("an empty secret file was accepted")
	}
}

// A Salt configuration file read in place brings its drop-in directory,
// as Salt's own does, and as `halostat-hub migrate` always assumed; a
// halostat file passed by path keeps <config root>/<role>.d.
//
// The node and hub loaded a `--config /etc/salt/minion` without
// `minion.d/`, so an estate that keeps `id:` there -- Salt's common
// layout -- ran a node named after its host, while migrate's report had
// said the key would be translated. DIVERGENCE 5.228.
func TestASaltConfigFileReadsItsDropInsAndAHaliteOneKeepsTheRoots(t *testing.T) {
	dir := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root := filepath.Join(dir, "root")
	write(filepath.Join(dir, "salt", "minion"), "master: hub.example\n")           // lexicon:allow
	write(filepath.Join(dir, "salt", "minion.d", "id.conf"), "id: web1\n")         // lexicon:allow
	write(filepath.Join(dir, "salt", "master"), "interface: 0.0.0.0\n")            // lexicon:allow
	write(filepath.Join(dir, "salt", "master.d", "port.conf"), "ret_port: 4506\n") // lexicon:allow
	write(filepath.Join(root, "node.d", "fragment.yaml"), "node_id: from-root\n")

	// What the node does with --config and the default root.
	cfg, err := Load(Node, LoadOptions{Path: filepath.Join(dir, "salt", "minion"), Root: root}) // lexicon:allow
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.String("node_id", ""); got != "web1" {
		t.Errorf("a Salt minion file's drop-in was not read: node_id = %q", got) // lexicon:allow
	}
	// And what migrate reads, which it must agree with.
	audit, err := Load(Node, LoadOptions{Path: filepath.Join(dir, "salt", "minion"), DropInDir: filepath.Join(dir, "salt", "minion.d")}) // lexicon:allow
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.Files, ",") != strings.Join(audit.Files, ",") {
		t.Errorf("the node reads %v and migrate reads %v", cfg.Files, audit.Files)
	}

	hub, err := Load(Hub, LoadOptions{Path: filepath.Join(dir, "salt", "master"), Root: root}) // lexicon:allow
	if err != nil {
		t.Fatal(err)
	}
	if len(hub.Files) != 2 {
		t.Errorf("a Salt master file read %v; its drop-in was missed", hub.Files) // lexicon:allow
	}

	// A halostat file passed by path still takes the root's drop-ins, and
	// node.yaml.d is not consulted.
	write(filepath.Join(dir, "etc", "node.yaml"), "hub: hub.example\n")
	write(filepath.Join(dir, "etc", "node.yaml.d", "x.yaml"), "node_id: wrong\n")
	cfg, err = Load(Node, LoadOptions{Path: filepath.Join(dir, "etc", "node.yaml"), Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.String("node_id", ""); got != "from-root" {
		t.Errorf("a halostat file's drop-ins came from somewhere other than the root: node_id = %q", got)
	}
}

// Redaction reaches into lists, and removes a URL's credentials. ext_pillar
// and gitfs_remotes are lists, and an inline token in one of their
// elements reached every pillar template as `opts` (finding 75 of the
// 2026-12-10 audit, DIVERGENCE 5.924).
func TestRedactedReachesIntoListsAndURLs(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "hub.yaml"), `listen: ":4510"
ext_pillar:
  - vault:
      url: https://vault.example
      token: s.verysecret
gitfs_remotes:
  - https://deploy:ghp_secret@git.example/tree.git
  - - nested: {password: hunter2}
`)
	cfg, err := Load(Hub, LoadOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	red := cfg.Redacted()
	b, err := json.Marshal(red)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	for _, secret := range []string{"s.verysecret", "ghp_secret", "deploy:", "hunter2"} {
		if strings.Contains(text, secret) {
			t.Errorf("opts still holds %q: %s", secret, text)
		}
	}
	for _, kept := range []string{"https://vault.example", "git.example/tree.git"} {
		if !strings.Contains(text, kept) {
			t.Errorf("opts lost %q: %s", kept, text)
		}
	}
	remotes, _ := cfg.Get("gitfs_remotes")
	if list, _ := remotes.([]any); len(list) == 0 || list[0] != "https://deploy:ghp_secret@git.example/tree.git" {
		t.Errorf("Redacted mutated the configuration: %#v", remotes)
	}
}

// Int parses a string with bit size 0, the width of int (5.690.1). That is
// the same as 64 only because int64.go refuses a 32-bit build; this holds
// both ends of int64 to it, so a narrower int would show here as a default.
func TestAnIntegerWrittenAsAStringKeepsAll64Bits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.yaml")
	write(t, path, "job_queue_depth: \"9223372036854775807\"\nhub_port: \"-9223372036854775808\"\n")
	cfg, err := Load(Node, LoadOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Int("job_queue_depth", 1); got != math.MaxInt64 {
		t.Errorf("job_queue_depth = %d, want %d", got, int64(math.MaxInt64))
	}
	if got := cfg.Int("hub_port", 1); got != math.MinInt64 {
		t.Errorf("hub_port = %d, want %d", got, int64(math.MinInt64))
	}
}
