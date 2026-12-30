package gitfs

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A real git repository, driven by the real git binary. The whole point
// of SPEC 13.3 is that this uses the system git rather than a library,
// so a test that mocked git would test nothing that ships.
type repo struct {
	t   *testing.T
	dir string
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	r := &repo{t: t, dir: t.TempDir()}
	r.git("init", "--quiet", "--initial-branch=main", ".")
	r.git("config", "user.email", "test@example.com")
	r.git("config", "user.name", "Test")
	r.git("config", "commit.gpgsign", "false")
	r.git("config", "tag.gpgsign", "false")
	return r
}

func (r *repo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0", "LC_ALL=C",
		"GIT_AUTHOR_DATE=2026-08-25T12:00:00Z", "GIT_COMMITTER_DATE=2026-08-25T12:00:00Z")
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func (r *repo) write(path, body string) {
	r.t.Helper()
	full := filepath.Join(r.dir, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *repo) commit(message string) {
	r.t.Helper()
	r.git("add", "-A")
	r.git("commit", "--quiet", "-m", message)
}

func backendFor(t *testing.T, r *repo, adjust func(*Options)) *Backend {
	t.Helper()
	opts := Options{
		Remotes:  []Remote{{URL: r.dir, Name: "tree"}},
		CacheDir: filepath.Join(t.TempDir(), "gitfs"),
		Base:     "main",
		Timeout:  60 * time.Second,
		Log:      func(level, msg string, kv ...any) { t.Logf("%s: %s %v", level, msg, kv) },
	}
	if adjust != nil {
		adjust(&opts)
	}
	b, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestABranchBecomesAnEnvironment(t *testing.T) {
	r := newRepo(t)
	r.write("top.sls", "base:\n  '*':\n    - web\n")
	r.write("web.sls", "nginx:\n  pkg.installed: []\n")
	r.commit("initial")
	r.git("branch", "staging")

	b := backendFor(t, r, nil)
	if err := b.Update(context.Background()); err != nil {
		t.Fatal(err)
	}

	// `main` becomes `base`, as gitfs_base says; another branch keeps
	// its name.
	envs := b.Envs()
	sort.Strings(envs)
	if strings.Join(envs, ",") != "base,staging" {
		t.Fatalf("the environments are %v", envs)
	}

	roots := b.Roots()
	body, err := os.ReadFile(filepath.Join(roots["base"][0], "top.sls"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "'*'") {
		t.Errorf("the served tree is %q", body)
	}
}

// A tag is not an environment unless the estate asked, because every
// tag becoming one turns a release history into a file server.
func TestTagsAreNotServedByDefault(t *testing.T) {
	r := newRepo(t)
	r.write("top.sls", "base: {}\n")
	r.commit("initial")
	r.git("tag", "v1.0.0")

	b := backendFor(t, r, nil)
	if err := b.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if envs := b.Envs(); strings.Join(envs, ",") != "base" {
		t.Errorf("the environments are %v", envs)
	}

	withTags := backendFor(t, r, func(o *Options) { o.RefTypes = []string{"branches", "tags"} })
	if err := withTags.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	envs := withTags.Envs()
	sort.Strings(envs)
	if strings.Join(envs, ",") != "base,v1.0.0" {
		t.Errorf("with tags the environments are %v", envs)
	}
}

// A branch name reaches a directory name and a URL path.
func TestABranchNameIsMadeSafeAsAnEnvironment(t *testing.T) {
	cases := map[string]string{
		"main":          "base",
		"staging":       "staging",
		"feature/thing": "feature-thing",
		"release-1.2":   "release-1.2",
		"../../etc":     "etc",
		"..":            "",
		"///":           "",
		// Only the base branch is base (finding 77).
		"base":  "",
		"base/": "",
		"BASE":  "",
		"-base": "",
	}
	for ref, want := range cases {
		if got := envFor(ref, "main", false); got != want {
			t.Errorf("envFor(%q) = %q, want %q", ref, got, want)
		}
	}
	if got := envFor("main", "main", true); got == "base" {
		t.Error("a tag named like the base branch is the base environment")
	}
}

// A branch a tree author may push cannot stand in for the protected base
// branch by being named `base`, and two refs whose names come out as one
// environment are neither of them served.
//
// A branch called `base` used to be served as the `base` environment
// beside the real base branch, so somebody who could push any branch, and
// not `main`, chose what root nodes apply; with signature checks on, they
// pointed it at an older signed commit and rolled base back (finding 77 of
// the 2026-12-10 audit).
func TestOnlyTheBaseBranchIsTheBaseEnvironment(t *testing.T) {
	r := newRepo(t)
	r.write("top.sls", "base:\n  '*':\n    - web\n")
	r.write("web.sls", "real: true\n")
	r.commit("protected base")
	r.git("checkout", "--quiet", "-b", "base")
	r.write("web.sls", "real: false\n")
	r.commit("the attacker's tree")
	r.git("branch", "feature/x")
	r.git("branch", "feature-x")
	r.git("checkout", "--quiet", "main")
	r.git("tag", "main", "base")

	b := backendFor(t, r, func(o *Options) { o.RefTypes = []string{"branches", "tags"} })
	if err := b.Update(context.Background()); err != nil {
		t.Fatal(err)
	}

	// The tag named `main` is an environment called `main`, as any other
	// tag is; not `base`. The branch `base` and the colliding pair are
	// not served at all.
	envs := b.Envs()
	sort.Strings(envs)
	if got := strings.Join(envs, ","); got != "base,main" {
		t.Errorf("served environments are %q; want base, from the base branch, and the tag main", got)
	}
	roots := b.Roots()["base"]
	if len(roots) != 1 {
		t.Fatalf("base is served from %d trees, want 1: %v", len(roots), roots)
	}
	body, err := os.ReadFile(filepath.Join(roots[0], "web.sls"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "real: true") {
		t.Errorf("base serves %q, not the base branch's tree", body)
	}
}

// A branch deleted upstream must stop being an environment, or an
// estate keeps applying a tree nobody maintains.
func TestADeletedBranchStopsBeingServed(t *testing.T) {
	r := newRepo(t)
	r.write("top.sls", "base: {}\n")
	r.commit("initial")
	r.git("branch", "temporary")

	b := backendFor(t, r, nil)
	if err := b.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(b.Envs()) != 2 {
		t.Fatalf("the environments are %v", b.Envs())
	}

	r.git("branch", "-D", "temporary")
	if err := b.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if envs := b.Envs(); strings.Join(envs, ",") != "base" {
		t.Errorf("a deleted branch is still served: %v", envs)
	}
}

func TestAllowAndDenyFilterEnvironments(t *testing.T) {
	r := newRepo(t)
	r.write("top.sls", "base: {}\n")
	r.commit("initial")
	for _, branch := range []string{"staging", "qa", "wip-thing"} {
		r.git("branch", branch)
	}

	allowed := backendFor(t, r, func(o *Options) { o.AllowEnvs = []string{"base", "staging"} })
	if err := allowed.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	envs := allowed.Envs()
	sort.Strings(envs)
	if strings.Join(envs, ",") != "base,staging" {
		t.Errorf("the allowlist gave %v", envs)
	}

	// Deny wins, because a denial is what somebody wrote down
	// deliberately.
	denied := backendFor(t, r, func(o *Options) {
		o.AllowEnvs = []string{"*"}
		o.DenyEnvs = []string{"wip-*"}
	})
	if err := denied.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, env := range denied.Envs() {
		if strings.HasPrefix(env, "wip-") {
			t.Errorf("a denied environment is served: %v", denied.Envs())
		}
	}
}

// A repository that holds the tree under a subdirectory.
func TestGitfsRootServesASubdirectory(t *testing.T) {
	r := newRepo(t)
	r.write("README.md", "not the tree\n")
	r.write("salt/top.sls", "base:\n  '*':\n    - web\n")
	r.commit("initial")

	b := backendFor(t, r, func(o *Options) { o.Remotes[0].Root = "salt" })
	if err := b.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	root := b.Roots()["base"][0]
	if _, err := os.Stat(filepath.Join(root, "top.sls")); err != nil {
		t.Errorf("the subdirectory is not at the root of the served tree: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "README.md")); err == nil {
		t.Error("a file outside gitfs_root is served")
	}
}

// A network blip must not empty the file server.
func TestAFailedUpdateLeavesTheServedTreeInPlace(t *testing.T) {
	r := newRepo(t)
	r.write("top.sls", "base: {}\n")
	r.commit("initial")

	b := backendFor(t, r, nil)
	if err := b.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := b.Roots()

	// The remote goes away.
	if err := os.RemoveAll(r.dir); err != nil {
		t.Fatal(err)
	}
	if err := b.Update(context.Background()); err == nil {
		t.Error("an update against a vanished remote reported success")
	}
	after := b.Roots()
	if len(after["base"]) == 0 || after["base"][0] != before["base"][0] {
		t.Errorf("a failed update emptied the file server: %v", after)
	}
	// The path alone is not the tree: a root that names a directory
	// the sweep has removed serves nothing (DIVERGENCE 5.293).
	requireServedFile(t, after, "base", "top.sls", "base: {}\n")
}

// requireServedFile fails unless the first root of env holds path with
// body — the files, not just a directory name in Roots().
func requireServedFile(t *testing.T, roots map[string][]string, env, path, body string) {
	t.Helper()
	if len(roots[env]) == 0 {
		t.Fatalf("nothing is served for %s: %v", env, roots)
	}
	got, err := os.ReadFile(filepath.Join(roots[env][0], path))
	if err != nil {
		t.Fatalf("the %s root is listed and its %s is not there: %v", env, path, err)
	}
	if string(got) != body {
		t.Errorf("the %s root serves %s as %q, want %q", env, path, got, body)
	}
}

// A remote that is reachable and whose every ref is refused keeps the
// last good tree (SPEC 13.3, DIVERGENCE 5.293). The sweep ran on that
// path too and deleted the directory the kept root pointed at, so
// Roots() still named tree A and tree A's files were gone. A symlink is
// the easy real trigger: git commits one, materialise refuses it.
func TestARefusedCommitLeavesTheServedTreesFilesInPlace(t *testing.T) {
	r := newRepo(t)
	r.write("top.sls", "base: {}\n")
	r.commit("initial")

	b := backendFor(t, r, nil)
	if err := b.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := b.Roots()
	requireServedFile(t, before, "base", "top.sls", "base: {}\n")

	if err := os.Symlink("top.sls", filepath.Join(r.dir, "link.sls")); err != nil {
		t.Skipf("this filesystem cannot make a symlink: %v", err)
	}
	r.write("top.sls", "base: {'*': [web]}\n")
	r.commit("a symlink the served tree may not carry")

	if err := b.Update(context.Background()); err == nil {
		t.Fatal("an update whose only ref was refused reported success")
	}
	if got := b.Refusals()[RefusedMaterialise]; got != 1 {
		t.Fatalf("the symlink commit was not refused by materialise: %v", b.Refusals())
	}
	after := b.Roots()
	if len(after["base"]) == 0 || after["base"][0] != before["base"][0] {
		t.Fatalf("the refused commit replaced the served tree: %v -> %v", before, after)
	}
	requireServedFile(t, after, "base", "top.sls", "base: {}\n")

	// And the kept tree is not swept on the update after that either,
	// while the remote is still refused.
	if err := b.Update(context.Background()); err == nil {
		t.Fatal("a second refused update reported success")
	}
	requireServedFile(t, b.Roots(), "base", "top.sls", "base: {}\n")
}

// The cache must not grow with every push.
func TestOldTreesAreSweptAway(t *testing.T) {
	r := newRepo(t)
	r.write("top.sls", "base: {}\n")
	r.commit("initial")

	b := backendFor(t, r, nil)
	if err := b.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	trees := filepath.Dir(b.Roots()["base"][0])

	for i := 0; i < 3; i++ {
		r.write("top.sls", strings.Repeat("# change\n", i+1))
		r.commit("change")
		if err := b.Update(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(trees)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("%d trees are cached after four commits: %v", len(entries), names)
	}
}

// An unauthenticated, unencrypted transport is a way to serve an estate
// whatever the network says.
func TestAPlaintextRemoteIsRefused(t *testing.T) {
	_, err := New(Options{
		Remotes:  []Remote{{URL: "git://example.com/tree.git"}},
		CacheDir: t.TempDir(),
	})
	if err == nil {
		t.Fatal("a git:// remote was accepted")
	}
	if !strings.Contains(err.Error(), "insecure") {
		t.Errorf("the refusal does not say how to accept it deliberately: %v", err)
	}
	// And it can be accepted deliberately.
	if _, err := New(Options{
		Remotes:  []Remote{{URL: "git://example.com/tree.git", Insecure: true}},
		CacheDir: t.TempDir(),
	}); err != nil {
		t.Errorf("an explicitly insecure remote was refused: %v", err)
	}
}

// Verifying against the hub user's own keyring is not a decision
// anybody made.
func TestVerificationWithoutAKeyringIsRefused(t *testing.T) {
	_, err := New(Options{
		Remotes:          []Remote{{URL: "https://example.com/tree.git"}},
		CacheDir:         t.TempDir(),
		VerifySignatures: true,
	})
	if err == nil {
		t.Fatal("verification with no keyring was accepted")
	}
	if !strings.Contains(err.Error(), "keyring") {
		t.Errorf("the refusal is %v", err)
	}
}

// A ref that fails verification is not served. That is the whole
// control: a tree whose signature is checked and served anyway is a
// tree that is served.
func TestAnUnsignedRefIsNotServedWhenVerificationIsOn(t *testing.T) {
	r := newRepo(t)
	r.write("top.sls", "base: {}\n")
	r.commit("initial")

	keyring := t.TempDir()
	b := backendFor(t, r, func(o *Options) {
		o.VerifySignatures = true
		o.Keyring = keyring
	})
	err := b.Update(context.Background())
	if err == nil {
		t.Fatal("an unsigned repository was served with verification on")
	}
	if len(b.Envs()) != 0 {
		t.Errorf("an unverified environment is served: %v", b.Envs())
	}
	// And the operator is told which ref and why.
	found := false
	for _, state := range b.State() {
		if why, ok := state.Refused["main"]; ok {
			found = true
			if !strings.Contains(why, "signed") {
				t.Errorf("the reason is %q", why)
			}
		}
	}
	if !found {
		t.Errorf("the refusal was not recorded: %+v", b.State())
	}
	// And by category, which is what a metric can carry: one series
	// per ref would be one per branch in every repository the estate
	// serves. SPEC 13.3 makes an unverified ref one that is not
	// served, and a control needs a number behind it.
	refusals := b.Refusals()
	if refusals[RefusedSignature] != 1 {
		t.Errorf("signature refusals counted as %v, want 1", refusals[RefusedSignature])
	}
	if refusals[RefusedMaterialise] != 0 {
		t.Errorf("a signature failure was counted as %v materialise failures",
			refusals[RefusedMaterialise])
	}
}

// A repository that verifies refuses nothing, so the counter stays at
// zero rather than reporting the healthy case as a problem.
func TestAServedRepositoryRefusesNothing(t *testing.T) {
	r := newRepo(t)
	r.write("top.sls", "base: {}\n")
	r.commit("initial")

	b := backendFor(t, r, nil)
	if err := b.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := b.Refusals(); len(got) != 0 {
		t.Errorf("a repository that was served reports refusals %v", got)
	}
}

func TestABackendWithNoRemotesIsRefused(t *testing.T) {
	if _, err := New(Options{CacheDir: t.TempDir()}); err == nil {
		t.Error("a git backend with no remotes was accepted")
	}
}

func TestAnUnknownRefTypeIsRefused(t *testing.T) {
	_, err := New(Options{
		Remotes:  []Remote{{URL: "https://example.com/t.git"}},
		CacheDir: t.TempDir(),
		RefTypes: []string{"commits"},
	})
	if err == nil {
		t.Fatal("an unknown ref type was accepted")
	}
	if !strings.Contains(err.Error(), "branches") {
		t.Errorf("the refusal does not say what is valid: %v", err)
	}
}

// A signed ref is served, and the same repository with the signing key
// removed from the keyring is not.
//
// Against real GnuPG and real `git verify-commit`, because the control
// is "git agrees this is signed by a key we trust" and a stand-in for
// either half would prove nothing.
func TestASignedRefIsServedAndAnUntrustedOneIsNot(t *testing.T) {
	keyring := gpgHome(t)
	keyID := generateKey(t, keyring)

	r := newRepo(t)
	r.git("config", "user.signingkey", keyID)
	r.git("config", "gpg.program", "gpg")
	r.write("top.sls", "base: {}\n")
	r.git("add", "-A")
	signedCommit(t, r, keyring, "signed")

	b := backendFor(t, r, func(o *Options) {
		o.VerifySignatures = true
		o.Keyring = keyring
	})
	if err := b.Update(context.Background()); err != nil {
		t.Fatalf("a signed ref was not served: %v", err)
	}
	if envs := b.Envs(); strings.Join(envs, ",") != "base" {
		t.Fatalf("the environments are %v", envs)
	}

	// The same repository, checked against a keyring that does not hold
	// the key. Nothing is served.
	empty := t.TempDir()
	if err := os.Chmod(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	other := backendFor(t, r, func(o *Options) {
		o.VerifySignatures = true
		o.Keyring = empty
	})
	if err := other.Update(context.Background()); err == nil {
		t.Error("a ref signed by an untrusted key was served")
	}
	if envs := other.Envs(); len(envs) != 0 {
		t.Errorf("an untrusted ref is served as %v", envs)
	}
}

// A branch is verified at the commit that is served, not at whatever
// its short name resolves to.
//
// The attack, built for real: an old commit that a trusted key signed,
// a lightweight tag `production` pointing at it, and a branch
// `production` whose tip is a commit nobody signed. git resolves the
// short name `production` to the tag first (`git rev-parse production`
// warns that it is ambiguous and prints the tag's commit), and the
// mirror holds the tag even though only branches are served, because
// `--mirror` and `fetch --tags` bring every tag. Verifying the name
// therefore checked the signed commit while the unsigned tip was
// archived and served. Anybody who could push a branch and a tag could
// put any tree on the estate past gitfs_verify_signatures.
//
// Real GnuPG and real `git verify-commit`, for the reason the test
// above gives. If gpg cannot make a key here the test skips and says
// so, and a skip is not a pass.
func TestABranchIsVerifiedAtTheCommitServedNotAtATagOfTheSameName(t *testing.T) {
	keyring := gpgHome(t)
	keyID := generateKey(t, keyring)

	r := newRepo(t)
	r.git("config", "user.signingkey", keyID)
	r.git("config", "gpg.program", "gpg")
	r.write("top.sls", "base: {}\n")
	r.write("payload.sls", "signed: true\n")
	r.git("add", "-A")
	signedCommit(t, r, keyring, "signed")
	signed := strings.TrimSpace(r.git("rev-parse", "HEAD"))

	r.git("tag", "production", signed)
	r.git("checkout", "--quiet", "-b", "production")
	r.write("payload.sls", "signed: false\n")
	r.commit("not signed")
	unsigned := strings.TrimSpace(r.git("rev-parse", "refs/heads/production"))
	r.git("checkout", "--quiet", "main")

	// The precondition the attack rests on, checked rather than
	// assumed: the short name really does resolve to the signed commit.
	if got := strings.TrimSpace(r.git("rev-parse", "--quiet", "production")); got != signed {
		t.Fatalf("`production` resolves to %s, not the tag's %s; the scenario does not hold on this git", got, signed)
	}

	b := backendFor(t, r, func(o *Options) {
		o.VerifySignatures = true
		o.Keyring = keyring
	})
	// main verifies and is served, so Update reports no total failure;
	// production must not be served.
	_ = b.Update(context.Background())

	if envs := strings.Join(b.Envs(), ","); envs != "base" {
		t.Errorf("served environments are %q, want only base: an unsigned branch tip was served", envs)
	}
	for _, root := range b.Roots()["production"] {
		if strings.Contains(root, unsigned) {
			t.Errorf("the unsigned commit %s is served from %s", unsigned, root)
		}
	}
	refused := false
	for _, state := range b.State() {
		if _, ok := state.Refused["production"]; ok {
			refused = true
		}
	}
	if !refused {
		t.Errorf("production was not refused: %+v", b.State())
	}
}

// A branch whose name begins with a dash is verified as a commit, not
// read by git as an option.
//
// `git branch` refuses such a name, but `update-ref` makes one and a
// push carries it, so it is a name the remote controls. Passed as the
// argument to `verify-commit`, `-dashed` was "unknown switch `d'" and
// the branch was refused although its commit is signed; a name chosen
// to be an option git accepts would have been worse. The commit is
// signed, so being served is the evidence that git was asked about the
// commit.
func TestABranchNamedLikeAnOptionIsVerifiedAsACommit(t *testing.T) {
	keyring := gpgHome(t)
	keyID := generateKey(t, keyring)

	r := newRepo(t)
	r.git("config", "user.signingkey", keyID)
	r.git("config", "gpg.program", "gpg")
	r.write("top.sls", "base: {}\n")
	r.git("add", "-A")
	signedCommit(t, r, keyring, "signed")
	r.git("update-ref", "refs/heads/-dashed", "HEAD")

	b := backendFor(t, r, func(o *Options) {
		o.VerifySignatures = true
		o.Keyring = keyring
	})
	if err := b.Update(context.Background()); err != nil {
		t.Errorf("update: %v", err)
	}
	if envs := strings.Join(b.Envs(), ","); envs != "base,dashed" {
		t.Errorf("served environments are %q, want base,dashed", envs)
	}
}

// gpgHome makes a GnuPG home that gpg-agent can use, and stops the
// agent afterwards.
//
// Not t.TempDir() on its own: gpg-agent puts its socket in the home,
// and a unix socket's path is limited to about a hundred bytes. On
// macOS t.TempDir() is under /var/folders/… and with the test's name
// in it the socket path is too long, so key generation failed with
// "can't connect to the gpg-agent: File name too long" and every
// signed-path test here skipped on a Mac. A short directory under
// /tmp is used where there is one.
func gpgHome(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg is not installed")
	}
	parent := ""
	if info, err := os.Stat("/tmp"); err == nil && info.IsDir() {
		parent = "/tmp"
	}
	home, err := os.MkdirTemp(parent, "hgfs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// The agent generateKey started outlives the test otherwise.
		_ = exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
		_ = os.RemoveAll(home)
	})
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	return home
}

// generateKey makes a signing key in its own GnuPG home and returns its
// fingerprint.
func generateKey(t *testing.T, home string) string {
	t.Helper()
	run := func(args ...string) string {
		cmd := exec.Command("gpg", append([]string{"--batch", "--homedir", home}, args...)...)
		cmd.Env = append(os.Environ(), "GNUPGHOME="+home)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Skipf("gpg %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	run("--quick-generate-key", "--passphrase", "", "Halostat Test <test@example.com>", "default", "default", "never")
	listing := run("--list-secret-keys", "--with-colons")
	for _, line := range strings.Split(listing, "\n") {
		if fields := strings.Split(line, ":"); len(fields) > 9 && fields[0] == "fpr" {
			return fields[9]
		}
	}
	t.Skip("no key fingerprint in gpg's output")
	return ""
}

// signedCommit makes a commit signed by the key in home.
func signedCommit(t *testing.T, r *repo, home, message string) {
	t.Helper()
	cmd := exec.Command("git", "commit", "--quiet", "-S", "-m", message)
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(),
		"GNUPGHOME="+home, "GIT_TERMINAL_PROMPT=0", "LC_ALL=C",
		"GIT_AUTHOR_DATE=2026-08-25T12:00:00Z", "GIT_COMMITTER_DATE=2026-08-25T12:00:00Z")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("signing a commit: %v\n%s", err, out)
	}
}

// A remote URL is judged by what it is, and a local path is not a
// transport at all.
//
// Both platforms' conventions are checked from one host, for the reason
// the configuration layout is: "starts with a slash" is a local path on
// unix and nothing at all on Windows, so a hub there configured with
// `C:\srv\states` was told its own disk "is not an encrypted transport"
// and eight gitfs tests failed on it.
//
// The scp-style case is the one that mattered more than the refusal. A
// Windows path holding an `@` — an account name from a directory, say —
// satisfied "contains @ and contains :" and was accepted as an ssh
// remote, so a local directory would have been handed to git as a
// network URL against a host named after a drive letter.
func TestALocalPathIsNotATransport(t *testing.T) {
	cases := []struct {
		url     string
		windows bool
		local   bool
	}{
		{"/srv/states", false, true},
		{"/srv/states", true, true},
		{`C:\srv\states`, true, true},
		{"C:/srv/states", true, true},
		{`c:\srv\states`, true, true},
		{`\srv\states`, true, true},
		{`C:\Users\some.name@corp\states`, true, true},
		{`C:\srv\states`, false, false},
		// A UNC path is SMB over the network, which is the kind of
		// transport this check exists to refuse.
		{`\\server\share\states`, true, false},
		{"//server/share/states", true, false},
		{"https://git.example/x.git", true, false},
		{"git@git.example:ops/states.git", true, false},
		{"C:", true, false},
		{"", true, false},
	}
	for _, c := range cases {
		if got := isLocalPath(c.url, c.windows); got != c.local {
			t.Errorf("isLocalPath(%q, windows=%v) = %v, want %v", c.url, c.windows, got, c.local)
		}
	}

	scp := map[string]bool{
		"git@git.example:ops/states.git": true,
		"user@host:path":                 true,
		`C:\Users\some.name@corp\states`: false,
		"https://git.example/x.git":      false,
		"/srv/states":                    false,
	}
	for url, want := range scp {
		if got := isSCPStyle(url); got != want {
			t.Errorf("isSCPStyle(%q) = %v, want %v", url, got, want)
		}
	}
}

// A UNC path still needs saying so out loud, since it is the one local-
// looking form that is not local.
func TestAUNCPathIsRefusedUnlessInsecure(t *testing.T) {
	if err := checkURL(Remote{URL: `\\server\share\states`}); err == nil {
		t.Error("a UNC path was accepted without insecure; SMB is a network transport")
	}
	if err := checkURL(Remote{URL: `\\server\share\states`, Insecure: true}); err != nil {
		t.Errorf("insecure should accept it: %v", err)
	}
}

// Only a full, lower-case object id is passed on to git as one.
func TestIsObjectID(t *testing.T) {
	for in, want := range map[string]bool{
		strings.Repeat("a", 40):       true,
		strings.Repeat("0", 64):       true,
		strings.Repeat("a", 39):       false,
		strings.Repeat("A", 40):       false,
		"-" + strings.Repeat("a", 39): false,
		strings.Repeat("g", 40):       false,
		"":                            false,
	} {
		if got := isObjectID(in); got != want {
			t.Errorf("isObjectID(%q) = %v, want %v", in, got, want)
		}
	}
}

// One remote of two going away does not take its environments with it. Only
// every remote failing kept the last tree; with one down, what was served
// was replaced by what the other returned, and its branches were gone from
// the file server while their checkouts sat on disk. DIVERGENCE 5.550.
func TestOneRemoteFailingKeepsWhatItServed(t *testing.T) {
	a, b := newRepo(t), newRepo(t)
	a.write("top.sls", "base: {}\n")
	a.commit("a")
	b.write("top.sls", "staging: {}\n")
	b.git("checkout", "--quiet", "-b", "staging")
	b.commit("b")

	be, err := New(Options{
		Remotes:  []Remote{{URL: a.dir, Name: "a"}, {URL: b.dir, Name: "b"}},
		CacheDir: filepath.Join(t.TempDir(), "gitfs"),
		Base:     "main", Timeout: 60 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := be.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	requireServedFile(t, be.Roots(), "staging", "top.sls", "staging: {}\n")

	// b goes away; a moves on.
	if err := os.RemoveAll(b.dir); err != nil {
		t.Fatal(err)
	}
	a.write("top.sls", "base: {'*': [web]}\n")
	a.commit("a2")
	if err := be.Update(context.Background()); err == nil {
		t.Fatal("an update with a remote gone reported success")
	}
	roots := be.Roots()
	requireServedFile(t, roots, "staging", "top.sls", "staging: {}\n")
	requireServedFile(t, roots, "base", "top.sls", "base: {'*': [web]}\n")

	// And when the remote the failure was of is gone for good, the tree
	// is still the one it served last, not an empty estate, however many
	// updates later.
	for i := 0; i < 3; i++ {
		_ = be.Update(context.Background())
	}
	requireServedFile(t, be.Roots(), "staging", "top.sls", "staging: {}\n")
}

// Remotes are searched in the order they are listed, after an update that
// carried one forward as before.
func TestARemoteListedFirstStillShadowsALaterOneAfterACarryForward(t *testing.T) {
	a, b := newRepo(t), newRepo(t)
	a.write("top.sls", "from a\n")
	a.commit("a")
	b.write("top.sls", "from b\n")
	b.commit("b")
	be, err := New(Options{
		Remotes:  []Remote{{URL: a.dir, Name: "a"}, {URL: b.dir, Name: "b"}},
		CacheDir: filepath.Join(t.TempDir(), "gitfs"),
		Base:     "main", Timeout: 60 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := be.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The first remote fails; the second is all that answers.
	if err := os.RemoveAll(a.dir); err != nil {
		t.Fatal(err)
	}
	_ = be.Update(context.Background())
	roots := be.Roots()["base"]
	if len(roots) != 2 {
		t.Fatalf("base is served from %d roots, want both remotes' last trees: %v", len(roots), roots)
	}
	if got, _ := os.ReadFile(filepath.Join(roots[0], "top.sls")); string(got) != "from a\n" {
		t.Errorf("the first listed remote no longer comes first: %q", got)
	}
}

// trustingKeyring makes a GnuPG home that holds only the public half of
// the key in signer, trusted, which is what a hub's gitfs_keyring is: the
// keys an estate trusts, with no secret in it.
func trustingKeyring(t *testing.T, signer, fingerprint string) string {
	t.Helper()
	exported, err := exec.Command("gpg", "--batch", "--homedir", signer, "--armor", "--export", fingerprint).Output()
	if err != nil || len(exported) == 0 {
		t.Skipf("exporting the public key: %v", err)
	}
	home := gpgHome(t)
	gpgIn(t, home, string(exported), "--import")
	gpgIn(t, home, fingerprint+":6:\n", "--import-ownertrust")
	return home
}

// withdraw removes a key from a keyring, as an operator does when a key
// is no longer trusted.
func withdraw(t *testing.T, home, fingerprint string) {
	t.Helper()
	gpgIn(t, home, "", "--yes", "--delete-keys", fingerprint)
}

func gpgIn(t *testing.T, home, stdin string, args ...string) {
	t.Helper()
	cmd := exec.Command("gpg", append([]string{"--batch", "--homedir", home}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gpg %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// signedRemote is a repository whose main is one commit signed by a fresh
// key, and a keyring that trusts that key.
func signedRemote(t *testing.T) (r *repo, keyring, fingerprint string) {
	t.Helper()
	signer := gpgHome(t)
	fingerprint = generateKey(t, signer)
	r = newRepo(t)
	r.git("config", "user.signingkey", fingerprint)
	r.git("config", "gpg.program", "gpg")
	r.write("top.sls", "base: {}\n")
	r.git("add", "-A")
	signedCommit(t, r, signer, "signed")
	return r, trustingKeyring(t, signer, fingerprint), fingerprint
}

// A key withdrawn from the keyring takes away the tree it signed on a
// running hub, as it does on a restarted one.
//
// The running hub used to carry that tree forward for as long as it ran:
// the tip no longer verified, the remote served nothing, and serving
// nothing kept the last good tree — the one the withdrawn key had signed,
// which when a key is withdrawn for being compromised is the tree most
// likely to be the attacker's. Issue 623, DIVERGENCE 5.585.
//
// Real GnuPG and real `git verify-commit`; a skip is not a pass.
func TestAWithdrawnKeyStopsARunningHubServingWhatItSigned(t *testing.T) {
	r, keyring, fingerprint := signedRemote(t)

	var logged []string
	b := backendFor(t, r, func(o *Options) {
		o.VerifySignatures = true
		o.Keyring = keyring
		o.Log = func(level, msg string, kv ...any) {
			line := level + ": " + msg
			for _, v := range kv {
				line += " " + strings.TrimSpace(fmtAny(v))
			}
			t.Log(line)
			logged = append(logged, line)
		}
	})
	if err := b.Update(context.Background()); err != nil {
		t.Fatalf("a signed ref was not served: %v", err)
	}
	requireServedFile(t, b.Roots(), "base", "top.sls", "base: {}\n")

	withdraw(t, keyring, fingerprint)
	if err := b.Update(context.Background()); err == nil {
		t.Error("an update after the only signing key was withdrawn reported success")
	}
	if roots := b.Roots(); len(roots) != 0 {
		t.Errorf("a tree signed by a withdrawn key is still served: %v", roots)
	}
	if envs := b.Envs(); len(envs) != 0 {
		t.Errorf("environments still served after the withdrawal: %v", envs)
	}
	state := b.State()
	if len(state) != 1 || state[0].Withdrawn["main"] == "" {
		t.Errorf("the state does not say main was withdrawn: %+v", state)
	}
	if got := b.Describe(); len(got) != 1 || got[0]["withdrawn"] == nil {
		t.Errorf("fileserver.update does not report the withdrawal: %v", got)
	}
	named := false
	for _, line := range logged {
		if strings.Contains(line, "no longer verifies") && strings.Contains(line, " tree ") && strings.Contains(line, " main ") {
			named = true
		}
	}
	if !named {
		t.Errorf("the withdrawn tree was not logged by remote and ref: %q", logged)
	}

	// And it stays gone: the next update has nothing to carry.
	_ = b.Update(context.Background())
	if roots := b.Roots(); len(roots) != 0 {
		t.Errorf("the withdrawn tree came back on a later update: %v", roots)
	}
}

func fmtAny(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case int:
		return strconv.Itoa(t)
	}
	return ""
}

// A running hub and one restarted against the same cache and keyring
// serve the same thing, before a key is withdrawn and after it.
func TestARestartedHubAndARunningOneAgreeAfterAWithdrawal(t *testing.T) {
	r, keyring, fingerprint := signedRemote(t)
	cache := filepath.Join(t.TempDir(), "gitfs")
	start := func() *Backend {
		return backendFor(t, r, func(o *Options) {
			o.VerifySignatures = true
			o.Keyring = keyring
			o.CacheDir = cache
		})
	}

	running := start()
	_ = running.Update(context.Background())
	restarted := start()
	_ = restarted.Update(context.Background())
	if a, b := strings.Join(running.Envs(), ","), strings.Join(restarted.Envs(), ","); a != "base" || a != b {
		t.Fatalf("before the withdrawal the running hub serves %q and a restarted one %q", a, b)
	}

	withdraw(t, keyring, fingerprint)
	_ = running.Update(context.Background())
	restarted = start()
	_ = restarted.Update(context.Background())
	if a, b := running.Roots(), restarted.Roots(); len(a) != 0 || len(b) != 0 {
		t.Errorf("after the withdrawal the running hub serves %v and a restarted one %v; both should serve nothing", a, b)
	}
}

// What the carry-forward is for still works with verification on: a kept
// tree whose signer is still trusted is kept, when the new tip is not
// signed and when the remote cannot be reached. Without this, a
// re-verification that dropped everything would pass the two tests above.
func TestAKeptTreeWhoseSignerIsStillTrustedIsKept(t *testing.T) {
	r, keyring, _ := signedRemote(t)
	b := backendFor(t, r, func(o *Options) {
		o.VerifySignatures = true
		o.Keyring = keyring
	})
	if err := b.Update(context.Background()); err != nil {
		t.Fatal(err)
	}

	r.write("top.sls", "base: {'*': [unsigned]}\n")
	r.commit("nobody signed this")
	if err := b.Update(context.Background()); err == nil {
		t.Error("an update whose tip is unsigned reported success")
	}
	requireServedFile(t, b.Roots(), "base", "top.sls", "base: {}\n")
	if w := b.State()[0].Withdrawn; len(w) != 0 {
		t.Errorf("a tree whose signer is trusted was reported withdrawn: %v", w)
	}

	if err := os.RemoveAll(r.dir); err != nil {
		t.Fatal(err)
	}
	if err := b.Update(context.Background()); err == nil {
		t.Error("an update against a vanished remote reported success")
	}
	requireServedFile(t, b.Roots(), "base", "top.sls", "base: {}\n")
}
