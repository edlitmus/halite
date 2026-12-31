package hub

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/fileserver"
)

// withFiles gives the lab a state tree to serve.
func (l *lab) withFiles(t *testing.T, files map[string]string) *lab {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	l.server.Files = fileserver.NewRoots(map[string][]string{"base": {root}})
	l.root = root
	return l
}

func TestTheHubServesItsTreeAndTheNodeCachesIt(t *testing.T) {
	l := newLab(t).withFiles(t, map[string]string{
		"top.sls":        "base:\n  '*':\n    - web\n",
		"web.sls":        "nginx:\n  pkg.installed: []\n",
		"web/nginx.conf": "worker_processes 4;\n",
	})
	node := l.enrolled(t, "web1.example")
	remote := fileserver.NewRemote(node, t.TempDir(), []string{"base"})

	m, err := remote.ManifestFor("base", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 3 {
		t.Fatalf("the manifest lists %d files: %+v", len(m.Files), m.Files)
	}
	for _, f := range m.Files {
		if f.Hash == "" || f.Size == 0 {
			t.Errorf("%s has no hash or no size: %+v", f.Path, f)
		}
	}

	// The compiler's view.
	src, path, err := remote.Source("base", "web")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "nginx") {
		t.Errorf("web.sls came back as %q", src)
	}
	if !strings.Contains(path, "web") {
		t.Errorf("the reported path is %q, and a diagnostic has to name the file", path)
	}

	// A module's view: a local path to the cached copy.
	cached, err := remote.Fetch("base", "salt://web/nginx.conf")
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(cached)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "worker_processes 4;\n" {
		t.Errorf("the cached file holds %q", body)
	}

	// A second fetch is a conditional request, and the contents are
	// still right.
	again, err := remote.Fetch("base", "salt://web/nginx.conf")
	if err != nil {
		t.Fatal(err)
	}
	if again != cached {
		t.Errorf("the second fetch cached to %s and the first to %s", again, cached)
	}
	body, _ = os.ReadFile(again)
	if string(body) != "worker_processes 4;\n" {
		t.Errorf("after a conditional request the cached file holds %q", body)
	}

	// A file that is not served is not found, and says so without
	// leaking whether it exists elsewhere.
	if _, err := remote.Fetch("base", "salt://absent.conf"); err == nil {
		t.Error("a file that is not in the tree was fetched")
	}
}

// Salt's CVE-2020-11652 was a traversal in this code path. SPEC 13.5
// requires every request to be checked, the manifest included.
func TestTheFileServerRefusesEveryEscape(t *testing.T) {
	l := newLab(t).withFiles(t, map[string]string{"web.sls": "x\n"})
	secret := filepath.Join(filepath.Dir(l.root), "secret")
	if err := os.WriteFile(secret, []byte("not yours\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	node := l.enrolled(t, "web1.example")

	for _, escape := range []string{
		"../secret",
		"../../etc/passwd",
		"web/../../secret",
		"./../secret",
		"/etc/passwd",
		"..%2fsecret",
	} {
		body, _, _, err := node.FetchFile(context.Background(), "base", escape, "")
		if err == nil && strings.Contains(string(body), "not yours") {
			t.Errorf("%q read a file outside the root", escape)
		}
		if err == nil {
			t.Errorf("%q was served (%d bytes)", escape, len(body))
		}
	}

	// The manifest takes a prefix and it goes through the same
	// resolver, which clamps a `..` to the root rather than refusing
	// it. What matters is the result: nothing outside the root is ever
	// listed.
	for _, prefix := range []string{"../", "..", "../../", "/"} {
		raw, err := node.FileManifest(context.Background(), "base", prefix)
		if err != nil {
			continue
		}
		if strings.Contains(string(raw), "secret") {
			t.Errorf("a manifest with prefix %q listed something outside the root: %s", prefix, raw)
		}
	}
}

// A node caches under its own directory, and a hub that has been
// compromised must not be able to write outside it.
func TestTheCacheRefusesAPathThatWouldEscapeIt(t *testing.T) {
	remote := fileserver.NewRemote(nil, t.TempDir(), []string{"base"})
	for _, bad := range []string{"../escape", "../../etc/passwd", "a/../../b"} {
		if _, err := remote.Fetch("base", "salt://"+bad); err == nil {
			t.Errorf("%q was cached", bad)
		}
	}
	if _, err := remote.Fetch("../etc", "salt://x"); err == nil {
		t.Error("an environment that is a path was accepted")
	}
}

// An unenrolled peer cannot read the tree: the file server is behind
// the same certificate as everything else.
func TestTheTreeNeedsACertificate(t *testing.T) {
	l := newLab(t).withFiles(t, map[string]string{"web.sls": "x\n"})
	stranger, _ := l.node(t)
	if _, _, _, err := stranger.FetchFile(context.Background(), "base", "web.sls", ""); err == nil {
		t.Fatal("a peer with no certificate read the tree")
	}
}

// SPEC 13.5: both hide settings apply to every backend, and a
// malformed one is reported rather than quietly hiding nothing — a
// file server that ignores a bad hide rule serves what it was told to
// hide.
func TestTheHideSettingsApplyToListingAndToFetching(t *testing.T) {
	l := newLab(t).withFiles(t, map[string]string{
		"web.sls":            "x\n",
		"secrets/token.txt":  "hunter2\n",
		"web/nginx.conf.bak": "old\n",
	})
	l.server.Files.IgnoreGlobs = []string{"*.bak"}
	if err := l.server.Files.SetIgnoreRegexes([]string{`^secrets/`}); err != nil {
		t.Fatal(err)
	}
	node := l.enrolled(t, "web1.example")

	raw, err := node.FileManifest(context.Background(), "base", "")
	if err != nil {
		t.Fatal(err)
	}
	listing := string(raw)
	if strings.Contains(listing, "token.txt") {
		t.Errorf("file_ignore_regex did not hide a path from the listing: %s", listing)
	}
	if strings.Contains(listing, ".bak") {
		t.Errorf("file_ignore_glob did not hide a path from the listing: %s", listing)
	}
	if !strings.Contains(listing, "web.sls") {
		t.Errorf("the listing hid everything: %s", listing)
	}

	// Hidden from fetching too, not only from the listing.
	for _, hidden := range []string{"secrets/token.txt", "web/nginx.conf.bak"} {
		body, _, _, err := node.FetchFile(context.Background(), "base", hidden, "")
		if err == nil {
			t.Errorf("%s was served (%d bytes)", hidden, len(body))
		}
	}

	// A pattern that will not compile is refused by name.
	if err := l.server.Files.SetIgnoreRegexes([]string{"([unclosed"}); err == nil {
		t.Error("a malformed file_ignore_regex was accepted")
	}
}

// Every hash_type SPEC 13.5 offers takes a file from the hub to the
// node's cache, checked. sha3-256 did not: the hub could not hash with
// it, sent every file without a digest, and the node cached each one
// unchecked. A hash_type the file server does not offer is refused for
// the file rather than sent unchecked. DIVERGENCE 5.469.
func TestEveryOfferedHashTypeCarriesAFileToTheNodeChecked(t *testing.T) {
	for _, algorithm := range []string{"sha256", "sha384", "sha512", "sha3-256"} {
		t.Run(algorithm, func(t *testing.T) {
			l := newLab(t).withFiles(t, map[string]string{"web/nginx.conf": "worker_processes 4;\n"})
			l.server.HashType = algorithm
			node := l.enrolled(t, "web1.example")

			_, digest, _, err := node.FetchFile(context.Background(), "base", "web/nginx.conf", "")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(digest, algorithm+":") {
				t.Fatalf("the hub published %q under hash_type %s", digest, algorithm)
			}
			remote := fileserver.NewRemote(node, t.TempDir(), []string{"base"})
			remote.HashType = algorithm
			if _, err := remote.Fetch("base", "salt://web/nginx.conf"); err != nil {
				t.Fatalf("the node did not cache it: %v", err)
			}
		})
	}

	l := newLab(t).withFiles(t, map[string]string{"web/nginx.conf": "worker_processes 4;\n"})
	l.server.HashType = "md5"
	node := l.enrolled(t, "web1.example")
	if body, digest, _, err := node.FetchFile(context.Background(), "base", "web/nginx.conf", ""); err == nil {
		t.Errorf("a file the hub could not hash was sent: %q, digest %q", body, digest)
	}
}

// countingFetch counts the bodies a node was sent and the 304s it got.
type countingFetch struct {
	fileserver.Fetch
	bodies, notModified int
}

func (c *countingFetch) FetchFile(ctx context.Context, env, path, etag string) ([]byte, string, bool, error) {
	body, digest, notModified, err := c.Fetch.FetchFile(ctx, env, path, etag)
	if err == nil && notModified {
		c.notModified++
	} else if err == nil {
		c.bodies++
	}
	return body, digest, notModified, err
}

// `hash_type: sha384` is what a deployment following the CNSA profile
// sets, so it is shown here doing everything sha256 does through the
// real hub handler: a node configured the same way caches the file
// checked against the hub's sha384 digest, and the second fetch is a 304
// because the entity tag it sends names sha384 too.
//
// And what a fleet looks like half-way through the change. The node
// checks the body against the algorithm the hub names in X-Halostat-Hash,
// not its own setting, so a node still on sha256 is served and verifies
// correctly; but the entity tag it sends is a sha256 digest the hub
// never matches, so it is sent the whole body on every fetch. Correct
// and slower, which is why the hub and its nodes are changed together.
// DIVERGENCE 5.983.
func TestHashTypeSha384CarriesAFileEndToEndAndAMixedFleetStillVerifies(t *testing.T) {
	const body = "worker_processes 4;\n"
	l := newLab(t).withFiles(t, map[string]string{"web/nginx.conf": body})
	l.server.HashType = "sha384"
	node := l.enrolled(t, "web1.example")

	for _, nodeHashType := range []string{"sha384", "sha256"} {
		t.Run("node "+nodeHashType, func(t *testing.T) {
			counted := &countingFetch{Fetch: node}
			cacheDir := t.TempDir()
			for range 2 {
				// A fresh Remote each time, so the second fetch takes its
				// entity tag from the cached file rather than from memory,
				// as a node that restarted between runs does.
				remote := fileserver.NewRemote(counted, cacheDir, []string{"base"})
				remote.HashType = nodeHashType
				path, err := remote.Fetch("base", "salt://web/nginx.conf")
				if err != nil {
					t.Fatalf("the node did not cache it: %v", err)
				}
				got, err := os.ReadFile(path)
				if err != nil || string(got) != body {
					t.Fatalf("cached %q, %v", got, err)
				}
			}
			wantBodies, wantNotModified := 1, 1
			if nodeHashType != "sha384" {
				wantBodies, wantNotModified = 2, 0
			}
			if counted.bodies != wantBodies || counted.notModified != wantNotModified {
				t.Errorf("hub on sha384, node on %s: %d bodies and %d not-modified, want %d and %d",
					nodeHashType, counted.bodies, counted.notModified, wantBodies, wantNotModified)
			}

			// Hash's pair must be true together: the label names the
			// algorithm that made the digest. It once labelled the hub's
			// sha384 digest with the node's sha256 (issue 1264). Through
			// its own Remote, because Hash fetches and the counts above
			// are settled.
			remote := fileserver.NewRemote(node, cacheDir, []string{"base"})
			remote.HashType = nodeHashType
			algorithm, digest, err := remote.Hash("base", "salt://web/nginx.conf")
			if err != nil {
				t.Fatal(err)
			}
			sum256, sum384 := sha256.Sum256([]byte(body)), sha512.Sum384([]byte(body))
			want := map[string]string{"sha256": hex.EncodeToString(sum256[:]), "sha384": hex.EncodeToString(sum384[:])}[algorithm]
			if want == "" || digest != want {
				t.Errorf("hub on sha384, node on %s: Hash said %s:%s, which is not the body's %s digest",
					nodeHashType, algorithm, digest, algorithm)
			}
		})
	}

	// A body that does not match the published sha384 digest is refused:
	// the check is a sha384 check, not a formality.
	_, digest, _, err := node.FetchFile(context.Background(), "base", "web/nginx.conf", "")
	if err != nil || !strings.HasPrefix(digest, "sha384:") || len(strings.TrimPrefix(digest, "sha384:")) != 96 {
		t.Fatalf("the hub published %q, %v; want a sha384 digest", digest, err)
	}
	tampered := fileserver.NewRemote(tamperingFetch{node}, t.TempDir(), []string{"base"})
	tampered.HashType = "sha384"
	if _, err := tampered.Fetch("base", "salt://web/nginx.conf"); err == nil {
		t.Error("a body that does not match the hub's sha384 digest was cached")
	}
}

// tamperingFetch changes one byte of every body and keeps the digest.
type tamperingFetch struct{ fileserver.Fetch }

func (f tamperingFetch) FetchFile(ctx context.Context, env, path, etag string) ([]byte, string, bool, error) {
	body, digest, notModified, err := f.Fetch.FetchFile(ctx, env, path, etag)
	if len(body) > 0 {
		body = append([]byte{body[0] ^ 1}, body[1:]...)
	}
	return body, digest, notModified, err
}
