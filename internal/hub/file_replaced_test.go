package hub

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// A file replaced while it is being served goes out with its own digest.
//
// `file` opened the file, then hashed it by *path*, a second open, then sent
// the first handle. A deploy that writes the new tree over the old with a
// rename, which is how a tree is deployed without a half-written file in it,
// landing between the two sent the old body under the new body's digest. The
// node refuses a body whose digest differs, so it failed safe and retried; it
// was still a refusal the hub caused and could not explain. DIVERGENCE 5.530.
func TestAFileReplacedWhileItIsServedGoesOutWithItsOwnDigest(t *testing.T) {
	if runtime.GOOS == "windows" {
		// A file that is open cannot be renamed over there, so the
		// replacement this test makes is refused and the interleaving it
		// forces cannot happen (seen on CI).
		t.Skip("Windows does not allow renaming over an open file")
	}
	l := newLab(t).withFiles(t, map[string]string{"app.conf": "version one\n"})
	path := filepath.Join(l.root, "app.conf")
	l.server.fileAfterOpen = func() {
		next := path + ".new"
		if err := os.WriteFile(next, []byte("version two, which is longer\n"), 0o644); err != nil {
			t.Error(err)
			return
		}
		if err := os.Rename(next, path); err != nil {
			t.Error(err)
		}
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/files/base/app.conf", nil)
	l.server.file(w, r, "web1.example", "base", "app.conf")
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}

	sum := sha256.Sum256(w.Body.Bytes())
	want := "sha256:" + hex.EncodeToString(sum[:])
	if got := w.Header().Get("X-Halostat-Hash"); got != want {
		t.Errorf("the body %q was sent under digest %s, which is the digest of %s", w.Body.String(), got, want)
	}
	if got := w.Header().Get("ETag"); got != `"`+want+`"` {
		t.Errorf("the entity tag %s is not the body's digest", got)
	}
}

// A file rewritten in place, to the same length, with its modification
// time put back, is served under its new digest, not the one the hub kept
// from the last fetch (5.785). Only its change time moved: the inode, the
// size and the modification time are what they were.
//
// It waits out the cache's racy window first, so that the first fetch's
// digest is kept and the second fetch is a real question for the cache.
func TestAFileRewrittenInPlaceIsNotServedUnderAKeptDigest(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out the digest cache's two-second racy window")
	}
	l := newLab(t).withFiles(t, map[string]string{"app.conf": "version one\n"})
	path := filepath.Join(l.root, "app.conf")
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2100 * time.Millisecond) // the change time Chtimes set, past the racy window

	fetch := func() (body, digest string) {
		w := httptest.NewRecorder()
		l.server.file(w, httptest.NewRequest(http.MethodGet, "/v1/files/base/app.conf", nil), "web1.example", "base", "app.conf")
		if w.Code != http.StatusOK {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
		return w.Body.String(), w.Header().Get("X-Halostat-Hash")
	}
	fetch()
	fetch()

	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("version two\n"), 0); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	body, digest := fetch()
	sum := sha256.Sum256([]byte(body))
	if body != "version two\n" || digest != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("served %q under %s; want version two under its own digest", body, digest)
	}
}
