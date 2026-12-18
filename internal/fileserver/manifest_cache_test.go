package fileserver

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A listing answers its digests through the cache a fetch uses, so a
// second listing of an unchanged tree reads no file again, and says the
// same as an uncached one. Every listing hashed the whole environment
// (finding 107 of the 2026-12-10 audit, DIVERGENCE 5.937).
func TestAListingHashesThroughTheDigestCache(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"top.sls": "base: {}\n", "web/init.sls": "x: {}\n"} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	roots := NewRoots(map[string][]string{"base": {dir}})
	if info, err := os.Stat(filepath.Join(dir, "top.sls")); err != nil {
		t.Fatal(err)
	} else if _, _, _, _, ok := fileID(info); !ok {
		t.Skip("this platform gives no inode and change time, so the digest cache keeps nothing (fileid_other.go)")
	}
	// The files were written just now, inside the racy window; a clock a
	// minute on lets the cache keep their digests.
	cache := &DigestCache{now: func() time.Time { return time.Now().Add(time.Minute) }}

	plain, err := roots.Manifest("base", "", "sha256")
	if err != nil {
		t.Fatal(err)
	}
	cached, err := roots.ManifestCached("base", "", "sha256", cache)
	if err != nil {
		t.Fatal(err)
	}
	if len(cache.entries) != len(plain.Files) {
		t.Fatalf("the cache holds %d digests after listing %d files", len(cache.entries), len(plain.Files))
	}
	again, err := roots.ManifestCached("base", "", "sha256", cache)
	if err != nil {
		t.Fatal(err)
	}
	for i := range plain.Files {
		if cached.Files[i] != plain.Files[i] || again.Files[i] != plain.Files[i] {
			t.Errorf("entry %d: uncached %+v, cached %+v, again %+v", i, plain.Files[i], cached.Files[i], again.Files[i])
		}
	}
}
