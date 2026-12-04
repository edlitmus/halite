package fileserver

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func sumOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// hashed opens path and asks c for its digest, as the hub's file route
// does with the handle it then sends the body from.
func hashed(t *testing.T, c *DigestCache, path string) (string, bool) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	algorithm, digest, cached, err := c.HashFile(f, "")
	if err != nil {
		t.Fatal(err)
	}
	if algorithm != "sha256" {
		t.Fatalf("algorithm %q, want sha256, the default", algorithm)
	}
	if pos, _ := f.Seek(0, 1); pos != 0 {
		t.Fatalf("the handle was left at %d; the body is sent from it, so it must be at the start", pos)
	}
	return digest, cached
}

// later is a clock an hour ahead, so that a file this test has just
// written is past racyWindow and its digest may be kept.
func later() time.Time { return time.Now().Add(time.Hour) }

func cachingPlatform(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("nothing is cached on Windows; TestDigestCacheKeepsNothingWithoutAnInode covers it")
	}
}

// The second fetch of an unchanged file uses the kept digest.
func TestDigestCacheUsesTheDigestOfAnUnchangedFile(t *testing.T) {
	cachingPlatform(t)
	path := filepath.Join(t.TempDir(), "app.conf")
	if err := os.WriteFile(path, []byte("version one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := &DigestCache{now: later}
	if d, cached := hashed(t, c, path); cached || d != sumOf("version one\n") {
		t.Fatalf("first: %s (cached %v); want it hashed, %s", d, cached, sumOf("version one\n"))
	}
	if d, cached := hashed(t, c, path); !cached || d != sumOf("version one\n") {
		t.Fatalf("second: %s (cached %v); want the kept digest", d, cached)
	}
}

// A file rewritten in place, to the same length, with its modification
// time put back, is the same inode, size and mtime: only the change time
// moved. It is hashed again, and its new digest comes back.
func TestDigestCacheSeesAFileRewrittenInPlaceWithItsTimePutBack(t *testing.T) {
	cachingPlatform(t)
	path := filepath.Join(t.TempDir(), "app.conf")
	if err := os.WriteFile(path, []byte("version one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	c := &DigestCache{now: later}
	hashed(t, c, path)
	if _, cached := hashed(t, c, path); !cached {
		t.Fatal("the unchanged file was not cached; the rest of this test would prove nothing")
	}
	time.Sleep(20 * time.Millisecond) // a change time distinct on any clock this runs on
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
	if d, cached := hashed(t, c, path); cached || d != sumOf("version two\n") {
		t.Fatalf("after an in-place rewrite: %s (cached %v); want it hashed again, %s", d, cached, sumOf("version two\n"))
	}
}

// A file replaced by a rename, the way a deploy writes a tree, is another
// inode, even with the same size and times.
func TestDigestCacheSeesAFileReplacedByARename(t *testing.T) {
	cachingPlatform(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "app.conf")
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, p := range []struct{ name, body string }{{path, "version one\n"}, {path + ".new", "version two\n"}} {
		if err := os.WriteFile(p.name, []byte(p.body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p.name, old, old); err != nil {
			t.Fatal(err)
		}
	}
	c := &DigestCache{now: later}
	hashed(t, c, path)
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	if d, cached := hashed(t, c, path); cached || d != sumOf("version two\n") {
		t.Fatalf("after a rename: %s (cached %v); want it hashed again, %s", d, cached, sumOf("version two\n"))
	}
}

// A file whose times are inside racyWindow of the hash is hashed every
// time: a second write in the same clock tick would leave them unchanged.
func TestDigestCacheKeepsNothingForAFileThatJustChanged(t *testing.T) {
	cachingPlatform(t)
	path := filepath.Join(t.TempDir(), "app.conf")
	if err := os.WriteFile(path, []byte("version one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := &DigestCache{now: time.Now}
	hashed(t, c, path)
	if _, cached := hashed(t, c, path); cached {
		t.Fatal("a digest was kept for a file written a moment ago")
	}
}

// The digest type is part of the key: a sha512 request is not answered
// with a kept sha256 digest.
func TestDigestCacheKeysOnTheDigestType(t *testing.T) {
	cachingPlatform(t)
	path := filepath.Join(t.TempDir(), "app.conf")
	if err := os.WriteFile(path, []byte("version one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := &DigestCache{now: later}
	hashed(t, c, path)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	algorithm, _, cached, err := c.HashFile(f, "sha512")
	if err != nil || algorithm != "sha512" || cached {
		t.Fatalf("sha512: %q, cached %v, %v; want a sha512 digest, hashed", algorithm, cached, err)
	}
}

// Where the platform gives no inode, and for a nil cache, every call
// hashes.
func TestDigestCacheKeepsNothingWithoutAnInode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.conf")
	if err := os.WriteFile(path, []byte("version one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var none *DigestCache
	hashed(t, none, path)
	if _, cached := hashed(t, none, path); cached {
		t.Fatal("a nil cache answered from a cache")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := f.Stat()
	f.Close()
	if _, _, _, _, ok := fileID(info); ok == (runtime.GOOS == "windows") {
		t.Fatalf("fileID ok = %v on %s", ok, runtime.GOOS)
	}
}
