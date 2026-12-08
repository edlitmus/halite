package render

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func withRandomKey(t *testing.T, key string) {
	t.Helper()
	UseRandomKey([]byte(key))
	t.Cleanup(func() { UseRandomKey(nil) })
}

func drawOnce(t *testing.T, opts Options) string {
	t.Helper()
	res, err := Render([]byte("v: {{ range(1000000) | random }}\nh: {{ 'x' | random_hash }}\n"), opts)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprint(res.Value)
}

// **The seed is HMAC-SHA-256 under the process's key over the node and
// the file**, checked against Python's hmac on 2026-12-08 rather than
// against this code. Before DIVERGENCE 5.799 it was the node and the
// file with no key, which anybody could reconstruct.
func TestTheSeedIsTheKeyedHMACOfTheNodeAndFile(t *testing.T) {
	withRandomKey(t, "this node's template key")
	got := Options{NodeID: "node1", File: "web.sls"}.TemplateRandomSeed()
	if want := "8e44573002aeae7b7520be061f88f722875cc6edb911f4ff10ac17b846f362d3"; got != want {
		t.Errorf("seed = %s, want %s", got, want)
	}
}

// **Knowing the node and the file is not enough.** Two keys, the same
// node and file, different values: what a template draws depends on a
// secret, not only on names an attacker can learn.
func TestTheSameNamesUnderAnotherKeyDrawSomethingElse(t *testing.T) {
	opts := Options{File: "web.sls", NodeID: "node1"}
	withRandomKey(t, "one node's key")
	a := drawOnce(t, opts)
	UseRandomKey([]byte("another node's key"))
	if b := drawOnce(t, opts); a == b {
		t.Errorf("two keys drew the same values for the same node and file: %s", a)
	}
}

// **With no key, nothing repeats**: a process that has none draws from
// crypto/rand, which costs a phantom diff and is never predictable. The
// old seed with no key was the names alone.
func TestWithNoKeyNothingRepeats(t *testing.T) {
	UseRandomKey(nil)
	loader.Store(nil)
	opts := Options{File: "web.sls", NodeID: "node1"}
	if a, b := drawOnce(t, opts), drawOnce(t, opts); a == b {
		t.Errorf("two renders with no key drew the same values: %s", a)
	}
}

// The key file is made on the first render that needs one -- not when it
// is named -- 0600 and 32 bytes, and read back the same afterwards.
func TestTheKeyFileIsMadeOnFirstUseAndKept(t *testing.T) {
	UseRandomKey(nil)
	t.Cleanup(func() { loader.Store(nil) })
	path := filepath.Join(t.TempDir(), "pki", RandomKeyFile)
	var warned []error
	UseRandomKeyFile(path, func(err error) { warned = append(warned, err) })
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("naming the key file made it: %v", err)
	}

	opts := Options{File: "web.sls", NodeID: "node1"}
	first := drawOnce(t, opts)
	k, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the first render did not make the key: %v (warnings %v)", err, warned)
	}
	if len(k) != randomKeySize {
		t.Errorf("the key is %d bytes", len(k))
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Errorf("the key is mode %v", fi.Mode().Perm())
		}
	}

	// A later process -- a fresh loader -- reads the same key and draws
	// the same values.
	UseRandomKeyFile(path, func(err error) { warned = append(warned, err) })
	if again := drawOnce(t, opts); again != first {
		t.Errorf("the next process drew %s where the first drew %s", again, first)
	}
	k2, _ := LoadOrCreateRandomKey(path)
	if !bytes.Equal(k, k2) {
		t.Error("loading the key again replaced it")
	}
	if len(warned) != 0 {
		t.Errorf("warnings: %v", warned)
	}
}

func TestAKeyFileOfTheWrongLengthIsNotReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), RandomKeyFile)
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateRandomKey(path); err == nil {
		t.Error("a 5-byte key file was accepted")
	}
	if b, _ := os.ReadFile(path); string(b) != "short" {
		t.Error("the wrong-length file was replaced; every template's draws would have changed unasked")
	}

	// An empty file is what a crash leaves, and is replaced.
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := LoadOrCreateRandomKey(path)
	if err != nil || len(k) != randomKeySize {
		t.Errorf("an empty key file was not replaced: %v, %d bytes", err, len(k))
	}
}

// A key that cannot be had warns, and the render goes on.
func TestAnUnreadableKeyWarnsAndRendersAnyway(t *testing.T) {
	UseRandomKey(nil)
	t.Cleanup(func() { loader.Store(nil) })
	dir := t.TempDir()
	notADir := filepath.Join(dir, "file")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var warned []error
	UseRandomKeyFile(filepath.Join(notADir, RandomKeyFile), func(err error) { warned = append(warned, err) })
	drawOnce(t, Options{File: "web.sls", NodeID: "node1"})
	if len(warned) != 1 {
		t.Errorf("warnings: %v", warned)
	}
}
