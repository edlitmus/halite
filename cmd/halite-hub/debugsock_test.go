package main

import (
	"context"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// unixGet fetches a path from an HTTP server on a Unix socket, as
// `curl --unix-socket` does.
func unixGet(t *testing.T, socket, path string) (int, string) {
	t.Helper()
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
		},
	}
	res, err := client.Get("http://hub" + path)
	if err != nil {
		t.Fatalf("GET %s on %s: %v", path, socket, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

// shortDir is a temporary directory with a path short enough for a Unix
// socket: sun_path is 104 bytes on macOS and FreeBSD, and t.TempDir's
// names under /var/folders exceed it.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "hds")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// The socket serves the profiles, is mode 600 from the moment its name
// exists, and is gone when the hub stops (SPEC 26.5).
func TestTheDebugSocketServesProfilesToItsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("debug_socket is not built on Windows")
	}
	defer runtime.SetMutexProfileFraction(0)
	defer runtime.SetBlockProfileRate(0)
	path := filepath.Join(shortDir(t), "debug.sock")
	d, err := openDebugSocket(path, 5, 10000)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&fs.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("the socket is %v, want a socket of mode 600", info.Mode())
	}
	// Nothing was left beside it: the private directory it was bound in
	// is removed once the socket is in place.
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("the directory holds %d entries, want only the socket", len(entries))
	}
	if got := runtime.SetMutexProfileFraction(-1); got != 5 {
		t.Errorf("the mutex profile fraction is %d, want 5", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- d.serve(ctx) }()

	code, body := unixGet(t, path, "/debug/pprof/")
	if code != http.StatusOK || !strings.Contains(body, "goroutine") || !strings.Contains(body, "mutex") {
		t.Fatalf("the index answered %d:\n%.400s", code, body)
	}
	code, body = unixGet(t, path, "/debug/pprof/heap?debug=1")
	if code != http.StatusOK || !strings.Contains(body, "heap profile") {
		t.Fatalf("the heap profile answered %d:\n%.400s", code, body)
	}
	code, body = unixGet(t, path, "/debug/pprof/profile?seconds=1")
	if code != http.StatusOK || len(body) == 0 {
		t.Fatalf("a one-second CPU profile answered %d with %d bytes", code, len(body))
	}

	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the socket was still serving ten seconds after the hub stopped")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the socket is still there after the hub stopped: %v", err)
	}
}

// A socket a killed hub left behind is replaced, and one a later hub put
// at the same path is not removed by an earlier hub's shutdown.
func TestTheDebugSocketReplacesAStaleSocketAndRemovesOnlyItsOwn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("debug_socket is not built on Windows")
	}
	path := filepath.Join(shortDir(t), "debug.sock")
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close()

	first, err := openDebugSocket(path, 0, 0)
	if err != nil {
		t.Fatalf("a stale socket was not replaced: %v", err)
	}
	second, err := openDebugSocket(path, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := first.serve(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("the first hub's shutdown removed the second hub's socket: %v", err)
	}
	if err := second.serve(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the second hub's own socket was not removed: %v", err)
	}
}

// What is refused, before anything is bound.
func TestTheDebugSocketRefusesWhatItWasNotMeantToTouch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("debug_socket is not built on Windows")
	}
	dir := shortDir(t)
	file := filepath.Join(dir, "precious")
	if err := os.WriteFile(file, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, path   string
		mutex, block int64
		want         string
	}{
		{"a regular file", file, 0, 0, "is not a socket"},
		{"a relative path", "debug.sock", 0, 0, "absolute path"},
		{"a negative mutex fraction", filepath.Join(dir, "a.sock"), -1, 0, "cannot be negative"},
		{"a negative block rate", filepath.Join(dir, "b.sock"), 0, -1, "cannot be negative"},
		{"a missing directory", filepath.Join(dir, "no", "such", "c.sock"), 0, 0, "private directory"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := openDebugSocket(c.path, c.mutex, c.block)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error saying %q", err, c.want)
			}
		})
	}
	if got, _ := os.ReadFile(file); string(got) != "keep me" {
		t.Errorf("the regular file now holds %q", got)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("the refusals left %d entries in the directory, want only the file", len(entries))
	}
}
